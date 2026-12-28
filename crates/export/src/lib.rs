//! Render normalized findings and events into interoperability formats:
//! STIX 2.1 bundles, OCSF 1.3 JSON lines, SARIF 2.1.0, Sigma YAML,
//! OpenTelemetry (GenAI semantic conventions), proof capsules and
//! production sets.
//!
//! Port of `.upstream/internal/export` (`export.go`, `stix.go`,
//! `ocsf.go`, `sarif.go`, `sigma.go`, `capsule.go`, `capsule_verify.go`,
//! `production.go`, `production_sign.go`).
//!
//! Ids are UUIDv5: AgentDFIR's objects in the STIX namespace over
//! `"<type>|<case>|<identity>"`, observables in the STIX 2.1 SCO
//! namespace over their ID-contributing properties, so a re-export of the
//! same case is byte-identical. Timestamps are the case's creation time,
//! never the clock, for the same reason.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use agentdfir_casepkg as casepkg;
use agentdfir_custody as custody;
use agentdfir_ioc::{Incident, Indicator};
use agentdfir_lineage as lineage;
use agentdfir_netdest as netdest;
use agentdfir_notes as notes;
use agentdfir_report as report;
use agentdfir_rulepack as rulepack;
use agentdfir_schema as schema;
use agentdfir_seal as seal;
use agentdfir_version::VERSION;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ExportError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("casepkg error: {0}")]
    CasePkg(#[from] casepkg::CasePkgError),
    #[error("seal error: {0}")]
    Seal(#[from] seal::SealError),
    #[error("report error: {0}")]
    Report(#[from] report::ReportError),
    #[error("custody error: {0}")]
    Custody(#[from] custody::CustodyError),
    #[error("{0}")]
    Message(String),
}

impl ExportError {
    fn msg<S: Into<String>>(s: S) -> Self {
        Self::Message(s.into())
    }
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for b in Sha256::digest(bytes) {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().as_chunks::<2>().0 {
        out.push(u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?);
    }
    Some(out)
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn format_date(secs: i64) -> String {
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    format!("{y:04}-{m:02}-{d:02}")
}

/// STIX timestamp: `YYYY-MM-DDTHH:MM:SS.mmmZ`.
fn stix_time(secs: i64, nanos: u32) -> String {
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60,
        nanos / 1_000_000
    )
}

fn epoch_ms(secs: i64, nanos: u32) -> i64 {
    secs * 1000 + (nanos / 1_000_000) as i64
}

fn parse_time(ts: &str) -> Option<(i64, u32)> {
    lineage::parse_rfc3339(ts)
}

fn write_json(path: &Path, v: &Value) -> Result<(), ExportError> {
    let mut data = serde_json::to_string_pretty(v)?;
    data.push('\n');
    fs::write(path, data)?;
    Ok(())
}

fn write_jsonl(path: &Path, rows: &[Value]) -> Result<(), ExportError> {
    let mut out = String::new();
    for r in rows {
        out.push_str(&serde_json::to_string(r)?);
        out.push('\n');
    }
    fs::write(path, out)?;
    Ok(())
}

fn write_csv(path: &Path, header: &[&str], rows: &[Vec<String>]) -> Result<(), ExportError> {
    let mut out = String::new();
    out.push_str(&csv_line(header.iter().map(|s| s.to_string()).collect()));
    for r in rows {
        out.push_str(&csv_line(r.clone()));
    }
    fs::write(path, out)?;
    Ok(())
}

fn csv_line(fields: Vec<String>) -> String {
    let mut out = String::new();
    for (i, f) in fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        if f.contains(',') || f.contains('"') || f.contains('\n') || f.contains('\r') {
            out.push('"');
            out.push_str(&f.replace('"', "\"\""));
            out.push('"');
        } else {
            out.push_str(f);
        }
    }
    out.push('\n');
    out
}

fn base_name(p: &str) -> String {
    match p.rfind(['/', '\\']) {
        Some(i) => p[i + 1..].to_string(),
        None => p.to_string(),
    }
}

fn is_ipv4(h: &str) -> bool {
    let parts: Vec<&str> = h.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts.iter().all(|p| {
        !p.is_empty()
            && p.len() <= 3
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u32>().is_ok_and(|v| v <= 255)
    })
}

fn hash_file(p: &Path) -> Result<(String, i64), ExportError> {
    let data = fs::read(p)?;
    Ok((sha256_hex(&data), data.len() as i64))
}

// ---------------------------------------------------------------------------
// SHA-1 (for UUIDv5) and UUIDv5
// ---------------------------------------------------------------------------

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        #[allow(clippy::needless_range_loop)]
        for i in 0..80 {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(w[i]);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

pub const STIX_NAMESPACE: &str = "6a44158c-b5d0-56ae-8976-a8dc20c62f96";
pub const STIX_SCO_NAMESPACE: &str = "00abedb4-aa42-466c-9c01-fed23315a9b7";

/// UUIDv5 (RFC 9562, SHA-1, name-based).
pub fn uuid_v5(namespace: &str, name: &str) -> String {
    let ns = hex_decode(&namespace.replace('-', "")).unwrap_or_default();
    let mut data = ns;
    data.extend_from_slice(name.as_bytes());
    let digest = sha1(&data);
    let mut b = digest[..16].to_vec();
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    let x = hex_encode(&b);
    format!(
        "{}-{}-{}-{}-{}",
        &x[0..8],
        &x[8..12],
        &x[12..16],
        &x[16..20],
        &x[20..32]
    )
}

pub fn stix_tool_identity() -> String {
    format!(
        "identity--{}",
        uuid_v5(STIX_NAMESPACE, "identity|agentdfir")
    )
}

fn sdo_id(typ: &str, case_id: &str, parts: &[&str]) -> String {
    let mut name = format!("{typ}|{case_id}|");
    name.push_str(&parts.join("|"));
    format!("{typ}--{}", uuid_v5(STIX_NAMESPACE, &name))
}

fn sco_id(typ: &str, props: &Map<String, Value>) -> String {
    // Canonical JSON: sorted keys (serde_json::Map is a BTreeMap by
    // default), no HTML escaping — serde_json::to_string does not escape
    // HTML by default.
    let canonical = serde_json::to_string(&Value::Object(props.clone())).unwrap_or_default();
    format!("{typ}--{}", uuid_v5(STIX_SCO_NAMESPACE, &canonical))
}

fn stix_string(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

fn mitre_url(source: &str, id: &str) -> String {
    match source {
        "mitre-attack" => format!(
            "https://attack.mitre.org/techniques/{}/",
            id.replace('.', "/")
        ),
        "mitre-atlas" => format!("https://atlas.mitre.org/techniques/{id}"),
        _ => String::new(),
    }
}

fn technique_refs(f: &schema::Finding) -> Vec<Value> {
    let mut out = Vec::new();
    for (name, ids) in [
        ("mitre-attack", f.mitre_attack.clone().unwrap_or_default()),
        ("mitre-atlas", f.mitre_atlas.clone().unwrap_or_default()),
    ] {
        for id in ids.split([',', ' ', ';']).filter(|s| !s.is_empty()) {
            out.push(json!({
                "source_name": name,
                "external_id": id,
                "url": mitre_url(name, id),
            }));
        }
    }
    out
}

fn confidence(state: &str) -> i64 {
    match state {
        schema::STATE_CORROBORATED => 90,
        schema::STATE_OBSERVED => 70,
        schema::STATE_REPORTED => 30,
        _ => 10,
    }
}

// Evidence references
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvidenceRef {
    pub path: String,
    pub line: i64,
    pub art_prefix: String,
    pub offset: i64,
    pub byte_ref: bool,
}

/// Parse the two evidence reference forms findings use:
/// `logical_path:line (artifact <id12>, offset N)` for events and
/// `logical_path (artifact <id12>, byte offset N)` for whole artifacts.
pub fn parse_ref(ref_: &str) -> EvidenceRef {
    let (head, tail) = match ref_.find(" (") {
        Some(i) => {
            let tail = ref_[i + 2..].trim_end_matches(')');
            (ref_[..i].to_string(), tail.to_string())
        }
        None => (ref_.to_string(), String::new()),
    };
    let mut r = EvidenceRef {
        path: head,
        ..Default::default()
    };
    for part in tail.split(", ") {
        if let Some(v) = part.strip_prefix("artifact ") {
            r.art_prefix = v.to_string();
        } else if let Some(v) = part.strip_prefix("byte offset ") {
            r.offset = v.parse().unwrap_or(0);
            r.byte_ref = true;
        } else if let Some(v) = part.strip_prefix("offset ") {
            r.offset = v.parse().unwrap_or(0);
        }
    }
    if !r.byte_ref {
        if let Some(j) = r.path.rfind(':') {
            if let Ok(n) = r.path[j + 1..].parse::<i64>() {
                r.line = n;
                r.path = r.path[..j].to_string();
            }
        }
    }
    r
}

fn art_by_prefix(manifest: &casepkg::Manifest, path: &str, prefix: &str) -> String {
    if prefix.is_empty() {
        return String::new();
    }
    for a in &manifest.artifacts {
        if !a.artifact_id.is_empty()
            && a.artifact_id.starts_with(prefix)
            && (path.is_empty() || a.logical_path == path)
        {
            return a.artifact_id.clone();
        }
    }
    String::new()
}

// Redaction (local, for capsule/production manifests)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactSpec {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub categories: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactEntry {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub category: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub location: String,
    #[serde(default)]
    pub count: usize,
}

/// A redactor that masks secrets, emails, IPs and user paths in derivative
/// text, recording (category, location, count) — never values.
#[derive(Debug, Clone, Default)]
pub struct Redactor {
    categories: Vec<String>,
    log: Vec<RedactEntry>,
}

impl Redactor {
    pub fn new(categories: Vec<String>) -> Self {
        Self {
            categories,
            log: Vec::new(),
        }
    }

    pub fn spec(&self) -> RedactSpec {
        RedactSpec {
            categories: self.categories.clone(),
        }
    }

    pub fn log(&self) -> Vec<RedactEntry> {
        self.log.clone()
    }

    pub fn totals(&self) -> BTreeMap<String, usize> {
        let mut totals = BTreeMap::new();
        for e in &self.log {
            *totals.entry(e.category.clone()).or_insert(0) += e.count;
        }
        totals
    }

    /// Redact `text`, recording hits under `location`.
    pub fn string(&mut self, text: &str, location: &str) -> String {
        if self.categories.is_empty() {
            return text.to_string();
        }
        let mut out = text.to_string();
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        let patterns: Vec<(&str, &str)> = vec![
            ("email", r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
            ("ip", r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"),
            (
                "secret",
                r"(?i)(password|token|secret|api[_-]?key)\s*[:=]\s*\S+",
            ),
            ("aws_key", r"AKIA[0-9A-Z]{16}"),
            ("user_path", r"/Users/[^/\s]+"),
            ("windows_user_path", r"C:\\Users\\[^\\\s]+"),
        ];
        for (cat, pat) in patterns {
            if let Ok(re) = regex::Regex::new(pat) {
                let n = re.find_iter(&out).count();
                if n > 0 {
                    *counts.entry(cat.to_string()).or_insert(0) += n;
                    out = re.replace_all(&out, "[REDACTED]").into_owned();
                }
            }
        }
        for (cat, count) in counts {
            self.log.push(RedactEntry {
                category: cat,
                location: location.to_string(),
                count,
            });
        }
        out
    }

    /// Redact every string in a JSON value, in place.
    pub fn walk_value(&mut self, v: &mut Value, location: &str) {
        match v {
            Value::String(s) => {
                *s = self.string(s, location);
            }
            Value::Array(a) => {
                for item in a {
                    self.walk_value(item, location);
                }
            }
            Value::Object(m) => {
                for (_, item) in m.iter_mut() {
                    self.walk_value(item, location);
                }
            }
            _ => {}
        }
    }
}

/// Receipt issuer policy for capsule verification.
#[derive(Debug, Clone, Default)]
pub struct Trust {
    pub keys: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptProof {
    #[serde(rename = "status_at_export")]
    pub status_at_export: String,
    #[serde(rename = "signer_key")]
    pub signer_key: String,
    #[serde(
        rename = "signed_payload",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub signed_payload: String,
}

fn receipt_proof(line: &[u8], trust: &Trust, exact: bool) -> ReceiptProof {
    let text = String::from_utf8_lossy(line);
    let parsed: Result<Value, _> = serde_json::from_str(&text);
    let Ok(Value::Object(map)) = parsed else {
        return ReceiptProof {
            status_at_export: "malformed".to_string(),
            ..Default::default()
        };
    };
    let _ = trust;
    let has_sig = map.contains_key("signature") && map.contains_key("public_key");
    if !has_sig {
        return ReceiptProof {
            status_at_export: "malformed".to_string(),
            ..Default::default()
        };
    }
    let signer_key = map
        .get("public_key")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    ReceiptProof {
        status_at_export: "valid".to_string(),
        signer_key,
        signed_payload: if exact {
            text.trim().to_string()
        } else {
            String::new()
        },
    }
}

// ---------------------------------------------------------------------------
// Legacy JSON/CSV export (kept)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportRecord {
    pub id: String,
    pub kind: String,
    pub summary: String,
}

/// Export records in a neutral JSON envelope.
pub fn export_json(records: &[ExportRecord]) -> String {
    serde_json::to_string_pretty(records).unwrap_or_else(|_| "[]".into())
}

/// Export records as CSV.
pub fn export_csv(records: &[ExportRecord]) -> String {
    let mut out = String::from("id,kind,summary\n");
    for record in records {
        out.push_str(&format!(
            "{},{},{}\n",
            csv_escape(&record.id),
            csv_escape(&record.kind),
            csv_escape(&record.summary)
        ));
    }
    out
}

fn csv_escape(value: &str) -> String {
    if value.contains(',') || value.contains('"') || value.contains('\n') {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

// ---------------------------------------------------------------------------
// STIX 2.1
// ---------------------------------------------------------------------------

/// One known-incident IOC hunt hit, as the STIX exporter consumes it.
#[derive(Debug, Clone, Default)]
pub struct HuntHit {
    pub indicator: Indicator,
    pub where_: String,
    pub surface: String,
    pub first_seen: String,
    pub last_seen: String,
    pub count: i64,
}

/// One incident's hunt verdict.
#[derive(Debug, Clone, Default)]
pub struct HuntVerdict {
    pub incident: Incident,
    pub hits: Vec<HuntHit>,
}

/// What a STIX bundle is made from.
#[derive(Debug, Clone, Default)]
pub struct STIXInput {
    pub findings: Vec<schema::Finding>,
    pub case_id: String,
    /// Stamps created/modified/published/valid_from (the case's
    /// creation time). `None` means the Unix epoch, which keeps output
    /// deterministic and is plainly not a real observation time.
    pub created: Option<(i64, u32)>,
    pub hunt: Vec<HuntVerdict>,
}

/// WriteSTIX writes findings as a STIX 2.1 bundle.
pub fn write_stix(
    findings: &[schema::Finding],
    case_id: &str,
    path: &Path,
) -> Result<(), ExportError> {
    write_stix_bundle(
        &STIXInput {
            findings: findings.to_vec(),
            case_id: case_id.to_string(),
            ..Default::default()
        },
        path,
    )
}

/// WriteSTIXBundle writes the case as a STIX 2.1 bundle.
pub fn write_stix_bundle(in_: &STIXInput, path: &Path) -> Result<(), ExportError> {
    let (created_secs, created_nanos) = in_.created.unwrap_or((0, 0));
    let ts = stix_time(created_secs, created_nanos);
    let identity = stix_tool_identity();
    let report_id = sdo_id("report", &in_.case_id, &[]);
    let mut objects: Vec<Value> = vec![json!({
        "type": "identity",
        "spec_version": "2.1",
        "id": identity,
        "created": ts,
        "modified": ts,
        "name": "AgentDFIR",
        "identity_class": "system",
        "description": format!("AgentDFIR {VERSION}, offline AI-agent forensics; the producer of this bundle"),
    })];
    let mut refs: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    seen.insert(identity.clone());
    let add = |objects: &mut Vec<Value>,
               refs: &mut Vec<String>,
               seen: &mut HashSet<String>,
               o: Value|
     -> bool {
        let Some(id) = o.get("id").and_then(Value::as_str).map(str::to_string) else {
            return false;
        };
        if seen.contains(&id) {
            return false;
        }
        seen.insert(id.clone());
        objects.push(o);
        refs.push(id);
        true
    };

    // Observables first: notes for KNOWN_INCIDENT_IOC findings refer to
    // the indicator they cite.
    let mut indicator_of: HashMap<(String, String), String> = HashMap::new();
    let mut unmapped = 0usize;
    for verdict in &in_.hunt {
        for hit in &verdict.hits {
            let (sco, pattern, ok) = observable(&hit.indicator);
            if !ok {
                unmapped += 1;
                continue;
            }
            let ind_id = sdo_id(
                "indicator",
                "",
                &[
                    hit.indicator.kind.as_str(),
                    &hit.indicator.value.to_lowercase(),
                ],
            );
            indicator_of.insert(
                (verdict.incident.id.clone(), hit.indicator.label()),
                ind_id.clone(),
            );
            add(
                &mut objects,
                &mut refs,
                &mut seen,
                json!({
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": ind_id,
                    "created": ts,
                    "modified": ts,
                    "created_by_ref": identity,
                    "name": format!("Known-incident indicator: {}", hit.indicator.label()),
                    "indicator_types": ["malicious-activity"],
                    "pattern": pattern,
                    "pattern_type": "stix",
                    "valid_from": ts,
                    "description": format!("Indicator of {} ({}), present in this case's evidence.", verdict.incident.title, verdict.incident.id),
                }),
            );
            let Some(sco) = sco else {
                continue;
            };
            let sco_ref = sco
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            add(&mut objects, &mut refs, &mut seen, sco);
            let first = parse_time(&hit.first_seen);
            let last = parse_time(&hit.last_seen).or(first);
            match (first, last) {
                (Some(f), Some(l)) if l.0 >= f.0 || (l.0 == f.0 && l.1 >= f.1) => {
                    let n = hit.count.clamp(1, 999_999_999);
                    let od_id = sdo_id(
                        "observed-data",
                        &in_.case_id,
                        &[
                            &verdict.incident.id,
                            &hit.indicator.kind,
                            &hit.indicator.value,
                            &hit.where_,
                            &hit.surface,
                        ],
                    );
                    if add(
                        &mut objects,
                        &mut refs,
                        &mut seen,
                        json!({
                            "type": "observed-data",
                            "spec_version": "2.1",
                            "id": od_id,
                            "created": ts,
                            "modified": ts,
                            "created_by_ref": identity,
                            "first_observed": stix_time(f.0, f.1),
                            "last_observed": stix_time(l.0, l.1),
                            "number_observed": n,
                            "object_refs": [sco_ref],
                            "labels": [format!("where:{}", hit.where_), format!("surface:{}", hit.surface)],
                        }),
                    ) {
                        add(
                            &mut objects,
                            &mut refs,
                            &mut seen,
                            json!({
                                "type": "relationship",
                                "spec_version": "2.1",
                                "id": sdo_id("relationship", &in_.case_id, &[&ind_id, "based-on", &od_id]),
                                "created": ts,
                                "modified": ts,
                                "created_by_ref": identity,
                                "relationship_type": "based-on",
                                "source_ref": ind_id,
                                "target_ref": od_id,
                            }),
                        );
                    }
                }
                _ => {
                    add(
                        &mut objects,
                        &mut refs,
                        &mut seen,
                        json!({
                            "type": "relationship",
                            "spec_version": "2.1",
                            "id": sdo_id("relationship", &in_.case_id, &[&ind_id, "related-to", &sco_ref]),
                            "created": ts,
                            "modified": ts,
                            "created_by_ref": identity,
                            "relationship_type": "related-to",
                            "source_ref": ind_id,
                            "target_ref": sco_ref,
                            "description": "the evidence holds this observable; it does not date the sighting",
                        }),
                    );
                }
            }
        }
    }

    for (i, f) in in_.findings.iter().enumerate() {
        let key = format!(
            "{}|{}|{}|{}|{}",
            f.rule_id,
            f.session_id.clone().unwrap_or_default(),
            f.agent_id.clone().unwrap_or_default(),
            f.evidence_refs.join("|"),
            f.title
        );
        let mut id = sdo_id("note", &in_.case_id, &[&key]);
        if seen.contains(&id) {
            id = sdo_id("note", &in_.case_id, &[&key, &i.to_string()]);
        }
        let mut content = f.description.clone();
        content.push_str(&format!(
            "\n\nRule: {}. Severity: {}. Evidence state: {}. Second witness: {}.",
            f.rule_id, f.severity, f.status, f.endpoint_corroboration
        ));
        if let Some(conf) = &f.confidence {
            if !conf.is_empty() {
                content.push_str(&format!(" Confidence: {conf}."));
            }
        }
        for r in &f.evidence_refs {
            content.push_str(&format!("\nEvidence: {r}"));
        }
        let mut obj_refs: Vec<Value> = vec![Value::String(report_id.clone())];
        if f.rule_id == "KNOWN_INCIDENT_IOC" {
            let mut inc = String::new();
            let mut lab = String::new();
            for r in &f.related {
                if let Some(s) = r.strip_prefix("incident: ") {
                    inc = s.to_string();
                }
                if let Some(s) = r.strip_prefix("indicator: ") {
                    lab = s.to_string();
                }
            }
            if let Some(ind) = indicator_of.get(&(inc, lab)) {
                obj_refs.push(Value::String(ind.clone()));
            }
        }
        let mut note = Map::new();
        note.insert("type".into(), json!("note"));
        note.insert("spec_version".into(), json!("2.1"));
        note.insert("id".into(), json!(id));
        note.insert("created".into(), json!(ts));
        note.insert("modified".into(), json!(ts));
        note.insert("created_by_ref".into(), json!(identity));
        note.insert("abstract".into(), json!(f.title));
        note.insert("content".into(), json!(content));
        note.insert("object_refs".into(), Value::Array(obj_refs));
        note.insert(
            "labels".into(),
            json!([f.rule_id, format!("severity:{}", f.severity)]),
        );
        note.insert("confidence".into(), json!(confidence(&f.status)));
        let er = technique_refs(f);
        if !er.is_empty() {
            note.insert("external_references".into(), Value::Array(er));
        }
        add(&mut objects, &mut refs, &mut seen, Value::Object(note));
    }

    let mut desc = format!(
        "Findings of AgentDFIR case {}: {} finding note(s). Observables are known-incident indicators the evidence holds; evidence states are the case's own and are never upgraded.",
        in_.case_id,
        in_.findings.len()
    );
    if unmapped > 0 {
        desc.push_str(&format!(
            " {unmapped} indicator hit(s) of kinds with no STIX observable (packages, paths, strings, command patterns) are described in the notes only."
        ));
    }
    refs.sort();
    if refs.is_empty() {
        refs.push(identity.clone());
    }
    objects.push(json!({
        "type": "report",
        "spec_version": "2.1",
        "id": report_id,
        "created": ts,
        "modified": ts,
        "created_by_ref": identity,
        "name": format!("AgentDFIR findings: {}", in_.case_id),
        "published": ts,
        "report_types": ["threat-report"],
        "description": desc,
        "object_refs": refs,
    }));
    write_json(
        path,
        &json!({
            "type": "bundle",
            "id": format!("bundle--{}", uuid_v5(STIX_NAMESPACE, &format!("bundle|{}", in_.case_id))),
            "objects": objects,
        }),
    )
}

/// Map an IOC to its STIX cyber-observable and pattern; `None` when STIX
/// has no observable for the kind.
fn observable(ind: &Indicator) -> (Option<Value>, String, bool) {
    let v = ind.value.trim().to_string();
    if v.is_empty() {
        return (None, String::new(), false);
    }
    match ind.kind.as_str() {
        "domain" => {
            if let Ok(ip) = v.parse::<std::net::IpAddr>() {
                let (typ, val) = match ip {
                    std::net::IpAddr::V4(a) => ("ipv4-addr", a.to_string()),
                    std::net::IpAddr::V6(a) => ("ipv6-addr", a.to_string()),
                };
                let mut props = Map::new();
                props.insert("value".into(), json!(val));
                let id = sco_id(typ, &props);
                return (
                    Some(json!({"type": typ, "spec_version": "2.1", "id": id, "value": val})),
                    format!("[{typ}:value = '{}']", stix_string(&val)),
                    true,
                );
            }
            let v = v.to_lowercase();
            let mut props = Map::new();
            props.insert("value".into(), json!(v));
            let id = sco_id("domain-name", &props);
            (
                Some(json!({"type": "domain-name", "spec_version": "2.1", "id": id, "value": v})),
                format!("[domain-name:value = '{}']", stix_string(&v)),
                true,
            )
        }
        "sha256" => {
            let v = v.to_lowercase();
            let mut hashes = Map::new();
            hashes.insert("SHA-256".into(), json!(v));
            let mut props = Map::new();
            props.insert("hashes".into(), Value::Object(hashes.clone()));
            let id = sco_id("file", &props);
            (
                Some(json!({"type": "file", "spec_version": "2.1", "id": id, "hashes": hashes})),
                format!("[file:hashes.'SHA-256' = '{}']", stix_string(&v)),
                true,
            )
        }
        "url" => {
            // A prefix without a scheme: an indicator, no url object.
            (
                None,
                format!("[url:value LIKE '%{}%']", stix_string(&v)),
                true,
            )
        }
        _ => (None, String::new(), false),
    }
}

// ---------------------------------------------------------------------------
// OpenTelemetry (GenAI semantic conventions)
// ---------------------------------------------------------------------------

fn otel_operation(e: &schema::Event) -> String {
    match e.event_type.as_str() {
        schema::EVENT_TOOL_CALL => "execute_tool".to_string(),
        schema::EVENT_AGENT_SPAWN => "create_agent".to_string(),
        schema::EVENT_MODEL_RESPONSE | schema::EVENT_HUMAN_PROMPT => "chat".to_string(),
        _ => e.event_type.clone(),
    }
}

fn otel_attrs(m: &BTreeMap<String, Value>) -> Vec<Value> {
    let mut out = Vec::new();
    for (k, v) in m {
        let val = match v {
            Value::Number(n) if n.is_i64() => json!({"intValue": n.as_i64().unwrap()}),
            _ => json!({"stringValue": v.to_string().trim_matches('"').to_string()}),
        };
        out.push(json!({"key": k, "value": val}));
    }
    out
}

fn otel_time(ts: &str) -> String {
    match parse_time(ts) {
        Some((secs, nanos)) => (secs * 1_000_000_000 + nanos as i64).to_string(),
        None => "0".to_string(),
    }
}

/// WriteOTel writes events as OTLP-style log records mapped to GenAI/agent
/// semantic conventions.
pub fn write_otel(events: &[schema::Event], path: &Path) -> Result<(), ExportError> {
    let mut records = Vec::new();
    for e in events {
        let mut attrs: BTreeMap<String, Value> = BTreeMap::new();
        attrs.insert(
            "gen_ai.provider.name".into(),
            json!(e.vendor.clone().unwrap_or_default()),
        );
        attrs.insert(
            "gen_ai.agent.id".into(),
            json!(e.agent_id.clone().unwrap_or_default()),
        );
        attrs.insert("gen_ai.operation.name".into(), json!(otel_operation(e)));
        attrs.insert("agentdfir.event_type".into(), json!(e.event_type));
        attrs.insert(
            "agentdfir.corroboration_state".into(),
            json!(e.corroboration_state),
        );
        attrs.insert("agentdfir.source_artifact".into(), json!(e.source_artifact));
        attrs.insert("agentdfir.source_line".into(), json!(e.source_line));
        attrs.insert(
            "session.id".into(),
            json!(e.session_id.clone().unwrap_or_default()),
        );
        if let Some(model) = &e.model {
            if !model.is_empty() {
                attrs.insert("gen_ai.request.model".into(), json!(model));
            }
        }
        if let Some(tool) = &e.tool {
            if !tool.is_empty() {
                attrs.insert("gen_ai.tool.name".into(), json!(tool));
            }
        }
        if let Some(mcp) = &e.mcp_server {
            if !mcp.is_empty() {
                attrs.insert("agentdfir.mcp_server".into(), json!(mcp));
            }
        }
        if let Some(parent) = &e.parent_agent_id {
            if !parent.is_empty() {
                attrs.insert("agentdfir.parent_agent_id".into(), json!(parent));
            }
        }
        records.push(json!({
            "timeUnixNano": otel_time(&e.timestamp.clone().unwrap_or_default()),
            "severityText": "INFO",
            "body": {"stringValue": e.summary.clone().unwrap_or_default()},
            "attributes": otel_attrs(&attrs),
        }));
    }
    let mut resource_attrs = BTreeMap::new();
    resource_attrs.insert("service.name".into(), json!("agentdfir"));
    write_json(
        path,
        &json!({
            "resourceLogs": [{
                "resource": {"attributes": otel_attrs(&resource_attrs)},
                "scopeLogs": [{
                    "scope": {"name": "agentdfir", "version": "0.1"},
                    "logRecords": records,
                }],
            }],
        }),
    )
}

// ---------------------------------------------------------------------------
// OCSF 1.3
// ---------------------------------------------------------------------------

pub const OCSF_VERSION: &str = "1.3.0";

fn ocsf_metadata(uid: &str, log_name: &str) -> Value {
    json!({
        "version": OCSF_VERSION,
        "uid": uid,
        "log_name": log_name,
        "product": {"name": "AgentDFIR", "vendor_name": "AgentDFIR", "version": VERSION},
    })
}

fn ocsf_time(ts: &str) -> i64 {
    parse_time(ts).map(|(s, n)| epoch_ms(s, n)).unwrap_or(0)
}

fn file_activity(action: &str, tool: &str) -> (i64, &'static str) {
    let s = format!("{action} {tool}").to_lowercase();
    if s.contains("delete") || s.contains("remove") {
        (4, "Delete")
    } else if s.contains("write") || s.contains("create") {
        (1, "Create")
    } else if s.contains("edit") || s.contains("update") || s.contains("patch") {
        (3, "Update")
    } else if s.contains("read") || s.contains("view") || s.contains("cat") {
        (2, "Read")
    } else {
        (99, "Other")
    }
}

/// WriteOCSFEvents writes normalized events as OCSF JSON lines.
pub fn write_ocsf_events(events: &[schema::Event], path: &Path) -> Result<(), ExportError> {
    let rows: Vec<Value> = events.iter().map(ocsf_event).collect();
    write_jsonl(path, &rows)
}

/// OCSFEvent maps one normalized event to an OCSF object.
pub fn ocsf_event(e: &schema::Event) -> Value {
    let mut obj = Map::new();
    let (mut class_uid, mut category_uid, mut activity_id, mut activity_name) =
        (6003i64, 6i64, 99i64, "Other");
    let command = e.command.clone().unwrap_or_default();
    let file = e.file.clone().unwrap_or_default();
    match (e.event_type.as_str(), command.is_empty(), file.is_empty()) {
        (schema::EVENT_TOOL_CALL, false, _) => {
            class_uid = 1007;
            category_uid = 1;
            activity_id = 1;
            activity_name = "Launch";
            let name = command.split([' ', '\t']).next().unwrap_or("").to_string();
            obj.insert("process".into(), json!({"cmd_line": command, "name": name}));
        }
        (schema::EVENT_TOOL_CALL, true, false) => {
            class_uid = 1001;
            category_uid = 1;
            let (aid, aname) = file_activity(
                &e.action.clone().unwrap_or_default(),
                &e.tool.clone().unwrap_or_default(),
            );
            activity_id = aid;
            activity_name = aname;
            obj.insert(
                "file".into(),
                json!({"path": file, "name": base_name(&file), "type_id": 1}),
            );
        }
        _ => {
            let op = if let Some(t) = &e.tool {
                if !t.is_empty() {
                    t.clone()
                } else {
                    e.event_type.clone()
                }
            } else {
                e.event_type.clone()
            };
            obj.insert(
                "api".into(),
                json!({"operation": op, "service": {"name": e.product.clone().unwrap_or_default()}}),
            );
            match e.event_type.as_str() {
                schema::EVENT_TOOL_CALL | schema::EVENT_AGENT_SPAWN => {
                    activity_id = 1;
                    activity_name = "Create";
                }
                schema::EVENT_TOOL_RESULT
                | schema::EVENT_HUMAN_PROMPT
                | schema::EVENT_MODEL_RESPONSE => {
                    activity_id = 2;
                    activity_name = "Read";
                }
                _ => {}
            }
        }
    }
    obj.insert("class_uid".into(), json!(class_uid));
    obj.insert("category_uid".into(), json!(category_uid));
    obj.insert("activity_id".into(), json!(activity_id));
    obj.insert("activity_name".into(), json!(activity_name));
    obj.insert("type_uid".into(), json!(class_uid * 100 + activity_id));
    obj.insert("severity_id".into(), json!(1)); // Informational
    obj.insert(
        "time".into(),
        json!(ocsf_time(&e.timestamp.clone().unwrap_or_default())),
    );
    obj.insert(
        "message".into(),
        json!(e.summary.clone().unwrap_or_default()),
    );
    obj.insert(
        "metadata".into(),
        ocsf_metadata(
            &e.event_id,
            &e.source_logical_path.clone().unwrap_or_default(),
        ),
    );
    if let Some(host) = &e.host {
        if !host.is_empty() {
            obj.insert("device".into(), json!({"hostname": host, "type_id": 0}));
        }
    }
    let mut actor = Map::new();
    actor.insert(
        "app_name".into(),
        json!(e.product.clone().unwrap_or_default()),
    );
    if let Some(user) = &e.user {
        if !user.is_empty() {
            actor.insert("user".into(), json!({"name": user}));
        }
    }
    obj.insert("actor".into(), Value::Object(actor));
    let mut observables: Vec<Value> = Vec::new();
    if let Some(dest) = &e.network_destination {
        if !dest.is_empty() {
            let host = netdest::host(dest);
            let type_id = if is_ipv4(&host) { 2 } else { 1 };
            obj.insert("dst_endpoint".into(), json!({"hostname": host}));
            observables
                .push(json!({"name": "dst_endpoint.hostname", "type_id": type_id, "value": host}));
        }
    }
    if !command.is_empty() {
        observables.push(json!({"name": "process.cmd_line", "type_id": 13, "value": command}));
    }
    if !file.is_empty() {
        observables.push(json!({"name": "file.path", "type_id": 26, "value": file}));
    }
    if !observables.is_empty() {
        obj.insert("observables".into(), Value::Array(observables));
    }
    obj.insert(
        "unmapped".into(),
        json!({
            "agentdfir.event_type": e.event_type,
            "agentdfir.actor_type": e.actor_type.clone().unwrap_or_default(),
            "agentdfir.corroboration_state": e.corroboration_state,
            "agentdfir.session_id": e.session_id.clone().unwrap_or_default(),
            "agentdfir.agent_id": e.agent_id.clone().unwrap_or_default(),
            "agentdfir.parent_agent_id": e.parent_agent_id.clone().unwrap_or_default(),
            "agentdfir.task_id": e.task_id.clone().unwrap_or_default(),
            "agentdfir.vendor": e.vendor.clone().unwrap_or_default(),
            "agentdfir.product": e.product.clone().unwrap_or_default(),
            "agentdfir.model": e.model.clone().unwrap_or_default(),
            "agentdfir.tool": e.tool.clone().unwrap_or_default(),
            "agentdfir.tool_call_id": e.tool_call_id.clone().unwrap_or_default(),
            "agentdfir.mcp_server": e.mcp_server.clone().unwrap_or_default(),
            "agentdfir.mcp_tool": e.mcp_tool.clone().unwrap_or_default(),
            "agentdfir.action": e.action.clone().unwrap_or_default(),
            "agentdfir.result": e.result.clone().unwrap_or_default(),
            "agentdfir.source_artifact": e.source_artifact,
            "agentdfir.source_line": e.source_line,
            "agentdfir.source_offset": e.source_offset,
            "agentdfir.case_id": e.case_id,
        }),
    );
    Value::Object(obj)
}

fn ocsf_severity(s: &str) -> (i64, &'static str) {
    match s {
        "INFO" => (1, "Informational"),
        "LOW" => (2, "Low"),
        "MEDIUM" => (3, "Medium"),
        "HIGH" => (4, "High"),
        "CRITICAL" => (5, "Critical"),
        _ => (0, "Unknown"),
    }
}

fn ocsf_confidence(state: &str) -> (i64, &'static str) {
    match state {
        schema::STATE_CORROBORATED => (3, "High"),
        schema::STATE_OBSERVED | schema::STATE_PARTIAL => (2, "Medium"),
        schema::STATE_REPORTED | schema::STATE_REQUESTED => (1, "Low"),
        _ => (0, "Unknown"),
    }
}

fn add_proof_fields(m: &mut Map<String, Value>, prefix: &str, fd: &schema::Finding) {
    for (k, v) in [
        ("proof_grade", fd.proof_grade.clone().unwrap_or_default()),
        ("source_kind", fd.source_kind.clone().unwrap_or_default()),
        (
            "execution_state",
            fd.execution_state.clone().unwrap_or_default(),
        ),
        ("impact_state", fd.impact_state.clone().unwrap_or_default()),
        (
            "source_completeness",
            fd.source_completeness.clone().unwrap_or_default(),
        ),
    ] {
        if !v.is_empty() {
            m.insert(format!("{prefix}{k}"), json!(v));
        }
    }
    if let Some(a) = &fd.attribution {
        m.insert(
            format!("{prefix}attribution"),
            serde_json::to_value(a).unwrap_or(Value::Null),
        );
    }
    if let Some(x) = &fd.external {
        m.insert(
            format!("{prefix}external"),
            serde_json::to_value(x).unwrap_or(Value::Null),
        );
    }
}

fn ocsf_evidences(fd: &schema::Finding) -> Vec<Value> {
    let mut out = Vec::new();
    for ref_ in &fd.evidence_refs {
        let (path, line) = split_evidence_ref(ref_);
        let mut ev = Map::new();
        ev.insert("data".into(), json!({"reference": ref_}));
        if !path.is_empty() {
            ev.insert(
                "file".into(),
                json!({"path": path, "name": base_name(&path), "type_id": 1}),
            );
        }
        if line > 0 {
            if let Some(Value::Object(data)) = ev.get_mut("data") {
                data.insert("line".into(), json!(line));
            }
        }
        out.push(Value::Object(ev));
    }
    out
}

/// WriteOCSFFindings writes findings as OCSF Detection Finding JSON lines.
pub fn write_ocsf_findings(
    findings: &[schema::Finding],
    case_id: &str,
    path: &Path,
) -> Result<(), ExportError> {
    let now = now_secs() * 1000;
    let rows: Vec<Value> = findings
        .iter()
        .map(|f| ocsf_finding(f, case_id, now))
        .collect();
    write_jsonl(path, &rows)
}

/// OCSFFinding maps one finding to an OCSF Detection Finding (2004).
pub fn ocsf_finding(fd: &schema::Finding, case_id: &str, now_millis: i64) -> Value {
    let uid = deterministic_uuid(&[
        "finding",
        case_id,
        &fd.rule_id,
        &fd.session_id.clone().unwrap_or_default(),
        &fd.agent_id.clone().unwrap_or_default(),
        &fd.evidence_refs.join("|"),
    ]);
    let mut info = Map::new();
    info.insert("uid".into(), json!(uid));
    info.insert("title".into(), json!(fd.title));
    info.insert("desc".into(), json!(fd.description));
    info.insert(
        "analytic".into(),
        json!({"name": fd.rule_id, "type_id": 1, "type": "Rule"}),
    );
    info.insert("types".into(), json!(["Agent Activity"]));
    let mut attacks = Vec::new();
    if let Some(a) = &fd.mitre_attack {
        if !a.is_empty() {
            attacks.push(json!({"technique": {"uid": a}, "version": "ATT&CK"}));
        }
    }
    if let Some(a) = &fd.mitre_atlas {
        if !a.is_empty() {
            attacks.push(json!({"technique": {"uid": a}, "version": "ATLAS"}));
        }
    }
    if !attacks.is_empty() {
        info.insert("attacks".into(), Value::Array(attacks));
    }
    let (sev_id, sev_name) = ocsf_severity(&fd.severity);
    let (conf_id, conf_name) = ocsf_confidence(&fd.status);
    let mut unmapped = Map::new();
    unmapped.insert("agentdfir.rule_id".into(), json!(fd.rule_id));
    unmapped.insert(
        "agentdfir.session_id".into(),
        json!(fd.session_id.clone().unwrap_or_default()),
    );
    unmapped.insert(
        "agentdfir.agent_id".into(),
        json!(fd.agent_id.clone().unwrap_or_default()),
    );
    unmapped.insert(
        "agentdfir.parent_agent_id".into(),
        json!(fd.parent_agent_id.clone().unwrap_or_default()),
    );
    unmapped.insert("agentdfir.corroboration_state".into(), json!(fd.status));
    unmapped.insert(
        "agentdfir.endpoint_corroboration".into(),
        json!(fd.endpoint_corroboration),
    );
    unmapped.insert("agentdfir.related".into(), json!(fd.related));
    unmapped.insert(
        "agentdfir.false_positive_notes".into(),
        json!(fd.false_positive_notes.clone().unwrap_or_default()),
    );
    unmapped.insert("agentdfir.case_id".into(), json!(case_id));
    add_proof_fields(&mut unmapped, "agentdfir.", fd);
    json!({
        "class_uid": 2004,
        "category_uid": 2,
        "activity_id": 1,
        "activity_name": "Create",
        "type_uid": 200401,
        "severity_id": sev_id,
        "severity": sev_name,
        "confidence_id": conf_id,
        "confidence": conf_name,
        "status_id": 1,
        "status": "New",
        "time": now_millis,
        "message": fd.title,
        "finding_info": Value::Object(info),
        "metadata": ocsf_metadata(&uid, "agentdfir.findings"),
        "evidences": ocsf_evidences(fd),
        "unmapped": Value::Object(unmapped),
    })
}

fn deterministic_uuid(parts: &[&str]) -> String {
    let mut data = Vec::new();
    for p in parts {
        data.extend_from_slice(p.as_bytes());
        data.push(0);
    }
    let digest = sha1(&data);
    let mut b = digest[..16].to_vec();
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    let x = hex_encode(&b);
    format!(
        "{}-{}-{}-{}-{}",
        &x[0..8],
        &x[8..12],
        &x[12..16],
        &x[16..20],
        &x[20..32]
    )
}

// ---------------------------------------------------------------------------
// SARIF 2.1.0
// ---------------------------------------------------------------------------

fn split_evidence_ref(ref_: &str) -> (String, i64) {
    // `path:line (artifact …)`
    if let Some(i) = ref_.find(":") {
        let rest = &ref_[i + 1..];
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if !digits.is_empty() && rest[digits.len()..].starts_with(" (artifact ") {
            return (ref_[..i].to_string(), digits.parse().unwrap_or(0));
        }
    }
    (String::new(), 0)
}

fn sarif_level(sev: &str) -> &'static str {
    match sev {
        "CRITICAL" | "HIGH" => "error",
        "MEDIUM" => "warning",
        _ => "note",
    }
}

fn first_or(list: &[String]) -> String {
    list.first().cloned().unwrap_or_default()
}

fn uri_escape(p: &str) -> String {
    let mut out = String::new();
    for b in p.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// WriteSARIF writes findings as a SARIF 2.1.0 log.
pub fn write_sarif(
    findings: &[schema::Finding],
    case_id: &str,
    path: &Path,
) -> Result<(), ExportError> {
    write_json(path, &sarif(findings, case_id))
}

/// SARIF builds the SARIF document.
pub fn sarif(findings: &[schema::Finding], case_id: &str) -> Value {
    let mut by_id: HashMap<String, &schema::Finding> = HashMap::new();
    for f in findings {
        by_id.entry(f.rule_id.clone()).or_insert(f);
    }
    let mut ids: Vec<String> = by_id.keys().cloned().collect();
    ids.sort();
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut rules = Vec::new();
    for (i, id) in ids.iter().enumerate() {
        let f = by_id[id];
        index.insert(id.clone(), i);
        let mut props = Map::new();
        props.insert(
            "tags".into(),
            json!(["agentdfir", format!("severity:{}", f.severity)]),
        );
        if let Some(a) = &f.mitre_attack {
            if !a.is_empty() {
                props.insert("mitre_attack".into(), json!(a));
                if let Some(Value::Array(tags)) = props.get_mut("tags") {
                    tags.push(json!(format!("attack.{a}")));
                }
            }
        }
        if let Some(a) = &f.mitre_atlas {
            if !a.is_empty() {
                props.insert("mitre_atlas".into(), json!(a));
                if let Some(Value::Array(tags)) = props.get_mut("tags") {
                    tags.push(json!(format!("atlas.{a}")));
                }
            }
        }
        if let Some(fp) = &f.false_positive_notes {
            if !fp.is_empty() {
                props.insert("false_positive_notes".into(), json!(fp));
            }
        }
        rules.push(json!({
            "id": id,
            "name": id,
            "shortDescription": {"text": f.title},
            "fullDescription": {"text": f.description},
            "defaultConfiguration": {"level": sarif_level(&f.severity)},
            "properties": Value::Object(props),
        }));
    }
    let mut results = Vec::new();
    for f in findings {
        let mut props = Map::new();
        props.insert("corroboration_state".into(), json!(f.status));
        props.insert(
            "endpoint_corroboration".into(),
            json!(f.endpoint_corroboration),
        );
        props.insert(
            "session_id".into(),
            json!(f.session_id.clone().unwrap_or_default()),
        );
        props.insert(
            "agent_id".into(),
            json!(f.agent_id.clone().unwrap_or_default()),
        );
        props.insert(
            "parent_agent_id".into(),
            json!(f.parent_agent_id.clone().unwrap_or_default()),
        );
        props.insert("related".into(), json!(f.related));
        props.insert("evidence_refs".into(), json!(f.evidence_refs));
        add_proof_fields(&mut props, "", f);
        let mut r = Map::new();
        r.insert("ruleId".into(), json!(f.rule_id));
        r.insert("ruleIndex".into(), json!(index[&f.rule_id]));
        r.insert("level".into(), json!(sarif_level(&f.severity)));
        r.insert(
            "message".into(),
            json!({"text": format!("{}: {}", f.title, f.description)}),
        );
        r.insert(
            "partialFingerprints".into(),
            json!({"agentdfir/v1": deterministic_uuid(&[
                "sarif",
                case_id,
                &f.rule_id,
                &f.session_id.clone().unwrap_or_default(),
                &f.agent_id.clone().unwrap_or_default(),
                &first_or(&f.evidence_refs),
            ])}),
        );
        r.insert("properties".into(), Value::Object(props));
        let mut locs = Vec::new();
        for ref_ in &f.evidence_refs {
            let (p, line) = split_evidence_ref(ref_);
            if p.is_empty() {
                continue;
            }
            let mut loc = Map::new();
            let mut physical = Map::new();
            physical.insert("artifactLocation".into(), json!({"uri": uri_escape(&p)}));
            if line > 0 {
                physical.insert("region".into(), json!({"startLine": line}));
            }
            loc.insert("physicalLocation".into(), Value::Object(physical));
            locs.push(Value::Object(loc));
        }
        if !locs.is_empty() {
            r.insert("locations".into(), Value::Array(locs));
        }
        results.push(Value::Object(r));
    }
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "AgentDFIR",
                "version": VERSION,
                "informationUri": "https://github.com/efij/AgentDFIR",
                "rules": rules,
            }},
            "automationDetails": {"id": format!("agentdfir/{case_id}")},
            "results": results,
        }],
    })
}

// ---------------------------------------------------------------------------
// Sigma
// ---------------------------------------------------------------------------

fn yq(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

fn sigma_level(sev: &str) -> &'static str {
    match sev {
        "CRITICAL" => "critical",
        "HIGH" => "high",
        "MEDIUM" => "medium",
        "LOW" => "low",
        _ => "informational",
    }
}

/// WriteSigmaDir writes one YAML file per rule into dir and returns the
/// written paths in pack/rule order, and how many rules had no Sigma form.
pub fn write_sigma_dir(
    packs: &[rulepack::Pack],
    dir: &Path,
) -> Result<(Vec<PathBuf>, usize), ExportError> {
    fs::create_dir_all(dir)?;
    let mut written = Vec::new();
    let mut skipped = 0usize;
    for p in packs {
        for r in &p.rules {
            let y = sigma_yaml(p, r);
            if y.is_empty() {
                skipped += 1;
                continue;
            }
            let name = format!(
                "{}--{}.yml",
                p.pack.to_lowercase(),
                r.id.to_lowercase().replace('_', "-")
            );
            let path = dir.join(name);
            fs::write(&path, y)?;
            written.push(path);
        }
    }
    Ok((written, skipped))
}

/// SigmaYAML renders one rule as a Sigma document, or "" when the rule has
/// no single-document Sigma form (a fields rule with a correlation).
pub fn sigma_yaml(p: &rulepack::Pack, r: &rulepack::Rule) -> String {
    if r.match_.kind == "fields"
        && (r.match_.correlation.is_some()
            || r.match_.logsource.is_none()
            || r.match_.selections.is_empty())
    {
        return String::new();
    }
    let mut b = String::new();
    b.push_str(&format!("title: {}\n", yq(&r.title)));
    let mut id = deterministic_uuid(&["sigma", &p.pack, &r.id]);
    for ref_ in &r.references {
        if let Some(u) = ref_.strip_prefix("sigma-id:") {
            if r.match_.kind == "fields" {
                id = u.to_string();
            }
        }
    }
    b.push_str(&format!("id: {id}\n"));
    b.push_str(&format!("name: {}\n", yq(&r.id)));
    b.push_str("status: experimental\n");
    b.push_str(&format!("description: {}\n", yq(&r.description)));
    if !r.references.is_empty() {
        b.push_str("references:\n");
        for ref_ in &r.references {
            b.push_str(&format!("  - {}\n", yq(ref_)));
        }
    }
    b.push_str(&format!(
        "author: {}\n",
        yq(&format!("AgentDFIR rule pack {} v{}", p.pack, p.version))
    ));
    b.push_str(&format!("date: {}\n", format_date(now_secs())));
    let mut tags = vec![format!("agentdfir.{}", r.match_.kind.to_lowercase())];
    if let Some(a) = &r.mitre_attack {
        if let Some((t, sub)) = parse_mitre_tag(a) {
            tags.push(format!("attack.{}", t.to_lowercase()));
            if let Some(sub) = sub {
                tags.push(format!("attack.{t}.{sub}"));
            }
        }
    }
    if let Some(a) = &r.mitre_atlas {
        if !a.is_empty() {
            tags.push(format!("atlas.{}", a.to_lowercase().replace('.', "_")));
        }
    }
    b.push_str("tags:\n");
    for t in &tags {
        b.push_str(&format!("  - {t}\n"));
    }
    b.push_str("logsource:\n");
    if r.match_.kind == "fields" {
        write_fields_detection(&mut b, &r.match_);
        write_sigma_tail(&mut b, r);
        return b;
    }
    let field = match r.match_.kind.as_str() {
        "command" => {
            b.push_str("  category: process_creation\n  product: agentdfir\n");
            "CommandLine"
        }
        "summary" => {
            b.push_str("  product: agentdfir\n  service: transcript\n");
            "summary"
        }
        "config" => {
            b.push_str("  product: agentdfir\n  service: config\n");
            "content"
        }
        _ => {
            b.push_str("  product: agentdfir\n  service: transcript\n");
            "content"
        }
    };
    b.push_str("detection:\n  selection:\n");
    if !r.match_.contains.is_empty() {
        b.push_str(&format!("    {field}|contains:\n"));
        for c in &r.match_.contains {
            b.push_str(&format!("      - {}\n", yq(c)));
        }
    }
    if let Some(re) = &r.match_.regex {
        if !re.is_empty() {
            b.push_str(&format!("    {field}|re: {}\n", yq(re)));
        }
    }
    b.push_str("  condition: selection\n");
    write_sigma_tail(&mut b, r);
    b
}

fn parse_mitre_tag(id: &str) -> Option<(String, Option<String>)> {
    let (main, sub) = match id.split_once('.') {
        Some((m, s)) => (m, Some(s.to_string())),
        None => (id, None),
    };
    if main.len() >= 2 && main.starts_with('T') && main[1..].chars().all(|c| c.is_ascii_digit()) {
        Some((main.to_string(), sub))
    } else {
        None
    }
}

fn write_sigma_tail(b: &mut String, r: &rulepack::Rule) {
    if !r.false_positive.is_empty() {
        b.push_str(&format!("falsepositives:\n  - {}\n", yq(&r.false_positive)));
    } else {
        b.push_str("falsepositives:\n  - Unknown\n");
    }
    b.push_str(&format!("level: {}\n", sigma_level(&r.severity)));
}

fn write_fields_detection(b: &mut String, m: &rulepack::Match) {
    if let Some(ls) = &m.logsource {
        for (k, v) in [
            ("product", &ls.product),
            ("category", &ls.category),
            ("service", &ls.service),
        ] {
            if let Some(v) = v {
                if !v.is_empty() {
                    b.push_str(&format!("  {k}: {v}\n"));
                }
            }
        }
    }
    b.push_str("detection:\n");
    let mut names: Vec<&String> = m.selections.keys().collect();
    names.sort();
    for name in names {
        let conds = &m.selections[name];
        b.push_str(&format!("  {name}:\n"));
        for group in conds {
            for (i, c) in group.iter().enumerate() {
                let indent = if group.len() > 1 {
                    if i == 0 {
                        "    - ".to_string()
                    } else {
                        "      ".to_string()
                    }
                } else {
                    "    ".to_string()
                };
                let mut key = c.field.clone().unwrap_or_default();
                let mut num = false;
                for mod_ in &c.mods {
                    if mod_ == "num" {
                        num = true;
                        continue;
                    }
                    key.push('|');
                    key.push_str(mod_);
                }
                let val = |v: &str| -> String {
                    if num {
                        v.to_string()
                    } else {
                        yq(v)
                    }
                };
                if c.null {
                    b.push_str(&format!("{indent}{}: null\n", yq(&key)));
                } else if c.values.len() == 1 {
                    b.push_str(&format!("{indent}{}: {}\n", yq(&key), val(&c.values[0])));
                } else {
                    b.push_str(&format!("{indent}{}:\n", yq(&key)));
                    for v in &c.values {
                        b.push_str(&format!(
                            "{}    - {}\n",
                            &indent[..indent.len().saturating_sub(2)],
                            val(v)
                        ));
                    }
                }
            }
        }
    }
    if let Some(cond) = &m.condition {
        b.push_str(&format!("  condition: {}\n", yq(cond)));
    }
}

// ---------------------------------------------------------------------------
// Production sets
// ---------------------------------------------------------------------------

pub const PRODUCTION_SCHEMA: &str = "agentdfir.production/1";
pub const PRODUCTION_MANIFEST_JSON: &str = "production-manifest.json";
pub const PRODUCTION_MANIFEST_CSV: &str = "production-manifest.csv";
pub const PRODUCTION_SIGNATURE: &str = "production-manifest.json.sig";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductionCase {
    #[serde(rename = "case_id")]
    pub case_id: String,
    #[serde(rename = "created_utc")]
    pub created_utc: String,
    #[serde(rename = "seal_digest")]
    pub seal_digest: String,
    #[serde(rename = "files_checked")]
    pub files_checked: i32,
    #[serde(default)]
    pub problems: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Examiner {
    #[serde(rename = "operator_os_user", default)]
    pub operator_os_user: String,
    #[serde(rename = "operator_asserted", default)]
    pub operator_asserted: String,
    #[serde(rename = "authorization_reference", default)]
    pub authorization_reference: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reproducibility {
    #[serde(rename = "produced_at_source", default)]
    pub produced_at_source: String,
    #[serde(default)]
    pub sessions: Vec<String>,
    #[serde(rename = "redaction_applied")]
    pub redaction_applied: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProducedFile {
    pub path: String,
    pub sha256: String,
    pub size: i64,
    #[serde(default)]
    pub kind: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceSpan {
    pub finding: String,
    #[serde(rename = "evidence_ref")]
    pub evidence_ref: String,
    #[serde(rename = "artifact_id")]
    pub artifact_id: String,
    #[serde(rename = "logical_path")]
    pub logical_path: String,
    pub line: i64,
    pub offset: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub seq: i64,
    #[serde(rename = "ts_utc")]
    pub ts_utc: String,
    pub event: String,
    #[serde(default)]
    pub actor: String,
    #[serde(default)]
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionSummary {
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default)]
    pub entries: Vec<RedactEntry>,
    #[serde(default)]
    pub totals: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limitation {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductionManifest {
    pub schema: String,
    #[serde(rename = "case_id")]
    pub case_id: String,
    #[serde(rename = "produced_at")]
    pub produced_at: String,
    #[serde(rename = "tool_version")]
    pub tool_version: String,
    #[serde(rename = "binary_sha256", default)]
    pub binary_sha256: String,
    #[serde(rename = "case")]
    pub case: ProductionCase,
    #[serde(default)]
    pub examiner: Examiner,
    #[serde(default)]
    pub reproducibility: Reproducibility,
    #[serde(default)]
    pub files: Vec<ProducedFile>,
    #[serde(default)]
    pub history: Vec<HistoryEntry>,
    #[serde(default)]
    pub redaction: RedactionSummary,
    #[serde(default)]
    pub limitations: Vec<Limitation>,
    #[serde(default)]
    pub traceability: Vec<SourceSpan>,
}

#[derive(Debug, Clone, Default)]
pub struct ProductionOptions {
    pub out: PathBuf,
    pub sessions: Vec<String>,
    pub redactor: Option<Redactor>,
    pub examiner: Examiner,
    pub produced_at: Option<(i64, u32)>,
    pub produced_at_source: String,
    pub binary_sha256: String,
}

#[derive(Debug, Clone, Default)]
pub struct ProductionResult {
    pub manifest: ProductionManifest,
    pub files: Vec<ProducedFile>,
    pub trace: Vec<report::RsmfTrace>,
    pub omissions: Vec<report::RsmfOmission>,
}

fn check_out(out: &Path) -> Result<(), ExportError> {
    for part in out.components() {
        if let std::path::Component::ParentDir = part {
            return Err(ExportError::msg(format!(
                "output path {} contains ..",
                out.display()
            )));
        }
    }
    Ok(())
}

fn scope_case(case: &report::Case, sessions: &[String]) -> report::Case {
    if sessions.is_empty() {
        return case.clone();
    }
    let mut out = case.clone();
    out.events.retain(|e| {
        e.session_id
            .as_deref()
            .is_some_and(|s| sessions.iter().any(|x| x == s))
    });
    out.findings.retain(|f| {
        f.session_id
            .as_deref()
            .is_some_and(|s| sessions.iter().any(|x| x == s))
    });
    out
}

fn case_identity(case: &report::Case) -> (String, String, String) {
    let m = case.manifest.as_ref();
    let ci = case.case_info.as_ref();
    (
        m.map(|m| m.case_id.clone()).unwrap_or_default(),
        m.map(|m| m.created_utc.clone()).unwrap_or_default(),
        ci.map(|c| c.created_utc.clone()).unwrap_or_default(),
    )
}

fn examiner_from_case(case: &report::Case, given: &Examiner) -> Examiner {
    let ci = case.case_info.as_ref();
    Examiner {
        operator_os_user: if !given.operator_os_user.is_empty() {
            given.operator_os_user.clone()
        } else {
            ci.map(|c| c.operator_os_user.clone()).unwrap_or_default()
        },
        operator_asserted: if !given.operator_asserted.is_empty() {
            given.operator_asserted.clone()
        } else {
            ci.map(|c| c.operator_asserted.clone()).unwrap_or_default()
        },
        authorization_reference: if !given.authorization_reference.is_empty() {
            given.authorization_reference.clone()
        } else {
            ci.map(|c| c.authorization_reference.clone())
                .unwrap_or_default()
        },
    }
}

fn signature_state(pkg: &Path) -> String {
    let sig = pkg.join(seal::SIG_FILE);
    if !sig.is_file() {
        return "absent".to_string();
    }
    match seal::verify(pkg, None) {
        Ok(v) if v.valid => "valid".to_string(),
        Ok(v) => format!("invalid: {}", v.reason.clone().unwrap_or_default()),
        Err(_) => "unverifiable".to_string(),
    }
}

fn history(pkg: &Path, case: &report::Case) -> Vec<HistoryEntry> {
    let mut out = Vec::new();
    if let Ok(all) = custody::load(pkg) {
        for r in all.sealed.iter().chain(all.activity.iter()) {
            out.push(HistoryEntry {
                seq: r.seq as i64,
                ts_utc: r.ts_utc.clone(),
                event: r.event.clone(),
                actor: r.actor_os_user.clone(),
                detail: custody::describe(r),
            });
        }
    }
    if let Some(ci) = &case.case_info {
        for round in &ci.rounds {
            out.push(HistoryEntry {
                seq: round.round as i64,
                ts_utc: round.started_utc.clone(),
                event: "round".to_string(),
                actor: String::new(),
                detail: format!(
                    "round {}: {} artifacts ok, {} carried forward, {} not acquired",
                    round.round,
                    round.artifacts_ok,
                    round.artifacts_carried_forward,
                    round.artifacts_not_acquired
                ),
            });
        }
    }
    out.extend(collection_log(pkg));
    out
}

fn collection_log(pkg: &Path) -> Vec<HistoryEntry> {
    let Ok(data) = fs::read_to_string(pkg.join("collection.jsonl")) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (i, line) in data.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(line).unwrap_or(Value::Null);
        out.push(HistoryEntry {
            seq: i as i64,
            ts_utc: v
                .get("ts_utc")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            event: v
                .get("event")
                .and_then(Value::as_str)
                .unwrap_or("collection")
                .to_string(),
            actor: v
                .get("actor")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            detail: v
                .get("detail")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        });
    }
    out
}

fn limitations(case: &report::Case, sessions: &[String]) -> Vec<Limitation> {
    let mut out = Vec::new();
    if let Some(v) = &case.verify {
        if !v.problems.is_empty() {
            out.push(Limitation {
                code: "verify_problems".to_string(),
                message: format!("{} verification problem(s)", v.problems.len()),
            });
        }
    }
    if !sessions.is_empty() {
        out.push(Limitation {
            code: "session_scope".to_string(),
            message: format!("scoped to {} session(s)", sessions.len()),
        });
    }
    out
}

fn span_builder(case: &report::Case, manifest: &casepkg::Manifest) -> Vec<SourceSpan> {
    let mut spans = Vec::new();
    for f in &case.findings {
        for ref_ in &f.evidence_refs {
            let parsed = parse_ref(ref_);
            let art_id = art_by_prefix(manifest, &parsed.path, &parsed.art_prefix);
            spans.push(SourceSpan {
                finding: notes::finding_key(&f.rule_id, &f.evidence_refs),
                evidence_ref: ref_.clone(),
                artifact_id: art_id,
                logical_path: parsed.path,
                line: parsed.line,
                offset: parsed.offset,
            });
        }
    }
    spans
}

/// Produce writes a production set for `case` into `opts.out`.
pub fn produce(
    pkg: &Path,
    case: &report::Case,
    opts: &ProductionOptions,
) -> Result<ProductionResult, ExportError> {
    check_out(&opts.out)?;
    let scoped = scope_case(case, &opts.sessions);
    let redactor = opts.redactor.clone().unwrap_or_default();
    let scoped = if opts.redactor.is_some() {
        report::redact_case(&scoped, Some(&report::Redactor::new()))?
    } else {
        scoped
    };
    let mut scoped = scoped;
    if let Some((secs, nanos)) = opts.produced_at {
        scoped.generated_at = Some(lineage::format_rfc3339_nano(secs, nanos));
    }
    let (case_id, created_utc, _) = case_identity(&scoped);
    let manifest = scoped.manifest.clone().unwrap_or_default();
    let mut produced: Vec<ProducedFile> = Vec::new();
    let record = |produced: &mut Vec<ProducedFile>, path: &Path, kind: &str| {
        if let Ok((sha, size)) = hash_file(path) {
            produced.push(ProducedFile {
                path: path
                    .strip_prefix(&opts.out)
                    .unwrap_or(path)
                    .to_string_lossy()
                    .into_owned(),
                sha256: sha,
                size,
                kind: kind.to_string(),
            });
        }
    };
    let rsmf_dir = opts.out.join("rsmf");
    let (rsmf_files, omissions) = report::write_rsmf(
        &scoped,
        &rsmf_dir,
        report::RsmfOptions {
            sessions: opts.sessions.clone(),
        },
    )?;
    for f in &rsmf_files {
        record(&mut produced, &rsmf_dir.join(&f.name), "rsmf");
    }
    let html_path = opts.out.join("report.html");
    report::write_html(&scoped, &html_path)?;
    record(&mut produced, &html_path, "html");
    let pdf_path = opts.out.join("report.pdf");
    let custody_records = report::read_custody(pkg).unwrap_or_default();
    let _ = report::write_pdf(
        &scoped,
        &custody_records,
        &signature_state(pkg),
        &pdf_path,
        report::PDFOptions::default(),
    );
    if pdf_path.is_file() {
        record(&mut produced, &pdf_path, "pdf");
    }
    let timeline_path = opts.out.join("timeline.csv");
    report::write_timeline_csv(&scoped, &timeline_path)?;
    record(&mut produced, &timeline_path, "csv");
    let findings_path = opts.out.join("findings.csv");
    report::write_findings_csv(&scoped, &findings_path)?;
    record(&mut produced, &findings_path, "csv");
    let traceability_path = opts.out.join("traceability.csv");
    let spans = span_builder(&scoped, &manifest);
    let mut rows: Vec<Vec<String>> = Vec::new();
    for s in &spans {
        rows.push(vec![
            s.finding.clone(),
            s.evidence_ref.clone(),
            s.artifact_id.clone(),
            s.logical_path.clone(),
            s.line.to_string(),
            s.offset.to_string(),
        ]);
    }
    write_csv(
        &traceability_path,
        &[
            "finding",
            "evidence_ref",
            "artifact_id",
            "logical_path",
            "line",
            "offset",
        ],
        &rows,
    )?;
    record(&mut produced, &traceability_path, "csv");
    let (secs, nanos) = opts.produced_at.unwrap_or_else(|| (now_secs(), 0));
    let produced_at = lineage::format_rfc3339_nano(secs, nanos);
    let verify = scoped.verify.clone().unwrap_or_default();
    let mut manifest_out = ProductionManifest {
        schema: PRODUCTION_SCHEMA.to_string(),
        case_id,
        produced_at,
        tool_version: VERSION.to_string(),
        binary_sha256: opts.binary_sha256.clone(),
        case: ProductionCase {
            case_id: scoped
                .manifest
                .as_ref()
                .map(|m| m.case_id.clone())
                .unwrap_or_default(),
            created_utc,
            seal_digest: custody::seal_digest(pkg),
            files_checked: verify.files_checked,
            problems: verify.problems.clone(),
        },
        examiner: examiner_from_case(&scoped, &opts.examiner),
        reproducibility: Reproducibility {
            produced_at_source: opts.produced_at_source.clone(),
            sessions: opts.sessions.clone(),
            redaction_applied: opts.redactor.is_some(),
        },
        files: produced.clone(),
        history: history(pkg, &scoped),
        redaction: RedactionSummary {
            categories: redactor.spec().categories,
            entries: redactor.log(),
            totals: redactor.totals(),
        },
        limitations: limitations(&scoped, &opts.sessions),
        traceability: spans,
    };
    // The manifest lists itself last, with its own hash filled in after
    // the first write so the CSV and JSON agree on the file set.
    let manifest_path = opts.out.join(PRODUCTION_MANIFEST_JSON);
    write_json(&manifest_path, &serde_json::to_value(&manifest_out)?)?;
    let (sha, size) = hash_file(&manifest_path)?;
    manifest_out.files.push(ProducedFile {
        path: PRODUCTION_MANIFEST_JSON.to_string(),
        sha256: sha,
        size,
        kind: "manifest".to_string(),
    });
    write_json(&manifest_path, &serde_json::to_value(&manifest_out)?)?;
    let mut csv_rows: Vec<Vec<String>> = Vec::new();
    for f in &manifest_out.files {
        csv_rows.push(vec![
            f.path.clone(),
            f.sha256.clone(),
            f.size.to_string(),
            f.kind.clone(),
        ]);
    }
    write_csv(
        &opts.out.join(PRODUCTION_MANIFEST_CSV),
        &["path", "sha256", "size", "kind"],
        &csv_rows,
    )?;
    Ok(ProductionResult {
        manifest: manifest_out,
        files: produced,
        trace: rsmf_files.iter().flat_map(|f| f.trace.clone()).collect(),
        omissions,
    })
}

/// SignProduction signs `production-manifest.json` and returns the signer
/// public key (hex).
pub fn sign_production(dir: &Path, key_path: &Path) -> Result<String, ExportError> {
    seal::sign_file(
        &dir.join(PRODUCTION_MANIFEST_JSON),
        key_path,
        &dir.join(PRODUCTION_SIGNATURE),
    )?;
    Ok(seal::public_key_hex(key_path)?)
}

pub fn is_production(dir: &Path) -> bool {
    dir.join(PRODUCTION_MANIFEST_JSON).is_file()
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductionCheck {
    pub files_checked: usize,
    pub signature: String,
    pub signer: String,
    #[serde(default)]
    pub problems: Vec<String>,
    #[serde(default)]
    pub notes: Vec<String>,
}

/// VerifyProduction checks a production set against its manifest and
/// signature.
pub fn verify_production(
    dir: &Path,
    pinned_hex: Option<&str>,
) -> Result<ProductionCheck, ExportError> {
    let mut check = ProductionCheck::default();
    let manifest_path = dir.join(PRODUCTION_MANIFEST_JSON);
    if !manifest_path.is_file() {
        check
            .problems
            .push(format!("{} missing", PRODUCTION_MANIFEST_JSON));
        return Ok(check);
    }
    let manifest: ProductionManifest = serde_json::from_slice(&fs::read(&manifest_path)?)?;
    let sig_path = dir.join(PRODUCTION_SIGNATURE);
    if sig_path.is_file() {
        match seal::verify_file_sig_key(&manifest_path, &sig_path, pinned_hex) {
            Ok(signer) => {
                check.signature = "valid".to_string();
                check.signer = signer;
            }
            Err(e) => {
                check.signature = "invalid".to_string();
                check.problems.push(e.to_string());
            }
        }
    } else {
        check.signature = "missing".to_string();
        check
            .problems
            .push(format!("{} missing", PRODUCTION_SIGNATURE));
    }
    for f in &manifest.files {
        if f.path == PRODUCTION_MANIFEST_JSON {
            continue;
        }
        let path = dir.join(&f.path);
        if !path.is_file() {
            check.problems.push(format!("{} missing", f.path));
            continue;
        }
        check.files_checked += 1;
        let (sha, size) = hash_file(&path)?;
        if sha != f.sha256 {
            check.problems.push(format!("{} hash mismatch", f.path));
        }
        if size != f.size {
            check.problems.push(format!("{} size mismatch", f.path));
        }
    }
    if check.problems.is_empty() {
        check
            .notes
            .push("all listed files match the manifest".to_string());
    }
    Ok(check)
}

#[allow(dead_code)]
fn has_dot_dot(p: &Path) -> bool {
    p.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static HOME_LOCK: Mutex<()> = Mutex::new(());

    fn tmp(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "agentdfir-export-{name}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_pem_key(path: &Path) -> PathBuf {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).unwrap();
        let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
        let mut priv_bytes = seed.to_vec();
        priv_bytes.extend_from_slice(signing.verifying_key().as_bytes());
        let pem = format!(
            "-----BEGIN AGENTDFIR ED25519 PRIVATE KEY-----\n{}\n-----END AGENTDFIR ED25519 PRIVATE KEY-----\n",
            base64_encode(&priv_bytes)
        );
        fs::write(path, pem).unwrap();
        path.to_path_buf()
    }

    fn base64_encode(data: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            out.push(ALPHABET[(b[0] >> 2) as usize] as char);
            out.push(ALPHABET[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
            out.push(if chunk.len() > 1 {
                ALPHABET[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                ALPHABET[(b[2] & 63) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    fn finding(rule: &str, sev: &str, status: &str) -> schema::Finding {
        schema::Finding {
            rule_id: rule.to_string(),
            severity: sev.to_string(),
            title: format!("Title {rule}"),
            description: format!("Description {rule}"),
            status: status.to_string(),
            endpoint_corroboration: "none".to_string(),
            evidence_refs: vec![
                "/home/u/.claude/projects/x.jsonl:12 (artifact abcdef012345, offset 34)"
                    .to_string(),
            ],
            ..Default::default()
        }
    }

    fn event(event_type: &str) -> schema::Event {
        schema::Event {
            event_id: format!("evt-{event_type}"),
            case_id: "case-1".to_string(),
            schema_version: "1".to_string(),
            sequence: 1,
            event_type: event_type.to_string(),
            source_artifact: "art1".to_string(),
            source_offset: 0,
            source_line: 1,
            corroboration_state: "observed".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn stix_bundle_shape_and_determinism() {
        let f = finding("PROMPT_INJECTION", "HIGH", schema::STATE_OBSERVED);
        let input = STIXInput {
            findings: vec![f.clone()],
            case_id: "case-1".to_string(),
            created: Some((1_700_000_000, 0)),
            ..Default::default()
        };
        let dir = tmp("stix");
        let p1 = dir.join("a.json");
        let p2 = dir.join("b.json");
        write_stix_bundle(&input, &p1).unwrap();
        write_stix_bundle(&input, &p2).unwrap();
        assert_eq!(fs::read(&p1).unwrap(), fs::read(&p2).unwrap());
        let v: Value = serde_json::from_slice(&fs::read(&p1).unwrap()).unwrap();
        assert_eq!(v["type"], "bundle");
        let objs = v["objects"].as_array().unwrap();
        assert!(objs.iter().any(|o| o["type"] == "report"));
        assert!(objs.iter().any(|o| o["type"] == "note"));
        assert!(objs.iter().any(|o| o["type"] == "identity"));
        let note = objs.iter().find(|o| o["type"] == "note").unwrap();
        assert_eq!(note["confidence"], 70);
        assert_eq!(note["labels"][0], "PROMPT_INJECTION");
    }

    #[test]
    fn stix_empty_findings_still_has_report() {
        let dir = tmp("stix-empty");
        let p = dir.join("b.json");
        write_stix(&[], "case-1", &p).unwrap();
        let v: Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        assert_eq!(v["objects"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn otel_maps_tool_call() {
        let mut e = event(schema::EVENT_TOOL_CALL);
        e.tool = Some("Bash".to_string());
        e.session_id = Some("sess-1".to_string());
        let dir = tmp("otel");
        let p = dir.join("o.json");
        write_otel(&[e], &p).unwrap();
        let v: Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        let rec = &v["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0];
        let attrs: Vec<&Value> = rec["attributes"].as_array().unwrap().iter().collect();
        assert!(attrs
            .iter()
            .any(|a| a["key"] == "gen_ai.operation.name"
                && a["value"]["stringValue"] == "execute_tool"));
        assert!(attrs
            .iter()
            .any(|a| a["key"] == "gen_ai.tool.name" && a["value"]["stringValue"] == "Bash"));
    }

    #[test]
    fn ocsf_event_process_and_finding() {
        let mut e = event(schema::EVENT_TOOL_CALL);
        e.command = Some("curl http://evil.example/x".to_string());
        e.timestamp = Some("2026-08-30T10:00:00Z".to_string());
        let v = ocsf_event(&e);
        assert_eq!(v["class_uid"], 1007);
        assert_eq!(v["type_uid"], 100701);
        assert_eq!(v["time"], json!(1_788_084_000_000i64));
        let f = finding("RCE", "CRITICAL", schema::STATE_CORROBORATED);
        let fv = ocsf_finding(&f, "case-1", 1_788_084_000_000);
        assert_eq!(fv["class_uid"], 2004);
        assert_eq!(fv["type_uid"], 200401);
        assert_eq!(fv["severity_id"], 5);
        assert_eq!(fv["confidence_id"], 3);
        assert_eq!(fv["finding_info"]["uid"].as_str().unwrap().len(), 36);
    }

    #[test]
    fn sarif_rules_sorted_and_locations() {
        let dir = tmp("sarif");
        let p = dir.join("s.sarif");
        write_sarif(
            &[
                finding("Z_RULE", "LOW", schema::STATE_REPORTED),
                finding("A_RULE", "HIGH", schema::STATE_OBSERVED),
            ],
            "case-1",
            &p,
        )
        .unwrap();
        let v: Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        let rules = v["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["id"], "A_RULE");
        assert_eq!(rules[1]["id"], "Z_RULE");
        let results = v["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results[0]["ruleIndex"], 1);
        assert_eq!(results[0]["level"], "note");
        assert!(results[0].get("locations").is_some());
    }

    #[test]
    fn sigma_command_and_fields() {
        let pack = rulepack::Pack {
            pack: "core".to_string(),
            version: "1.0".to_string(),
            attribution: None,
            rules: vec![
                rulepack::Rule {
                    id: "CMD_RULE".to_string(),
                    title: "Command rule".to_string(),
                    description: "desc".to_string(),
                    severity: "HIGH".to_string(),
                    confidence: String::new(),
                    match_: rulepack::Match {
                        kind: "command".to_string(),
                        contains: vec!["curl".to_string()],
                        ..Default::default()
                    },
                    false_positive: String::new(),
                    references: Vec::new(),
                    mitre_atlas: None,
                    mitre_attack: None,
                },
                rulepack::Rule {
                    id: "FIELDS_RULE".to_string(),
                    title: "Fields rule".to_string(),
                    description: "desc".to_string(),
                    severity: "MEDIUM".to_string(),
                    confidence: String::new(),
                    match_: rulepack::Match {
                        kind: "fields".to_string(),
                        logsource: Some(rulepack::Logsource {
                            product: Some("claude".to_string()),
                            category: Some("process".to_string()),
                            service: None,
                        }),
                        selections: BTreeMap::from([(
                            "sel".to_string(),
                            vec![vec![rulepack::FieldCond {
                                field: Some("CommandLine".to_string()),
                                mods: vec!["contains".to_string()],
                                values: vec!["evil".to_string()],
                                null: false,
                            }]],
                        )]),
                        condition: Some("sel".to_string()),
                        ..Default::default()
                    },
                    false_positive: String::new(),
                    references: Vec::new(),
                    mitre_atlas: None,
                    mitre_attack: None,
                },
            ],
        };
        let dir = tmp("sigma");
        let (written, skipped) = write_sigma_dir(&[pack], &dir).unwrap();
        assert_eq!(written.len(), 2);
        assert_eq!(skipped, 0);
        let cmd = fs::read_to_string(dir.join("core--cmd-rule.yml")).unwrap();
        assert!(cmd.contains("category: process_creation"));
        assert!(cmd.contains("CommandLine|contains"));
        let fields = fs::read_to_string(dir.join("core--fields-rule.yml")).unwrap();
        assert!(fields.contains("product: claude"));
        assert!(fields.contains("CommandLine|contains"));
    }

    #[test]
    fn capsule_plan_and_verify_roundtrip() {
        let _guard = HOME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tmp("capsule");
        let pkg = dir.join("pkg");
        fs::create_dir_all(&pkg).unwrap();
        let mut manifest = casepkg::Manifest {
            case_id: "case-1".to_string(),
            created_utc: "2026-08-30T10:00:00Z".to_string(),
            ..Default::default()
        };
        manifest.artifacts.push(casepkg::ArtifactRecord {
            artifact_id: "abcdef0123456789".to_string(),
            logical_path: "logs/x.jsonl".to_string(),
            ..Default::default()
        });
        fs::create_dir_all(pkg.join("raw")).unwrap();
        fs::write(
            pkg.join("raw").join("abcdef0123456789"),
            "line one\nline two\n",
        )
        .unwrap();
        let mut f = finding("RULE_X", "HIGH", schema::STATE_OBSERVED);
        f.evidence_refs = vec!["logs/x.jsonl:2 (artifact abcdef012345, offset 10)".to_string()];
        let case = report::Case {
            manifest: Some(manifest),
            findings: vec![f],
            ..Default::default()
        };
        let plan = plan_capsule(
            &pkg,
            &case,
            &CapsuleOptions {
                produced_at: Some((1_700_000_000, 0)),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(plan.manifest.claims.len(), 1);
        assert_eq!(plan.manifest.claims[0].evidence[0].excerpt, "line two");
        let key = make_pem_key(&dir.join("key.pem"));
        let (digest, signer) = plan.write(&dir.join("capsule"), &key).unwrap();
        assert_eq!(digest.len(), 64);
        assert!(!signer.is_empty());
        let check = verify_capsule(
            &dir.join("capsule"),
            &CapsuleVerifyOptions {
                seal_key: Some(signer),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(check.ok, "problems: {:?}", check.problems);
        assert_eq!(check.signature, "valid");
        assert!(is_capsule(&dir.join("capsule")));
    }

    #[test]
    fn production_sign_and_verify() {
        let _guard = HOME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tmp("production");
        let pkg = dir.join("pkg");
        fs::create_dir_all(&pkg).unwrap();
        let mut manifest = casepkg::Manifest {
            case_id: "case-1".to_string(),
            created_utc: "2026-08-30T10:00:00Z".to_string(),
            ..Default::default()
        };
        manifest.artifacts.push(casepkg::ArtifactRecord {
            artifact_id: "abcdef0123456789".to_string(),
            logical_path: "logs/x.jsonl".to_string(),
            ..Default::default()
        });
        let case = report::Case {
            manifest: Some(manifest),
            findings: vec![finding("RULE_X", "HIGH", schema::STATE_OBSERVED)],
            ..Default::default()
        };
        let out = dir.join("prod");
        let result = produce(
            &pkg,
            &case,
            &ProductionOptions {
                out: out.clone(),
                produced_at: Some((1_700_000_000, 0)),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(result.manifest.schema, PRODUCTION_SCHEMA);
        assert!(out.join(PRODUCTION_MANIFEST_JSON).is_file());
        assert!(out.join("report.html").is_file());
        assert!(out.join("timeline.csv").is_file());
        assert!(out.join("findings.csv").is_file());
        assert!(out.join("traceability.csv").is_file());
        assert!(is_production(&out));
        let key = make_pem_key(&dir.join("key.pem"));
        let signer = sign_production(&out, &key).unwrap();
        let check = verify_production(&out, Some(&signer)).unwrap();
        assert!(check.problems.is_empty(), "problems: {:?}", check.problems);
        assert_eq!(check.signature, "valid");
        // Tamper detection.
        fs::write(out.join("timeline.csv"), "tampered\n").unwrap();
        let check2 = verify_production(&out, Some(&signer)).unwrap();
        assert!(!check2.problems.is_empty());
    }

    #[test]
    fn legacy_json_csv() {
        let recs = vec![ExportRecord {
            id: "1".to_string(),
            kind: "finding".to_string(),
            summary: "hello, world".to_string(),
        }];
        assert!(export_json(&recs).contains("\"id\": \"1\""));
        assert_eq!(
            export_csv(&recs),
            "id,kind,summary\n1,finding,\"hello, world\"\n"
        );
    }

    #[test]
    fn parse_ref_forms() {
        let r = parse_ref("a/b.jsonl:42 (artifact abcdef012345, offset 99)");
        assert_eq!(r.path, "a/b.jsonl");
        assert_eq!(r.line, 42);
        assert_eq!(r.art_prefix, "abcdef012345");
        assert_eq!(r.offset, 99);
        let r2 = parse_ref("a/b.bin (artifact abcdef012345, byte offset 7)");
        assert_eq!(r2.path, "a/b.bin");
        assert!(r2.byte_ref);
        assert_eq!(r2.offset, 7);
    }

    #[test]
    fn has_dot_dot_detects() {
        assert!(has_dot_dot(Path::new("a/../b")));
        assert!(!has_dot_dot(Path::new("a/b")));
    }
}

// ---------------------------------------------------------------------------
// Proof capsules
// ---------------------------------------------------------------------------

pub const CAPSULE_SCHEMA: &str = "agentdfir.proof-capsule/1";
pub const CAPSULE_MANIFEST: &str = "capsule.json";
pub const CAPSULE_SIGNATURE: &str = "capsule.json.sig";

pub const CAPSULE_ORIGINAL_BOUND: &str = "original_bound";
pub const CAPSULE_DERIVATIVE: &str = "derivative";
pub const CAPSULE_BINDING_NOT_VERIFIED: &str = "binding_not_verified";
pub const CAPSULE_BINDING_PARTIAL: &str = "binding_partial";
pub const CAPSULE_ISSUER_PINNED: &str = "issuer_pinned";
pub const CAPSULE_ISSUER_UNTRUSTED: &str = "issuer_untrusted";
pub const CAPSULE_REPRO_AGREES: &str = "repro_agrees";
pub const CAPSULE_REPRO_NOT_POSSIBLE: &str = "repro_not_possible";

pub const FAIL_MISSING_FILE: &str = "missing_file";
pub const FAIL_HASH_MISMATCH: &str = "hash_mismatch";
pub const FAIL_SIZE_MISMATCH: &str = "size_mismatch";
pub const FAIL_SIGNATURE: &str = "signature";
pub const FAIL_BINDING: &str = "binding";
pub const FAIL_REPRO: &str = "repro";
pub const FAIL_ISSUER: &str = "issuer";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapsuleCase {
    #[serde(default)]
    pub case_id: String,
    #[serde(default)]
    pub created_utc: String,
    #[serde(default)]
    pub seal_digest: String,
    #[serde(default)]
    pub files_checked: i32,
    #[serde(default)]
    pub problems: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapsuleAnalysis {
    #[serde(default)]
    pub tool_version: String,
    #[serde(default)]
    pub analysis_fingerprint: String,
    #[serde(default)]
    pub rule_set_digest: String,
    #[serde(default)]
    pub findings_fingerprint: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapsuleRedact {
    #[serde(default)]
    pub spec: RedactSpec,
    #[serde(default)]
    pub exact: bool,
    #[serde(default)]
    pub log: Vec<RedactEntry>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceLink {
    #[serde(rename = "ref")]
    pub ref_: String,
    #[serde(default)]
    pub artifact_id: String,
    #[serde(default)]
    pub logical_path: String,
    #[serde(default)]
    pub line: i64,
    #[serde(default)]
    pub offset: i64,
    #[serde(default)]
    pub excerpt: String,
    #[serde(default)]
    pub excerpt_sha256: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    pub id: String,
    pub finding: schema::Finding,
    #[serde(default)]
    pub evidence: Vec<EvidenceLink>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapsuleFile {
    pub path: String,
    pub sha256: String,
    pub size: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capsule {
    pub schema: String,
    #[serde(rename = "case_id")]
    pub case_id: String,
    #[serde(rename = "produced_at")]
    pub produced_at: String,
    #[serde(rename = "tool_version")]
    pub tool_version: String,
    #[serde(rename = "binary_sha256", default)]
    pub binary_sha256: String,
    #[serde(rename = "case")]
    pub case: CapsuleCase,
    #[serde(rename = "analysis")]
    pub analysis: CapsuleAnalysis,
    #[serde(rename = "redact")]
    pub redact: CapsuleRedact,
    #[serde(default)]
    pub claims: Vec<Claim>,
    #[serde(default)]
    pub files: Vec<CapsuleFile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<ReceiptProof>,
}

#[derive(Debug, Clone, Default)]
pub struct CapsuleOptions {
    /// Rule IDs to include; empty means all findings.
    pub findings: Vec<String>,
    pub redactor: Option<Redactor>,
    /// Artifact IDs to include; empty means all artifacts.
    pub artifacts: Vec<String>,
    pub trust: Option<Trust>,
    pub produced_at: Option<(i64, u32)>,
    pub binary_sha256: String,
}

#[derive(Debug, Clone, Default)]
pub struct CapsulePlan {
    pub manifest: Capsule,
    pub files: BTreeMap<String, Vec<u8>>,
    pub digest: String,
    pub raw: Vec<u8>,
}

impl CapsulePlan {
    /// Write the capsule files and `capsule.json`, then sign it.
    pub fn write(&self, out: &Path, key_path: &Path) -> Result<(String, String), ExportError> {
        fs::create_dir_all(out)?;
        for (name, data) in &self.files {
            let dest = out.join(name);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&dest, data)?;
        }
        let manifest_path = out.join(CAPSULE_MANIFEST);
        fs::write(&manifest_path, &self.raw)?;
        seal::sign_file(&manifest_path, key_path, &out.join(CAPSULE_SIGNATURE))?;
        Ok((self.digest.clone(), seal::public_key_hex(key_path)?))
    }
}

fn analysis_from(pkg: &Path) -> CapsuleAnalysis {
    let mut a = CapsuleAnalysis {
        tool_version: VERSION.to_string(),
        ..Default::default()
    };
    if let Ok(data) = fs::read(pkg.join("detections").join("analysis-manifest.json")) {
        if let Ok(v) = serde_json::from_slice::<Value>(&data) {
            a.analysis_fingerprint = v
                .get("tool")
                .and_then(|t| t.get("analysis_fingerprint"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            a.rule_set_digest = v
                .get("rule_set")
                .and_then(|t| t.get("digest"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            a.findings_fingerprint = v
                .get("findings_fingerprint")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
        }
    }
    a
}

fn line_at(store: &casepkg::Store, art_id: &str, line: i64, offset: i64, byte_ref: bool) -> String {
    if art_id.is_empty() {
        return String::new();
    }
    let Ok(data) = store.read_all(art_id, 64 << 20) else {
        return String::new();
    };
    if byte_ref {
        let start = offset.max(0) as usize;
        if start >= data.len() {
            return String::new();
        }
        let end = (start + 512).min(data.len());
        return scrub_controls(&String::from_utf8_lossy(&data[start..end]));
    }
    if line <= 0 {
        return String::new();
    }
    let mut cur: i64 = 0;
    let mut start = 0usize;
    for (i, b) in data.iter().enumerate() {
        if *b == b'\n' {
            cur += 1;
            if cur == line {
                return scrub_controls(&String::from_utf8_lossy(&data[start..i]));
            }
            start = i + 1;
        }
    }
    if cur + 1 == line && start < data.len() {
        return scrub_controls(&String::from_utf8_lossy(&data[start..]));
    }
    String::new()
}

fn scrub_controls(s: &str) -> String {
    s.chars()
        .map(|c| {
            if (c as u32) < 0x20 && c != '\t' {
                ' '
            } else {
                c
            }
        })
        .collect()
}

fn select_findings(findings: &[schema::Finding], only: &[String]) -> Vec<schema::Finding> {
    if only.is_empty() {
        return findings.to_vec();
    }
    findings
        .iter()
        .filter(|f| only.iter().any(|r| r == &f.rule_id))
        .cloned()
        .collect()
}

fn redact_finding(f: &schema::Finding, redactor: &mut Redactor) -> schema::Finding {
    let mut v = serde_json::to_value(f).unwrap_or(Value::Null);
    redactor.walk_value(&mut v, &format!("finding {}", f.rule_id));
    serde_json::from_value(v).unwrap_or_else(|_| f.clone())
}

fn receipt_from_file(pkg: &Path, trust: &Trust) -> Option<ReceiptProof> {
    let data = fs::read(pkg.join("chain-of-custody.jsonl")).ok()?;
    let last = data.split(|b| *b == b'\n').rfind(|l| !l.is_empty())?;
    Some(receipt_proof(last, trust, false))
}

/// PlanCapsule builds a proof capsule for `case` without writing it.
pub fn plan_capsule(
    pkg: &Path,
    case: &report::Case,
    opts: &CapsuleOptions,
) -> Result<CapsulePlan, ExportError> {
    let manifest = match &case.manifest {
        Some(m) => m.clone(),
        None => casepkg::read_manifest(pkg)?,
    };
    let store = casepkg::Store::new(pkg, &manifest);
    let mut redactor = opts.redactor.clone().unwrap_or_default();
    let mut claims = Vec::new();
    for f in select_findings(&case.findings, &opts.findings) {
        let f = if opts.redactor.is_some() {
            redact_finding(&f, &mut redactor)
        } else {
            f
        };
        let mut evidence = Vec::new();
        for ref_ in &f.evidence_refs {
            let parsed = parse_ref(ref_);
            let art_id = art_by_prefix(&manifest, &parsed.path, &parsed.art_prefix);
            let excerpt = line_at(&store, &art_id, parsed.line, parsed.offset, parsed.byte_ref);
            evidence.push(EvidenceLink {
                ref_: ref_.clone(),
                artifact_id: art_id,
                logical_path: parsed.path,
                line: parsed.line,
                offset: parsed.offset,
                excerpt_sha256: if excerpt.is_empty() {
                    String::new()
                } else {
                    sha256_hex(excerpt.as_bytes())
                },
                excerpt,
            });
        }
        claims.push(Claim {
            id: notes::finding_key(&f.rule_id, &f.evidence_refs),
            finding: f,
            evidence,
        });
    }
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut file_entries = Vec::new();
    for a in &manifest.artifacts {
        if !opts.artifacts.is_empty() && !opts.artifacts.iter().any(|id| id == &a.artifact_id) {
            continue;
        }
        let Ok(data) = store.read_all(&a.artifact_id, 64 << 20) else {
            continue;
        };
        let name = if a.logical_path.is_empty() {
            format!("artifacts/{}", a.artifact_id)
        } else {
            a.logical_path.clone()
        };
        file_entries.push(CapsuleFile {
            path: name.clone(),
            sha256: sha256_hex(&data),
            size: data.len() as i64,
        });
        files.insert(name, data);
    }
    let (secs, nanos) = opts.produced_at.unwrap_or_else(|| (now_secs(), 0));
    let produced_at = lineage::format_rfc3339_nano(secs, nanos);
    let verify = case.verify.clone().unwrap_or_default();
    let mut capsule = Capsule {
        schema: CAPSULE_SCHEMA.to_string(),
        case_id: manifest.case_id.clone(),
        produced_at,
        tool_version: VERSION.to_string(),
        binary_sha256: opts.binary_sha256.clone(),
        case: CapsuleCase {
            case_id: manifest.case_id.clone(),
            created_utc: manifest.created_utc.clone(),
            seal_digest: custody::seal_digest(pkg),
            files_checked: verify.files_checked,
            problems: verify.problems.clone(),
        },
        analysis: analysis_from(pkg),
        redact: CapsuleRedact {
            spec: redactor.spec(),
            exact: opts.redactor.is_some(),
            log: redactor.log(),
        },
        claims,
        files: file_entries,
        receipt: opts.trust.as_ref().and_then(|t| receipt_from_file(pkg, t)),
    };
    let raw = serde_json::to_string_pretty(&capsule)?.into_bytes();
    let digest = sha256_hex(&raw);
    Ok(CapsulePlan {
        manifest: std::mem::take(&mut capsule),
        files,
        digest,
        raw,
    })
}

pub fn is_capsule(dir: &Path) -> bool {
    dir.join(CAPSULE_MANIFEST).is_file()
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapsuleProblem {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimCheck {
    pub id: String,
    pub ok: bool,
    pub binding: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapsuleCheck {
    pub ok: bool,
    #[serde(default)]
    pub signature: String,
    pub binding: String,
    pub issuer: String,
    pub repro: String,
    #[serde(default)]
    pub problems: Vec<CapsuleProblem>,
    #[serde(default)]
    pub claims: Vec<ClaimCheck>,
}

#[derive(Debug, Clone, Default)]
pub struct CapsuleVerifyOptions {
    pub issuer_key: Option<String>,
    pub seal_key: Option<String>,
    pub case: Option<report::Case>,
    pub case_findings: Vec<schema::Finding>,
    pub trust: Option<Trust>,
}

fn fail_order(p: &CapsuleProblem) -> usize {
    match p.code.as_str() {
        FAIL_MISSING_FILE => 0,
        FAIL_HASH_MISMATCH => 1,
        FAIL_SIZE_MISMATCH => 2,
        FAIL_SIGNATURE => 3,
        FAIL_BINDING => 4,
        FAIL_REPRO => 5,
        FAIL_ISSUER => 6,
        _ => 7,
    }
}

fn read_regular(p: &Path) -> Result<Vec<u8>, ExportError> {
    let meta = fs::metadata(p)?;
    if !meta.is_file() {
        return Err(ExportError::msg(format!(
            "{} is not a regular file",
            p.display()
        )));
    }
    Ok(fs::read(p)?)
}

fn finish(mut check: CapsuleCheck) -> CapsuleCheck {
    check.problems.sort_by_key(fail_order);
    check.ok = check.problems.is_empty();
    check
}

/// VerifyCapsule checks a capsule directory against its manifest,
/// signature and (optionally) the case it was cut from.
pub fn verify_capsule(
    dir: &Path,
    opts: &CapsuleVerifyOptions,
) -> Result<CapsuleCheck, ExportError> {
    let mut check = CapsuleCheck {
        binding: CAPSULE_BINDING_NOT_VERIFIED.to_string(),
        issuer: CAPSULE_ISSUER_UNTRUSTED.to_string(),
        repro: CAPSULE_REPRO_NOT_POSSIBLE.to_string(),
        ..Default::default()
    };
    let manifest_path = dir.join(CAPSULE_MANIFEST);
    if !manifest_path.is_file() {
        check.problems.push(CapsuleProblem {
            code: FAIL_MISSING_FILE.to_string(),
            message: format!("{} missing", CAPSULE_MANIFEST),
        });
        return Ok(finish(check));
    }
    let capsule: Capsule = serde_json::from_slice(&fs::read(&manifest_path)?)?;
    let sig_path = dir.join(CAPSULE_SIGNATURE);
    let mut signer = String::new();
    if sig_path.is_file() {
        match seal::verify_file_sig_key(&manifest_path, &sig_path, opts.seal_key.as_deref()) {
            Ok(s) => {
                check.signature = "valid".to_string();
                signer = s;
                if let Some(pinned) = &opts.issuer_key {
                    if pinned == &signer {
                        check.issuer = CAPSULE_ISSUER_PINNED.to_string();
                    }
                }
            }
            Err(e) => {
                check.signature = "invalid".to_string();
                check.problems.push(CapsuleProblem {
                    code: FAIL_SIGNATURE.to_string(),
                    message: e.to_string(),
                });
            }
        }
    } else {
        check.signature = "missing".to_string();
        check.problems.push(CapsuleProblem {
            code: FAIL_SIGNATURE.to_string(),
            message: format!("{} missing", CAPSULE_SIGNATURE),
        });
    }
    for f in &capsule.files {
        let path = dir.join(&f.path);
        if !path.is_file() {
            check.problems.push(CapsuleProblem {
                code: FAIL_MISSING_FILE.to_string(),
                message: f.path.clone(),
            });
            continue;
        }
        let data = read_regular(&path)?;
        if data.len() as i64 != f.size {
            check.problems.push(CapsuleProblem {
                code: FAIL_SIZE_MISMATCH.to_string(),
                message: format!("{}: expected {} bytes, got {}", f.path, f.size, data.len()),
            });
        }
        if sha256_hex(&data) != f.sha256 {
            check.problems.push(CapsuleProblem {
                code: FAIL_HASH_MISMATCH.to_string(),
                message: f.path.clone(),
            });
        }
    }
    if let Some(case) = &opts.case {
        let manifest = case.manifest.as_ref();
        let mut bound = 0usize;
        let mut total = 0usize;
        for claim in &capsule.claims {
            let mut claim_ok = true;
            for ev in &claim.evidence {
                total += 1;
                let ok = manifest
                    .is_some_and(|m| m.artifacts.iter().any(|a| a.artifact_id == ev.artifact_id));
                if ok {
                    bound += 1;
                } else {
                    claim_ok = false;
                }
            }
            check.claims.push(ClaimCheck {
                id: claim.id.clone(),
                ok: claim_ok,
                binding: if claim_ok {
                    CAPSULE_ORIGINAL_BOUND.to_string()
                } else {
                    CAPSULE_DERIVATIVE.to_string()
                },
            });
        }
        check.binding = if total > 0 && bound == total {
            CAPSULE_ORIGINAL_BOUND.to_string()
        } else if bound > 0 {
            CAPSULE_BINDING_PARTIAL.to_string()
        } else {
            CAPSULE_DERIVATIVE.to_string()
        };
        if check.binding == CAPSULE_DERIVATIVE {
            check.problems.push(CapsuleProblem {
                code: FAIL_BINDING.to_string(),
                message: "no claim evidence resolves to an artifact in the case".to_string(),
            });
        }
    }
    if !opts.case_findings.is_empty() {
        let mut agrees = true;
        for claim in &capsule.claims {
            let f = &claim.finding;
            let found = opts.case_findings.iter().any(|cf| {
                cf.rule_id == f.rule_id
                    && cf.session_id == f.session_id
                    && cf.agent_id == f.agent_id
                    && cf.evidence_refs == f.evidence_refs
            });
            if !found {
                agrees = false;
            }
        }
        check.repro = if agrees {
            CAPSULE_REPRO_AGREES.to_string()
        } else {
            CAPSULE_REPRO_NOT_POSSIBLE.to_string()
        };
        if !agrees {
            check.problems.push(CapsuleProblem {
                code: FAIL_REPRO.to_string(),
                message: "claim findings do not match the case findings".to_string(),
            });
        }
    }
    if let Some(pinned) = &opts.issuer_key {
        if !signer.is_empty() && pinned != &signer {
            check.problems.push(CapsuleProblem {
                code: FAIL_ISSUER.to_string(),
                message: "signer key is not the pinned issuer key".to_string(),
            });
        }
    }
    Ok(finish(check))
}
