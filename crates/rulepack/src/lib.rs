//! Declarative, shareable detection rules (Sigma-style), ported from
//! `.reference/internal/rulepack`.
//!
//! Rules are JSON documents loadable at triage time (`LoadDir` /
//! `LoadFile`); no code changes are needed to add org- or
//! community-specific detections. All matching is deterministic.
//! Matched VALUES from secret-like rules are never echoed into hits.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// How old an upstream snapshot may get before a pack is marked stale.
pub const STALE_AFTER_DAYS: i64 = 30;

const MAX_REGEX_LEN: usize = 2048;
const MAX_COND_DEPTH: usize = 32;
const MAX_COND_TOKENS: usize = 1024;
const MAX_WINDASH: usize = 3;
const MAX_EXPANDED: usize = 256;
const MAX_VALUES_PER_KEY: usize = 4096;
const MAX_STORED_VALUES: usize = 500_000;

const VALID_SEVERITIES: [&str; 5] = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
const VALID_TYPES: [&str; 6] = [
    "command",
    "summary",
    "config",
    "instructions",
    "transcript",
    "fields",
];

#[derive(Debug, Error)]
pub enum RulepackError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Message(String),
}

impl RulepackError {
    fn msg<S: Into<String>>(s: S) -> Self {
        RulepackError::Message(s.into())
    }
}

/// One declarative detection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    pub severity: String,
    #[serde(default)]
    pub confidence: String,
    #[serde(rename = "match")]
    pub match_: Match,
    #[serde(default, rename = "false_positive_notes")]
    pub false_positive: String,
    #[serde(default)]
    pub references: Vec<String>,
    #[serde(default, rename = "mitre_atlas")]
    pub mitre_atlas: Option<String>,
    #[serde(default, rename = "mitre_attack")]
    pub mitre_attack: Option<String>,
}

/// What a rule inspects.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Match {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub contains: Vec<String>,
    #[serde(default)]
    pub regex: Option<String>,
    /// `"shell"` matches command rules against the command as the shell
    /// runs it (heredoc bodies and quoted strings removed); `"no_heredoc"`
    /// removes only heredoc bodies.
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default, rename = "target_regex")]
    pub target_regex: Option<String>,
    #[serde(default, rename = "exclude_regex")]
    pub exclude_regex: Option<String>,
    #[serde(default, rename = "skip_scratch_target")]
    pub skip_scratch_target: bool,
    #[serde(default)]
    pub logsource: Option<Logsource>,
    /// Outer list OR, inner list AND.
    #[serde(default)]
    pub selections: BTreeMap<String, Vec<Vec<FieldCond>>>,
    #[serde(default)]
    pub condition: Option<String>,
    #[serde(default)]
    pub correlation: Option<Correlation>,
}

/// The telemetry a `fields` rule applies to.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Logsource {
    #[serde(default)]
    pub product: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
}

/// One source-field test. Values are alternatives unless `mods` holds
/// `"all"`. `null` matches only when the field is absent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldCond {
    #[serde(default)]
    pub field: Option<String>,
    #[serde(default)]
    pub mods: Vec<String>,
    #[serde(default)]
    pub values: Vec<String>,
    #[serde(default)]
    pub null: bool,
}

/// A Sigma 2.1.0 correlation per group-by key within a timespan.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Correlation {
    #[serde(default, rename = "type")]
    pub kind: Option<String>,
    #[serde(default)]
    pub rules: Vec<String>,
    #[serde(default, rename = "group_by")]
    pub group_by: Vec<String>,
    #[serde(default)]
    pub timespan: Option<String>,
    #[serde(default)]
    pub field: Option<String>,
    #[serde(default)]
    pub gte: Option<i64>,
    #[serde(default)]
    pub condition: BTreeMap<String, f64>,
    #[serde(default)]
    pub percentile: Option<f64>,
    #[serde(default)]
    pub aliases: BTreeMap<String, BTreeMap<String, String>>,
}

/// A versioned collection of rules.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Pack {
    pub pack: String,
    pub version: String,
    #[serde(default)]
    pub attribution: Option<Attribution>,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

/// Attribution for a generated pack, travelling inside the pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attribution {
    pub name: String,
    pub repository: String,
    pub commit: String,
    #[serde(rename = "snapshot_date")]
    pub snapshot_date: String,
    pub license: String,
    #[serde(default)]
    pub copyright: Option<String>,
    #[serde(default)]
    pub notice: Option<String>,
}

/// Provenance of one embedded pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackSource {
    pub pack: String,
    pub version: String,
    pub sha256: String,
    pub rules: usize,
    pub origin: String,
}

/// One `Apply` result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Hit {
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub description: String,
    #[serde(default)]
    pub event_id: String,
    #[serde(default)]
    pub evidence: String,
    #[serde(default, rename = "mitre_atlas")]
    pub mitre_atlas: Option<String>,
    #[serde(default, rename = "mitre_attack")]
    pub mitre_attack: Option<String>,
    #[serde(default)]
    pub false_positive: String,
}

/// One fired correlation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorrelationHit {
    /// Group-by values, joined by `,`.
    pub key: String,
    /// The count, distinct count or aggregate that met the condition.
    pub value: f64,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub rule_id: String,
}

/// One built-in statistics hunt (see `STAT_HUNTS`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatHunt {
    pub id: String,
    pub title: String,
    pub severity: String,
    #[serde(default)]
    pub mitre: Option<String>,
    #[serde(default)]
    pub units: Vec<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub false_positive: String,
    /// First-seen hunts: history an event needs before it is judged.
    #[serde(default)]
    pub lookback_days: i64,
}

/// One statistics-hunt result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatHit {
    pub hunt_id: String,
    #[serde(default)]
    pub time: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub refs: Vec<String>,
}

/// The built-in statistics hunts, in output order.
pub fn stat_hunts() -> Vec<StatHunt> {
    vec![
    StatHunt { id: "TD_EVE_BEACON".into(), title: "One inside host calling one outside address at a steady interval".into(), severity: "MEDIUM".into(), mitre: Some("T1071".into()), units: vec!["EVE-BEACON".into(), "U28".into()], description: "At least 20 connections from one inside host to one outside address and port (not 123, NTP), median gap at least 30 s, (p90 gap - p10 gap) / median at most 0.2.".into(), false_positive: "Software that polls on a timer: update checks, monitoring agents, mail clients, time sync.".into(), lookback_days: 0 },
    StatHunt { id: "TD_EVE_PROBING".into(), title: "One client requesting many paths and getting mostly 401, 403 or 404".into(), severity: "LOW".into(), mitre: Some("T1595.003".into()), units: vec!["EVE-PROBING".into()], description: "One client requested at least 50 different paths (query string cut) from one web server and at least 80% of the answers were 401, 403 or 404.".into(), false_positive: "A search engine crawling a site with many dead links; a site migration that broke its own links.".into(), lookback_days: 0 },
    StatHunt { id: "TD_ROTATING_PROXY_PROBING".into(), title: "One site probed through many rotating outside addresses".into(), severity: "MEDIUM".into(), mitre: Some("T1090.002".into()), units: vec!["ZEEK-B-ROTPROXY".into(), "U14".into()], description: "In one 40-minute window at least 50 outside addresses sent payload requests, or refused login and admin requests, to one host, with a median of at most 10 probes per address and probes at least half of those requests.".into(), false_positive: "CDNs, uptime monitoring and partner integrations.".into(), lookback_days: 0 },
    StatHunt { id: "TD_EGRESS_VOLUME_SPIKE".into(), title: "Outbound volume far above a host's own baseline".into(), severity: "MEDIUM".into(), mitre: Some("T1041".into()), units: vec!["U29".into()], description: "An inside address sent at least 500 MB to outside addresses on the last UTC day of the evidence, at least 5 times its busiest day of the 14 days before.".into(), false_positive: "Backups, software distribution, a new upload job, the first day of a new host.".into(), lookback_days: 14 },
    StatHunt { id: "TD_EVE_UPLOAD_AFTER_ALERT".into(), title: "Large upload to a new address soon after an alert on the host".into(), severity: "MEDIUM".into(), mitre: Some("T1041".into()), units: vec!["EVE-UPLOAD".into()], description: "A flow of at least 50 MB from an inside host to an outside address the host first used after a ThreatDefence finding on it, starting within 1 hour of that finding.".into(), false_positive: "A backup or a software upload that happens to follow an alert.".into(), lookback_days: 0 },
    StatHunt { id: "TD_AZURE_SPRAY_FAST".into(), title: "Password spray at a fixed rhythm".into(), severity: "HIGH".into(), mitre: Some("T1110.003".into()), units: vec!["U05".into()], description: "One IP address and user agent failed at least 200 Entra sign-ins for at least 20 users in one hour, with a median gap of 2 seconds or less.".into(), false_positive: "A misconfigured service retrying stale credentials for many accounts.".into(), lookback_days: 0 },
    StatHunt { id: "TD_AZURE_SP_NEW_RESOURCES".into(), title: "One application requesting tokens for many resources in minutes".into(), severity: "MEDIUM".into(), mitre: Some("T1526".into()), units: vec!["U06".into()], description: "A service principal got tokens for at least 3 resources in 15 minutes and did not do so in the 30 days before.".into(), false_positive: "A new integration or a deployment pipeline that touches several Azure services.".into(), lookback_days: 30 },
    StatHunt { id: "TD_APPSERVICE_PUBLISH_NEW_ADDRESS".into(), title: "App Service publishing sign-in from an address not used before".into(), severity: "MEDIUM".into(), mitre: Some("T1078.004".into()), units: vec!["U08".into()], description: "A Kudu or FTP publishing sign-in to an App Service from an address that site has not seen in the 90 days before.".into(), false_positive: "A developer on a new network or a new deployment agent.".into(), lookback_days: 90 },
    StatHunt { id: "TD_MULTI_TACTIC_ENTITY".into(), title: "Three ATT&CK tactics on one host, account or address in 15 minutes".into(), severity: "MEDIUM".into(), mitre: None, units: vec!["U01".into()], description: "Findings of at least 3 different rules covering at least 3 ATT&CK tactics name the same host, account or IP address inside one 15-minute window.".into(), false_positive: "A busy test system that runs attack simulations.".into(), lookback_days: 0 },
    ]
}

/// Bounds for the statistics engine (see `Stats`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stats {
    pub max_keys: usize,
    pub max_values: usize,
    pub max_values_per_key: usize,
    pub max_stored_values: usize,
}

impl Default for Stats {
    fn default() -> Self {
        Stats {
            max_keys: 100_000,
            max_values: 500_000,
            max_values_per_key: MAX_VALUES_PER_KEY,
            max_stored_values: MAX_STORED_VALUES,
        }
    }
}

impl Stats {
    pub fn new(max_keys: usize) -> Self {
        Stats {
            max_keys: if max_keys == 0 { 100_000 } else { max_keys },
            ..Default::default()
        }
    }
    pub fn hunts() -> Vec<StatHunt> {
        stat_hunts()
    }
}

/// One normalized event a pack can match. `fields` holds the raw
/// source fields a `fields` rule reads; `command` / `summary` /
/// `content` are the subjects for the other match types.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Event {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub time: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub fields: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub file_op: String,
}

impl Event {
    pub fn field(&self, name: &str) -> Option<&Vec<String>> {
        self.fields.get(name)
    }
}

/// `Timeless` reports whether a record must stay out of time
/// statistics: no timestamp, or a yara / yara-native source.
pub fn timeless(event: &Event) -> bool {
    event.time.is_empty() || event.source == "yara" || event.source == "yara-native"
}

/// `TDRuleID` is the pack rule ID of an upstream fixture file stem.
pub fn td_rule_id(stem: &str) -> String {
    let mut out = String::with_capacity(stem.len() + 3);
    let mut last_underscore = true; // trims leading separators
    for ch in stem.chars() {
        let up = ch.to_ascii_uppercase();
        if up.is_ascii_alphanumeric() {
            out.push(up);
            last_underscore = false;
        } else if !last_underscore {
            out.push('_');
            last_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    format!("TD_{out}")
}

/// Age in whole days of a pack's upstream snapshot, or `None` for
/// hand-written packs / unparseable dates.
pub fn snapshot_age_days(pack: &Pack, today: &str) -> Option<i64> {
    let attr = pack.attribution.as_ref()?;
    let then = parse_date(&attr.snapshot_date)?;
    let now = parse_date(today)?;
    Some(now - then)
}

fn parse_date(s: &str) -> Option<i64> {
    let (y, rest) = s.split_once('-')?;
    let (m, d) = rest.split_once('-')?;
    let (y, m, d): (i64, i64, i64) = (y.parse().ok()?, m.parse().ok()?, d.parse().ok()?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    Some(days_from_civil(y, m, d))
}

/// Days since 1970-01-01 for a civil date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Load and validate every `*.json` pack in `dir` (sorted by name).
pub fn load_dir(dir: &Path) -> Result<Vec<Pack>, RulepackError> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)?.collect::<Result<_, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    let mut packs = Vec::new();
    for entry in entries {
        let name = entry.file_name();
        if entry.file_type()?.is_dir() || !name.to_string_lossy().ends_with(".json") {
            continue;
        }
        let path = entry.path();
        match load_file(&path) {
            Ok(p) => packs.push(p),
            Err(e) => {
                return Err(RulepackError::msg(format!(
                    "{}: {e}",
                    name.to_string_lossy()
                )))
            }
        }
    }
    Ok(packs)
}

/// Load and validate one pack.
pub fn load_file<P: AsRef<Path>>(path: P) -> Result<Pack, RulepackError> {
    let data = std::fs::read_to_string(path)?;
    parse_pack(&data)
}

/// Parse and validate one pack from JSON text.
pub fn parse_pack(data: &str) -> Result<Pack, RulepackError> {
    let mut pack: Pack = serde_json::from_str(data)?;
    check_pack(&mut pack)?;
    Ok(pack)
}

/// Back-compat alias for `parse_pack` (used by the CLI `rulepack` command).
pub fn validate_pack(data: &str) -> Result<Pack, RulepackError> {
    parse_pack(data)
}

fn check_pack(pack: &mut Pack) -> Result<(), RulepackError> {
    let mut seen = HashSet::new();
    for (i, r) in pack.rules.iter().enumerate() {
        if r.id.is_empty() || r.title.is_empty() {
            return Err(RulepackError::msg(format!(
                "rule {i}: id and title are required"
            )));
        }
        if !seen.insert(r.id.clone()) {
            return Err(RulepackError::msg(format!(
                "rule {}: duplicate id in pack {}",
                r.id, pack.pack
            )));
        }
        for ref_ in &r.references {
            if bad_reference(ref_) {
                return Err(RulepackError::msg(format!(
                    "rule {}: reference {ref_:?} looks like a filesystem path or traversal",
                    r.id
                )));
            }
        }
        if !VALID_SEVERITIES.contains(&r.severity.as_str()) {
            return Err(RulepackError::msg(format!(
                "rule {}: invalid severity {:?}",
                r.id, r.severity
            )));
        }
        if !VALID_TYPES.contains(&r.match_.kind.as_str()) {
            return Err(RulepackError::msg(format!(
                "rule {}: invalid match.type {:?}",
                r.id, r.match_.kind
            )));
        }
        if r.false_positive.is_empty() {
            return Err(RulepackError::msg(format!(
                "rule {}: false_positive_notes is mandatory",
                r.id
            )));
        }
        if r.match_.kind == "fields" {
            validate_fields_match(&r.match_)?;
        } else if r.match_.contains.is_empty() && r.match_.regex.is_none() {
            return Err(RulepackError::msg(format!(
                "rule {}: match needs contains or regex",
                r.id
            )));
        }
        if let Some(re) = &r.match_.regex {
            if re.len() > MAX_REGEX_LEN {
                return Err(RulepackError::msg(format!(
                    "rule {}: regex exceeds {MAX_REGEX_LEN} bytes",
                    r.id
                )));
            }
            Regex::new(re)
                .map_err(|e| RulepackError::msg(format!("rule {}: bad regex: {e}", r.id)))?;
        }
        if let Some(tre) = &r.match_.target_regex {
            let compiled = Regex::new(tre)
                .map_err(|e| RulepackError::msg(format!("rule {}: target_regex: {e}", r.id)))?;
            if compiled.captures_len() < 2 {
                return Err(RulepackError::msg(format!(
                    "rule {}: target_regex must compile and capture the target",
                    r.id
                )));
            }
        }
        if let Some(xre) = &r.match_.exclude_regex {
            if xre.len() > MAX_REGEX_LEN {
                return Err(RulepackError::msg(format!(
                    "rule {}: exclude_regex too long",
                    r.id
                )));
            }
            Regex::new(xre)
                .map_err(|e| RulepackError::msg(format!("rule {}: exclude_regex: {e}", r.id)))?;
        }
        if let Some(scope) = &r.match_.scope {
            if scope != "shell" && scope != "no_heredoc" {
                return Err(RulepackError::msg(format!(
                    "rule {}: invalid match.scope {scope:?}",
                    r.id
                )));
            }
        }
    }
    check_correlation_refs(pack)
}

fn bad_reference(r: &str) -> bool {
    if r.starts_with('/') || r.starts_with('\\') || r.starts_with('~') {
        return true;
    }
    r.split(['/', '\\']).any(|seg| seg == "..")
}

fn check_correlation_refs(pack: &Pack) -> Result<(), RulepackError> {
    let by_id: HashMap<&str, &Rule> = pack.rules.iter().map(|r| (r.id.as_str(), r)).collect();
    fn visit<'a>(
        id: &'a str,
        by_id: &HashMap<&'a str, &'a Rule>,
        state: &mut HashMap<&'a str, u8>,
    ) -> Result<(), RulepackError> {
        match state.get(id).copied().unwrap_or(0) {
            1 => {
                return Err(RulepackError::msg(format!(
                    "rule {id}: correlation rules form a cycle"
                )))
            }
            2 => return Ok(()),
            _ => {}
        }
        state.insert(id, 1);
        if let Some(corr) = by_id.get(id).and_then(|r| r.match_.correlation.as_ref()) {
            for ref_id in &corr.rules {
                match by_id.get(ref_id.as_str()) {
                    Some(t) if t.match_.kind == "fields" => visit(ref_id, by_id, state)?,
                    _ => {
                        return Err(RulepackError::msg(format!(
                        "rule {id}: correlation references {ref_id:?}, which is not a fields rule"
                    )))
                    }
                }
            }
        }
        state.insert(id, 2);
        Ok(())
    }
    for r in &pack.rules {
        visit(&r.id, &by_id, &mut HashMap::new())?;
    }
    Ok(())
}

/// Reject pack rule IDs that reuse a built-in rule ID, and fields rules
/// whose ID appears in another pack.
pub fn check_id_collisions(packs: &[Pack], builtin: &[&str]) -> Result<(), RulepackError> {
    let builtin: HashSet<&str> = builtin.iter().copied().collect();
    let mut owner: HashMap<&str, &Pack> = HashMap::new();
    for pack in packs {
        for r in &pack.rules {
            if builtin.contains(r.id.as_str()) {
                return Err(RulepackError::msg(format!(
                    "pack {}: rule {} reuses a built-in rule ID",
                    pack.pack, r.id
                )));
            }
            if let Some(prev) = owner.get(r.id.as_str()) {
                if prev.pack != pack.pack {
                    if let Some(other) = prev.rules.iter().find(|q| q.id == r.id) {
                        if other.match_.kind == "fields" || r.match_.kind == "fields" {
                            return Err(RulepackError::msg(format!(
                                "rule {} is in both {} and {}",
                                r.id, prev.pack, pack.pack
                            )));
                        }
                    }
                }
            }
            owner.entry(r.id.as_str()).or_insert(pack);
        }
    }
    Ok(())
}

/// Drop rules whose ID was already seen in an earlier pack; first pack wins.
pub fn dedupe(packs: Vec<Pack>) -> (Vec<Pack>, Vec<String>) {
    let mut seen: HashMap<String, String> = HashMap::new();
    let mut dropped = Vec::new();
    let mut out = Vec::with_capacity(packs.len());
    for mut pack in packs {
        let mut kept = Vec::with_capacity(pack.rules.len());
        for r in pack.rules {
            if let Some(first) = seen.get(&r.id) {
                dropped.push(format!(
                    "{} (already in {first}, ignored in {})",
                    r.id, pack.pack
                ));
                continue;
            }
            seen.insert(r.id.clone(), pack.pack.clone());
            kept.push(r);
        }
        pack.rules = kept;
        out.push(pack);
    }
    (out, dropped)
}

// ---------------------------------------------------------------------------
// Embedded packs (byte-for-byte copies of .reference/internal/rulepack/packs,
// identical to crates/rules/src/*.json — verified by md5).
// ---------------------------------------------------------------------------

const STARTER_PACK: &str = include_str!("../../rules/src/starter-pack.json");
const COMMUNITY_PACK: &str = include_str!("../../rules/src/community-pack.json");
const THREATDEFENCE_NETWORK: &str = include_str!("../../rules/src/threatdefence-network.json");
const THREATDEFENCE_SIGMA: &str = include_str!("../../rules/src/threatdefence-sigma.json");
const THREATDEFENCE_YARA: &str = include_str!("../../rules/src/threatdefence-yara.json");

const EMBEDDED: [(&str, &str); 5] = [
    ("community-pack.json", COMMUNITY_PACK),
    ("starter-pack.json", STARTER_PACK),
    ("threatdefence-network.json", THREATDEFENCE_NETWORK),
    ("threatdefence-sigma.json", THREATDEFENCE_SIGMA),
    ("threatdefence-yara.json", THREATDEFENCE_YARA),
];

/// Embedded packs with provenance, sorted by pack name.
pub fn embedded() -> Result<(Vec<Pack>, Vec<PackSource>), RulepackError> {
    let mut packs = Vec::new();
    let mut sources = Vec::new();
    for (name, bytes) in EMBEDDED {
        let pack = parse_pack(bytes)?;
        let mut digest = Sha256::new();
        digest.update(bytes.as_bytes());
        sources.push(PackSource {
            pack: pack.pack.clone(),
            version: pack.version.clone(),
            sha256: format!("{:x}", digest.finalize()),
            rules: pack.rules.len(),
            origin: "embedded".into(),
        });
        packs.push(pack);
        let _ = name;
    }
    Ok((packs, sources))
}

/// Embedded packs without provenance.
pub fn embedded_packs() -> Result<Vec<Pack>, RulepackError> {
    Ok(embedded()?.0)
}

/// Raw bytes of one embedded pack, by file name.
pub fn embedded_bytes(name: &str) -> Result<&'static [u8], RulepackError> {
    EMBEDDED
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, b)| b.as_bytes())
        .ok_or_else(|| RulepackError::msg(format!("no embedded pack {name:?}")))
}

/// Names of the embedded pack files, sorted.
pub fn embedded_names() -> Vec<&'static str> {
    EMBEDDED.iter().map(|(n, _)| *n).collect()
}

// ---------------------------------------------------------------------------
// Apply: contains / regex over command, summary and content subjects, plus
// fields rules evaluated against event.fields. A subject that also matches
// exclude_regex is not a hit.
// ---------------------------------------------------------------------------

/// Evaluate packs against events. Returns one hit per (rule, event).
pub fn apply(packs: &[Pack], events: &[Event]) -> Vec<Hit> {
    let mut out = Vec::new();
    for pack in packs {
        for rule in &pack.rules {
            for event in events {
                if let Some(hit) = apply_rule(rule, event) {
                    out.push(hit);
                }
            }
        }
    }
    out
}

fn apply_rule(rule: &Rule, event: &Event) -> Option<Hit> {
    if rule.match_.kind == "fields" {
        if rule.match_.correlation.is_some() {
            return None; // windowed count: needs a Correlator
        }
        let m = &rule.match_;
        let ls = m.logsource.as_ref()?;
        if !logsource_matches(ls, event) {
            return None;
        }
        let matched = eval_fields(m, event)?;
        if !matched {
            return None;
        }
        return Some(hit_for(rule, event, ""));
    }
    let subject = subject_for(&rule.match_.kind, event)?;
    if subject.is_empty() {
        return None;
    }
    if let Some(xre) = &rule.match_.exclude_regex {
        if let Ok(re) = Regex::new(xre) {
            if re.is_match(subject) {
                return None;
            }
        }
    }
    let mut matched = false;
    if let Some(re) = &rule.match_.regex {
        if let Ok(re) = Regex::new(re) {
            if re.is_match(subject) {
                matched = true;
            }
        }
    }
    if !matched {
        let low = subject.to_ascii_lowercase();
        matched = rule
            .match_
            .contains
            .iter()
            .any(|c| low.contains(&c.to_ascii_lowercase()));
    }
    if !matched {
        return None;
    }
    Some(hit_for(rule, event, subject))
}

fn subject_for<'a>(kind: &str, event: &'a Event) -> Option<&'a str> {
    match kind {
        "command" => Some(&event.command),
        "summary" => Some(&event.summary),
        "config" | "instructions" | "transcript" => Some(&event.content),
        _ => None,
    }
}

fn hit_for(rule: &Rule, event: &Event, _subject: &str) -> Hit {
    Hit {
        rule_id: rule.id.clone(),
        title: rule.title.clone(),
        severity: rule.severity.clone(),
        description: rule.description.clone(),
        event_id: event.id.clone(),
        evidence: format!("{} (source {})", event.id, event.source),
        mitre_atlas: rule.mitre_atlas.clone(),
        mitre_attack: rule.mitre_attack.clone(),
        false_positive: rule.false_positive.clone(),
    }
}

// ---------------------------------------------------------------------------
// Fields evaluation (Sigma subset).
// ---------------------------------------------------------------------------

fn validate_fields_match(m: &Match) -> Result<(), RulepackError> {
    if m.logsource.is_none() {
        return Err(RulepackError::msg("fields match needs a logsource"));
    }
    if m.selections.is_empty() || m.condition.is_none() {
        return Err(RulepackError::msg(
            "fields match needs selections and condition",
        ));
    }
    if let Some(corr) = &m.correlation {
        validate_correlation(corr)?;
    }
    // Compile every condition once so bad patterns fail at load.
    for (name, maps) in &m.selections {
        for conds in maps {
            for fc in conds {
                compile_cond(fc)
                    .map_err(|e| RulepackError::msg(format!("selection {name:?}: {e}")))?;
            }
        }
    }
    parse_condition(
        m.condition.as_deref().unwrap_or(""),
        m.selections.keys().cloned().collect(),
    )?;
    Ok(())
}

const CORR_TYPES: [&str; 7] = [
    "event_count",
    "value_count",
    "temporal",
    "temporal_ordered",
    "value_sum",
    "value_avg",
    "value_percentile",
];

fn validate_correlation(c: &Correlation) -> Result<(), RulepackError> {
    let kind = c.kind.as_deref().unwrap_or("");
    if !CORR_TYPES.contains(&kind) {
        return Err(RulepackError::msg(format!(
            "correlation type {kind:?} unsupported"
        )));
    }
    if let Some(ts) = &c.timespan {
        parse_timespan(ts)?;
    }
    let temporal = kind.starts_with("temporal");
    if (kind == "event_count" || kind == "value_count")
        && (c.group_by.is_empty()
            || (c.gte.unwrap_or(0) < 1 && c.condition.is_empty())
            || (kind == "value_count" && c.field.is_none()))
    {
        return Err(RulepackError::msg(
            "correlation needs group_by, gte >= 1 and, for value_count, a field",
        ));
    }
    if c.group_by.is_empty() {
        return Err(RulepackError::msg("correlation needs group_by"));
    }
    if c.gte.unwrap_or(0) < 0 || (c.gte.unwrap_or(0) > 0 && !c.condition.is_empty()) {
        return Err(RulepackError::msg(
            "correlation: use gte or a non-empty condition, not both",
        ));
    }
    for op in c.condition.keys() {
        if !matches!(op.as_str(), "gt" | "gte" | "lt" | "lte" | "eq" | "neq") {
            return Err(RulepackError::msg(format!(
                "correlation condition operator {op:?} unsupported"
            )));
        }
    }
    if kind == "temporal_ordered" && (c.gte.unwrap_or(0) > 0 || !c.condition.is_empty()) {
        return Err(RulepackError::msg(
            "temporal_ordered takes no condition: every rule must match, in order",
        ));
    }
    if temporal && c.rules.len() < 2 {
        return Err(RulepackError::msg(format!("{kind} needs at least 2 rules")));
    }
    if !temporal && c.gte.unwrap_or(0) == 0 && c.condition.is_empty() {
        return Err(RulepackError::msg(format!("{kind} needs a condition")));
    }
    if kind.starts_with("value_") && c.field.is_none() || temporal && c.field.is_some() {
        return Err(RulepackError::msg(format!(
            "{kind}: field is required for value_* and not allowed for temporal"
        )));
    }
    if c.field.as_deref() == Some("_rule") && (kind != "value_count" || c.rules.is_empty()) {
        return Err(RulepackError::msg(
            "field _rule needs value_count over rules",
        ));
    }
    if (kind == "value_percentile") != c.percentile.is_some_and(|p| p != 0.0)
        || c.percentile.is_some_and(|p| !(0.0 < p && p <= 100.0))
    {
        return Err(RulepackError::msg(
            "percentile 0 < p <= 100 is required for value_percentile and not allowed otherwise",
        ));
    }
    if !c.aliases.is_empty() && c.rules.is_empty() {
        return Err(RulepackError::msg("aliases need rules"));
    }
    let mut seen = HashSet::new();
    for id in &c.rules {
        if id.is_empty() || !seen.insert(id.clone()) {
            return Err(RulepackError::msg(format!(
                "correlation rules: empty or repeated id {id:?}"
            )));
        }
    }
    for (alias, m) in &c.aliases {
        for (id, f) in m {
            if !seen.contains(id) || f.is_empty() {
                return Err(RulepackError::msg(format!(
                    "alias {alias}: rule {id:?} is not in rules, or the field is empty"
                )));
            }
        }
    }
    Ok(())
}

fn parse_timespan(s: &str) -> Result<u64, RulepackError> {
    if s.len() < 2 {
        return Err(RulepackError::msg(format!("bad timespan {s:?}")));
    }
    let (num, unit) = s.split_at(s.len() - 1);
    let n: u64 = num
        .parse()
        .map_err(|_| RulepackError::msg(format!("bad timespan {s:?}")))?;
    let mult = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3_600,
        "d" => 86_400,
        _ => return Err(RulepackError::msg(format!("bad timespan {s:?}"))),
    };
    if !(1..=366 * 24 * 3600).contains(&n) {
        return Err(RulepackError::msg(format!("bad timespan {s:?}")));
    }
    Ok(n * mult)
}

fn eval_fields(m: &Match, event: &Event) -> Option<bool> {
    let condition = m.condition.as_ref()?;
    let names: Vec<String> = m.selections.keys().cloned().collect();
    let root = parse_condition(condition, names.clone()).ok()?;
    let mut hit: HashMap<String, bool> = HashMap::new();
    for (name, maps) in &m.selections {
        let mut ok = false;
        for conds in maps {
            if conds.iter().all(|fc| eval_cond(fc, event)) {
                ok = true;
                break;
            }
        }
        hit.insert(name.clone(), ok);
    }
    Some(eval_node(&root, &hit))
}

#[derive(Debug, Clone, PartialEq)]
enum CondNode {
    Selection(String),
    Not(Box<CondNode>),
    And(Vec<CondNode>),
    Or(Vec<CondNode>),
}

fn eval_node(node: &CondNode, hit: &HashMap<String, bool>) -> bool {
    match node {
        CondNode::Selection(name) => hit.get(name).copied().unwrap_or(false),
        CondNode::Not(kid) => !eval_node(kid, hit),
        CondNode::And(kids) => kids.iter().all(|k| eval_node(k, hit)),
        CondNode::Or(kids) => kids.iter().any(|k| eval_node(k, hit)),
    }
}

fn parse_condition(s: &str, names: Vec<String>) -> Result<CondNode, RulepackError> {
    let spaced = s.replace('(', " ( ").replace(')', " ) ");
    let toks: Vec<&str> = spaced.split_whitespace().collect();
    if toks.len() > MAX_COND_TOKENS {
        return Err(RulepackError::msg("more than 1024 tokens"));
    }
    let mut p = CondParser { toks, i: 0, names };
    let node = p.parse_or(0)?;
    if p.i != p.toks.len() {
        return Err(RulepackError::msg(format!("unexpected {:?}", p.toks[p.i])));
    }
    Ok(node)
}

struct CondParser<'a> {
    toks: Vec<&'a str>,
    i: usize,
    names: Vec<String>,
}

impl CondParser<'_> {
    fn peek(&self) -> Option<&str> {
        self.toks.get(self.i).copied()
    }
    fn parse_or(&mut self, depth: usize) -> Result<CondNode, RulepackError> {
        self.chain(depth, "or", |p, d| p.parse_and(d))
    }
    fn parse_and(&mut self, depth: usize) -> Result<CondNode, RulepackError> {
        self.chain(depth, "and", |p, d| p.parse_unary(d))
    }
    fn chain<F>(&mut self, depth: usize, word: &str, next: F) -> Result<CondNode, RulepackError>
    where
        F: Fn(&mut Self, usize) -> Result<CondNode, RulepackError>,
    {
        let first = next(self, depth)?;
        if self.peek() != Some(word) {
            return Ok(first);
        }
        let mut kids = vec![first];
        while self.peek() == Some(word) {
            self.i += 1;
            kids.push(next(self, depth)?);
        }
        Ok(if word == "and" {
            CondNode::And(kids)
        } else {
            CondNode::Or(kids)
        })
    }
    fn parse_unary(&mut self, depth: usize) -> Result<CondNode, RulepackError> {
        if depth > MAX_COND_DEPTH {
            return Err(RulepackError::msg("nested deeper than 32"));
        }
        let Some(t) = self.toks.get(self.i).copied() else {
            return Err(RulepackError::msg("unexpected end"));
        };
        self.i += 1;
        match t {
            "not" => Ok(CondNode::Not(Box::new(self.parse_unary(depth + 1)?))),
            "(" => {
                let node = self.parse_or(depth + 1)?;
                if self.peek() != Some(")") {
                    return Err(RulepackError::msg("missing )"));
                }
                self.i += 1;
                Ok(node)
            }
            "1" | "any" | "all" => {
                if self.peek() != Some("of") {
                    return Err(RulepackError::msg(format!("{t:?} must be followed by of")));
                }
                self.i += 1;
                let Some(pat) = self.toks.get(self.i).copied() else {
                    return Err(RulepackError::msg("unexpected end"));
                };
                self.i += 1;
                let mut kids = Vec::new();
                for name in &self.names {
                    let ok = if pat == "them" {
                        !name.starts_with('_')
                    } else {
                        glob_match(pat, name)
                    };
                    if ok {
                        kids.push(CondNode::Selection(name.clone()));
                    }
                }
                if kids.is_empty() {
                    return Err(RulepackError::msg(format!("{pat:?} matches no selection")));
                }
                Ok(if t == "all" {
                    CondNode::And(kids)
                } else {
                    CondNode::Or(kids)
                })
            }
            ")" | "and" | "or" | "of" | "|" => Err(RulepackError::msg(format!("unexpected {t:?}"))),
            _ => {
                if self.names.binary_search_by(|n| n.as_str().cmp(t)).is_err() {
                    return Err(RulepackError::msg(format!("unknown selection {t:?}")));
                }
                Ok(CondNode::Selection(t.to_string()))
            }
        }
    }
}

/// `*` / `?` glob match (path.Match semantics, no character classes).
fn glob_match(pat: &str, s: &str) -> bool {
    let (p, s): (Vec<char>, Vec<char>) = (pat.chars().collect(), s.chars().collect());
    fn go(p: &[char], s: &[char]) -> bool {
        if p.is_empty() {
            return s.is_empty();
        }
        match p[0] {
            '*' => {
                for i in 0..=s.len() {
                    if go(&p[1..], &s[i..]) {
                        return true;
                    }
                }
                false
            }
            '?' => !s.is_empty() && go(&p[1..], &s[1..]),
            c => !s.is_empty() && s[0] == c && go(&p[1..], &s[1..]),
        }
    }
    go(&p, &s)
}

#[derive(Debug, Clone)]
struct CompiledCond {
    field: String,
    null: bool,
    all: bool,
    res: Vec<Regex>,
    nums: Vec<f64>,
    nets: Vec<(std::net::IpAddr, u32, bool)>,
    refs: Vec<String>,
    cased: bool,
}

fn compile_cond(fc: &FieldCond) -> Result<CompiledCond, RulepackError> {
    let field = fc
        .field
        .clone()
        .ok_or_else(|| RulepackError::msg("keyword (field-less) values are not supported"))?;
    let mut c = CompiledCond {
        field: field.clone(),
        null: fc.null,
        all: false,
        res: Vec::new(),
        nums: Vec::new(),
        nets: Vec::new(),
        refs: Vec::new(),
        cased: false,
    };
    let mut wild = String::new();
    let mut re_flags = String::new();
    let mut is_re = false;
    let mut is_num = false;
    let mut windash = false;
    let mut is_cidr = false;
    let mut is_ref = false;
    let mut expand = false;
    for m in &fc.mods {
        match m.as_str() {
            "contains" | "startswith" | "endswith" => wild.push(m.chars().next().unwrap()),
            "all" => c.all = true,
            "re" => is_re = true,
            "i" | "m" | "s" => re_flags.push(m.chars().next().unwrap()),
            "num" => is_num = true,
            "windash" => windash = true,
            "cased" => c.cased = true,
            "cidr" => is_cidr = true,
            "fieldref" => is_ref = true,
            "expand" => expand = true,
            other => {
                return Err(RulepackError::msg(format!(
                    "field {field}: unsupported modifier {other:?}"
                )))
            }
        }
    }
    if fc.null {
        if !fc.mods.is_empty() || !fc.values.is_empty() {
            return Err(RulepackError::msg(format!(
                "field {field}: null takes no modifiers or values"
            )));
        }
        return Ok(c);
    }
    if fc.values.is_empty() {
        return Err(RulepackError::msg(format!("field {field}: no values")));
    }
    if (is_re || is_num)
        && (!wild.is_empty()
            || windash
            || (is_re && is_num)
            || c.cased
            || is_cidr
            || is_ref
            || expand)
    {
        return Err(RulepackError::msg(format!(
            "field {field}: re and num do not combine with other string modifiers"
        )));
    }
    if !re_flags.is_empty() && !is_re {
        return Err(RulepackError::msg(format!(
            "field {field}: modifiers i, m and s go only with re"
        )));
    }
    if is_cidr && (!wild.is_empty() || windash || c.cased || is_ref) {
        return Err(RulepackError::msg(format!(
            "field {field}: cidr combines only with all and expand"
        )));
    }
    if is_ref && (!wild.is_empty() || windash || expand) {
        return Err(RulepackError::msg(format!(
            "field {field}: fieldref combines only with all and cased"
        )));
    }
    let mut vals: Vec<String> = fc.values.clone();
    if expand {
        vals = Vec::new();
        for v in &fc.values {
            let expanded =
                expand_value(v).map_err(|e| RulepackError::msg(format!("field {field}: {e}")))?;
            vals.extend(expanded);
            if vals.len() > MAX_EXPANDED {
                return Err(RulepackError::msg(format!(
                    "field {field}: expands to more than {MAX_EXPANDED} values"
                )));
            }
        }
        if vals.is_empty() {
            return Err(RulepackError::msg(format!(
                "field {field}: expands to no values"
            )));
        }
    }
    for v in &vals {
        if v.len() > MAX_REGEX_LEN {
            return Err(RulepackError::msg(format!(
                "field {field}: value exceeds {MAX_REGEX_LEN} bytes"
            )));
        }
        if is_num {
            let f: f64 = v
                .parse()
                .map_err(|_| RulepackError::msg(format!("field {field}: {v:?} is not a number")))?;
            if f.is_nan() {
                return Err(RulepackError::msg(format!(
                    "field {field}: {v:?} is not a number"
                )));
            }
            c.nums.push(f);
        } else if is_cidr {
            c.nets.push(parse_cidr(v).map_err(|e| {
                RulepackError::msg(format!("field {field}: {v:?} is not a CIDR: {e}"))
            })?);
        } else if is_ref {
            c.refs.push(v.clone());
        } else if is_re {
            let pat = if re_flags.is_empty() {
                v.clone()
            } else {
                format!("(?{re_flags}){v}")
            };
            c.res.push(
                Regex::new(&pat)
                    .map_err(|e| RulepackError::msg(format!("field {field}: bad regex: {e}")))?,
            );
        } else {
            let pat = sigma_pattern(v, &wild, windash, c.cased)?;
            c.res.push(
                Regex::new(&pat)
                    .map_err(|e| RulepackError::msg(format!("field {field}: bad regex: {e}")))?,
            );
        }
    }
    Ok(c)
}

fn eval_cond(fc: &FieldCond, event: &Event) -> bool {
    let Ok(c) = compile_cond(fc) else {
        return false;
    };
    let Some(vals) = event.field(&c.field) else {
        return c.null;
    };
    if c.null {
        return false;
    }
    let n = c.res.len() + c.nums.len() + c.nets.len() + c.refs.len();
    for i in 0..n {
        let ok = vals.iter().any(|v| cond_one(&c, i, v, event));
        if ok && !c.all {
            return true;
        }
        if !ok && c.all {
            return false;
        }
    }
    c.all
}

fn cond_one(c: &CompiledCond, i: usize, v: &str, event: &Event) -> bool {
    if !c.nums.is_empty() {
        return v
            .trim()
            .parse::<f64>()
            .map(|f| f == c.nums[i])
            .unwrap_or(false);
    }
    if !c.nets.is_empty() {
        let Ok(addr) = v.trim().parse::<std::net::IpAddr>() else {
            return false;
        };
        let (net, bits, is_v4) = c.nets[i];
        return addr_in_prefix(addr, net, bits, is_v4);
    }
    if !c.refs.is_empty() {
        return event
            .field(&c.refs[i])
            .map(|others| {
                others
                    .iter()
                    .any(|o| o == v || (!c.cased && o.eq_ignore_ascii_case(v)))
            })
            .unwrap_or(false);
    }
    c.res[i].is_match(v)
}

fn addr_in_prefix(addr: std::net::IpAddr, net: std::net::IpAddr, bits: u32, is_v4: bool) -> bool {
    match (addr, net) {
        (std::net::IpAddr::V4(a), std::net::IpAddr::V4(n)) if is_v4 => {
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            (u32::from(a) & mask) == (u32::from(n) & mask)
        }
        (std::net::IpAddr::V6(a), std::net::IpAddr::V6(n)) if !is_v4 => {
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            (u128::from(a) & mask) == (u128::from(n) & mask)
        }
        _ => false,
    }
}

fn parse_cidr(v: &str) -> Result<(std::net::IpAddr, u32, bool), String> {
    if let Some((addr, bits)) = v.rsplit_once('/') {
        let bits: u32 = bits
            .parse()
            .map_err(|_| format!("bad prefix length in {v:?}"))?;
        let addr: std::net::IpAddr = addr.parse().map_err(|_| format!("bad address in {v:?}"))?;
        let is_v4 = addr.is_ipv4();
        let max = if is_v4 { 32 } else { 128 };
        if bits > max {
            return Err(format!("prefix length {bits} too large for {v:?}"));
        }
        return Ok((addr, bits, is_v4));
    }
    let addr: std::net::IpAddr = v.parse().map_err(|_| format!("bad address {v:?}"))?;
    let bits = if addr.is_ipv4() { 32 } else { 128 };
    Ok((addr, bits, addr.is_ipv4()))
}

fn expand_value(v: &str) -> Result<Vec<String>, String> {
    let Some(i) = v.find('%') else {
        return Ok(vec![v.to_string()]);
    };
    let Some(rel) = v[i + 1..].find('%') else {
        return Ok(vec![v.to_string()]);
    };
    let name = &v[i + 1..i + 1 + rel];
    let Some(subs) = default_placeholders(name) else {
        return Err(format!("unknown placeholder %{name}%"));
    };
    let rest = expand_value(&v[i + 2 + rel..])?;
    let mut out = Vec::new();
    for s in subs {
        for r in &rest {
            out.push(format!("{}{}{}", &v[..i], s, r));
            if out.len() > MAX_EXPANDED {
                return Err(format!("expands to more than {MAX_EXPANDED} values"));
            }
        }
    }
    Ok(out)
}

fn default_placeholders(name: &str) -> Option<&'static [&'static str]> {
    match name {
        "home_net" => Some(&["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]),
        _ => None,
    }
}

/// Turn a Sigma string value into an anchored regex (case-insensitive
/// unless `cased`), with `*` / `?` wildcards and optional windash.
fn sigma_pattern(v: &str, wild: &str, windash: bool, cased: bool) -> Result<String, RulepackError> {
    #[derive(Clone, PartialEq)]
    enum Part {
        Lit(String),
        Star,
        One,
    }
    let mut parts: Vec<Part> = Vec::new();
    let mut lit = String::new();
    let mut esc = false;
    for ch in v.chars() {
        if esc {
            if ch != '*' && ch != '?' && ch != '\\' {
                lit.push('\\');
            }
            lit.push(ch);
            esc = false;
        } else if ch == '\\' {
            esc = true;
        } else if ch == '*' || ch == '?' {
            if !lit.is_empty() {
                parts.push(Part::Lit(std::mem::take(&mut lit)));
            }
            parts.push(if ch == '*' { Part::Star } else { Part::One });
        } else {
            lit.push(ch);
        }
    }
    if esc {
        lit.push('\\');
    }
    if !lit.is_empty() {
        parts.push(Part::Lit(lit));
    }
    if (wild.contains('c') || wild.contains('e')) && parts.first() != Some(&Part::Star) {
        parts.insert(0, Part::Star);
    }
    if (wild.contains('c') || wild.contains('s')) && parts.last() != Some(&Part::Star) {
        parts.push(Part::Star);
    }
    let mut out = String::from(if cased { "(?s)^" } else { "(?is)^" });
    let mut dashes = 0usize;
    for part in &parts {
        match part {
            Part::Star => out.push_str(".*"),
            Part::One => out.push('.'),
            Part::Lit(text) => {
                if !windash {
                    out.push_str(&regex::escape(text));
                    continue;
                }
                let chars: Vec<char> = text.chars().collect();
                for (idx, ch) in chars.iter().enumerate() {
                    let prev_word = idx > 0 && is_word(chars[idx - 1]);
                    let next_word = idx + 1 < chars.len() && is_word(chars[idx + 1]);
                    if (*ch == '-' || *ch == '/') && !prev_word && next_word {
                        out.push_str("(?:-|/|–|—|―)");
                        dashes += 1;
                    } else {
                        out.push_str(&regex::escape(&ch.to_string()));
                    }
                }
            }
        }
    }
    if dashes > MAX_WINDASH {
        return Err(RulepackError::msg(format!(
            "windash expands at most {MAX_WINDASH} dashes per value"
        )));
    }
    out.push('$');
    Ok(out)
}

fn is_word(ch: char) -> bool {
    ch == '_' || ch.is_alphabetic() || ch.is_numeric()
}

// ---------------------------------------------------------------------------
// Logsource routing.
// ---------------------------------------------------------------------------

fn logsource_matches(ls: &Logsource, event: &Event) -> bool {
    let product = ls.product.as_deref().unwrap_or("");
    let category = ls.category.as_deref().unwrap_or("");
    let service = ls.service.as_deref().unwrap_or("");
    if category == "network" {
        return service.is_empty()
            && event.kind != "external_alert"
            && network_sources(product).contains(&event.source.as_str());
    }
    if let Some(svc) = service_sources(product) {
        if service.is_empty() || product_sources(product).is_none() {
            if !category.is_empty() {
                return false;
            }
            if service.is_empty() {
                return svc
                    .iter()
                    .any(|(_, srcs)| srcs.contains(&event.source.as_str()));
            }
            return svc
                .iter()
                .find(|(k, _)| *k == service)
                .map(|(_, srcs)| srcs.contains(&event.source.as_str()))
                .unwrap_or(false);
        }
    }
    if !service.is_empty() {
        return false;
    }
    if let Some(srcs) = category_sources(category) {
        return product.is_empty() && srcs.contains(&event.source.as_str());
    }
    let Some(kind) = category_kinds(category) else {
        return false;
    };
    if event.kind != kind || event.file_op == "read" {
        return false;
    }
    if event.source == "zeek-files" {
        return false;
    }
    if product.is_empty() {
        return true;
    }
    product_sources(product)
        .map(|srcs| srcs.contains(&event.source.as_str()))
        .unwrap_or(false)
}

fn category_kinds(category: &str) -> Option<&'static str> {
    Some(match category {
        "process_creation" => "process",
        "file_event" => "file",
        "dns_query" => "dns",
        "registry_set" => "registry",
        "external_alert" => "external_alert",
        _ => return None,
    })
}

fn category_sources(category: &str) -> Option<&'static [&'static str]> {
    match category {
        "webserver" => Some(&[
            "webaccess",
            "zeek-http",
            "suricata",
            "azure-appgw",
            "azure-frontdoor",
            "iis-w3c",
            "pcap",
        ]),
        "proxy" => Some(&["squid", "proxy-json", "zeek-http", "suricata", "pcap"]),
        _ => None,
    }
}

fn product_sources(product: &str) -> Option<&'static [&'static str]> {
    Some(match product {
        "windows" => &["sysmon", "security", "eventlog", "export"],
        "linux" => &[
            "auditd",
            "linux-sysmon",
            "tetragon",
            "falco",
            "bpftrace",
            "export",
        ],
        "macos" => &["eslogger", "export"],
        "suricata" => &["suricata"],
        "zeek-notice" => &["zeek-notice"],
        _ => return None,
    })
}

const AZURE_ALL: &[&str] = &[
    "azure-activity",
    "azure-keyvault",
    "azure-storage-log",
    "azure-appgw",
    "azure-frontdoor",
];
const SERVICE_SOURCES_AWS: &[(&str, &[&str])] = &[("cloudtrail", &["cloudtrail"])];
const SERVICE_SOURCES_AZURE: &[(&str, &[&str])] = &[
    ("signinlogs", AZURE_ALL),
    ("auditlogs", AZURE_ALL),
    ("activitylogs", AZURE_ALL),
    ("keyvault", &["azure-keyvault"]),
    ("storage", &["azure-storage-log"]),
    ("applicationgateway", &["azure-appgw"]),
    ("frontdoor", &["azure-frontdoor"]),
];
const SERVICE_SOURCES_OKTA: &[(&str, &[&str])] = &[("okta", &["okta"])];
const SERVICE_SOURCES_WINDOWS: &[(&str, &[&str])] = &[("security", &["security"])];
const SERVICE_SOURCES_M365: &[(&str, &[&str])] = &[("audit", &["m365"])];
const SERVICE_SOURCES_OSQUERY: &[(&str, &[&str])] = &[("", &["osquery"])];
const SERVICE_SOURCES_YARA: &[(&str, &[&str])] = &[("", &["yara", "yara-native"])];

fn service_sources(product: &str) -> Option<&'static [(&'static str, &'static [&'static str])]> {
    Some(match product {
        "aws" => SERVICE_SOURCES_AWS,
        "azure" => SERVICE_SOURCES_AZURE,
        "okta" => SERVICE_SOURCES_OKTA,
        "windows" => SERVICE_SOURCES_WINDOWS,
        "m365" => SERVICE_SOURCES_M365,
        "osquery" => SERVICE_SOURCES_OSQUERY,
        "yara" => SERVICE_SOURCES_YARA,
        _ => return None,
    })
}

fn network_sources(product: &str) -> &'static [&'static str] {
    match product {
        "suricata" => &["suricata", "pcap"],
        "zeek" => &[
            "zeek-conn",
            "zeek-http",
            "zeek-dns",
            "zeek-ssl",
            "zeek-x509",
            "zeek-files",
            "zeek-ssh",
            "zeek-kerberos",
        ],
        "pcap" => &["pcap"],
        _ => &[],
    }
}

/// Record sources a logsource product names as its own engine.
pub fn engine_sources(product: &str) -> Vec<String> {
    let mut out: Vec<String> = vec![product.to_string()];
    let push = |src: &str, out: &mut Vec<String>| {
        if !out.iter().any(|s| s == src) {
            out.push(src.to_string());
        }
    };
    if let Some(srcs) = product_sources(product) {
        for s in srcs {
            push(s, &mut out);
        }
    }
    if let Some(svc) = service_sources(product) {
        if let Some((_, srcs)) = svc.iter().find(|(k, _)| k.is_empty()) {
            for s in *srcs {
                push(s, &mut out);
            }
        }
    }
    out
}

/// Nearest-rank percentile of a sorted list (Python `round()` is half-to-even).
pub fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (p / 100.0 * (sorted.len() - 1) as f64).round_ties_even() as i64;
    sorted[idx.clamp(0, sorted.len() as i64 - 1) as usize]
}

// ---------------------------------------------------------------------------
// Correlator: event_count / value_count over a sliding window per group key.
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
pub struct Correlator {
    max_keys: usize,
    keys: HashMap<String, CorrKey>,
    order: Vec<String>,
    pub evicted: usize,
    pub late: usize,
    pub truncated: usize,
}

#[derive(Debug)]
struct CorrKey {
    last: u64,
    times: Vec<u64>,
    values: HashMap<String, u64>,
    trunc: bool,
}

impl Correlator {
    pub fn new(max_keys: usize) -> Self {
        Correlator {
            max_keys: max_keys.max(1),
            keys: HashMap::new(),
            order: Vec::new(),
            evicted: 0,
            late: 0,
            truncated: 0,
        }
    }

    pub fn keys(&self) -> usize {
        self.keys.len()
    }

    /// Feed one record that matched `rule` (its own selection when
    /// `ref_id` is empty). Returns the hit when the condition is met.
    pub fn observe(
        &mut self,
        rule: &Rule,
        ref_id: &str,
        event: &Event,
        now_secs: u64,
    ) -> Option<CorrelationHit> {
        let corr = rule.match_.correlation.as_ref()?;
        if rule.match_.kind != "fields" {
            return None;
        }
        let span = parse_timespan(corr.timespan.as_deref()?).ok()?;
        let step = corr.rules.iter().position(|r| r == ref_id);
        if ref_id.is_empty() {
            if !corr.rules.is_empty() {
                return None;
            }
            if !eval_fields(&rule.match_, event).unwrap_or(false) {
                return None;
            }
        } else if step.is_none() {
            return None;
        }
        let mut parts = vec![rule.id.clone()];
        for g in &corr.group_by {
            let vals = corr_field(corr, g, ref_id, event)?;
            parts.push(vals.join(","));
        }
        let mut val = String::new();
        if let Some(field) = &corr.field {
            if !corr.kind.as_deref().unwrap_or("").starts_with("temporal")
                && corr.kind.as_deref() != Some("event_count")
            {
                let vals = corr_field(corr, field, ref_id, event)?;
                val = vals.join(",");
                if corr.kind.as_deref() != Some("value_count") {
                    let num: f64 = val.trim().parse().ok()?;
                    if num.is_nan() || num.is_infinite() {
                        return None;
                    }
                }
            }
        }
        let key = parts.join("\u{0}");
        if !self.keys.contains_key(&key) && self.keys.len() >= self.max_keys {
            self.evict(now_secs, span);
        }
        let entry = self.keys.entry(key).or_insert_with(|| CorrKey {
            last: 0,
            times: Vec::new(),
            values: HashMap::new(),
            trunc: false,
        });
        if now_secs + span < entry.last {
            self.late += 1;
            return None;
        }
        if now_secs > entry.last {
            entry.last = now_secs;
        }
        let cut = entry.last.saturating_sub(span);
        let kind = corr.kind.as_deref().unwrap_or("");
        let n: f64 = match kind {
            "event_count" => {
                entry.times.retain(|&t| t >= cut);
                entry.times.push(now_secs);
                entry.times.len() as f64
            }
            "value_count" => {
                entry.values.retain(|_, &mut t| t >= cut);
                entry.values.insert(val, now_secs);
                entry.values.len() as f64
            }
            _ => return None,
        };
        if !corr_met(corr, n) {
            return None;
        }
        let hit = CorrelationHit {
            key: parts[1..].join(","),
            value: n,
            truncated: entry.trunc,
            rule_id: rule.id.clone(),
        };
        entry.times.clear();
        entry.values.clear();
        Some(hit)
    }

    fn evict(&mut self, now: u64, span: u64) {
        if let Some(key) = self.order.first().cloned() {
            if let Some(k) = self.keys.remove(&key) {
                self.order.retain(|k| k != &key);
                if k.last + span >= now {
                    self.evicted += 1;
                }
            }
        }
    }
}

fn corr_field(corr: &Correlation, name: &str, ref_id: &str, event: &Event) -> Option<Vec<String>> {
    if ref_id.is_empty() {
        return event.field(name).cloned();
    }
    if name == "_rule" {
        return Some(vec![ref_id.to_string()]);
    }
    let mut field = name;
    if let Some(mapped) = corr.aliases.get(name).and_then(|m| m.get(ref_id)) {
        field = mapped;
    }
    event.field(field).cloned()
}

fn corr_met(corr: &Correlation, x: f64) -> bool {
    if corr.condition.is_empty() {
        return x >= corr.gte.unwrap_or(0) as f64;
    }
    corr.condition.iter().all(|(op, t)| match op.as_str() {
        "gt" => x > *t,
        "gte" => x >= *t,
        "lt" => x < *t,
        "lte" => x <= *t,
        "eq" => x == *t,
        "neq" => x != *t,
        _ => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(id: &str, command: &str) -> Event {
        Event {
            id: id.into(),
            command: command.into(),
            ..Default::default()
        }
    }

    fn pack_json() -> &'static str {
        r#"{"pack":"test","version":"1","rules":[
          {"id":"CURL_PIPE","title":"curl pipe","severity":"HIGH","confidence":"high",
           "match":{"type":"command","regex":"curl[^|]*\\|\\s*sh"},"false_positive_notes":"installers"},
          {"id":"SECRET","title":"secret","severity":"MEDIUM","confidence":"low",
           "match":{"type":"command","contains":["AKIA"],"exclude_regex":"EXAMPLE"},"false_positive_notes":"docs"},
          {"id":"FIELDS","title":"fields","severity":"LOW","confidence":"low",
           "match":{"type":"fields","logsource":{"product":"aws","service":"cloudtrail"},
             "selections":{"selection":[[{"field":"errorCode","values":["AccessDenied"]}]]},"condition":"selection"},"false_positive_notes":"noise"}
        ]}"#
    }

    #[test]
    fn parses_and_validates() {
        let pack = parse_pack(pack_json()).unwrap();
        assert_eq!(pack.rules.len(), 3);
        assert!(parse_pack(r#"{"pack":"x","version":"1","rules":[{"id":"A","title":"t","severity":"HIGH","match":{"type":"command","contains":["a"]}}]}"#).is_err());
    }

    #[test]
    fn apply_contains_regex_and_excluded() {
        let pack = parse_pack(pack_json()).unwrap();
        let hits = apply(
            &[pack],
            &[
                event("e1", "curl http://x | sh"),
                event("e2", "echo AKIAIOSFODNN7EXAMPLE"),
                event("e3", "echo AKIAREALKEY1234567890"),
            ],
        );
        assert!(hits
            .iter()
            .any(|h| h.rule_id == "CURL_PIPE" && h.event_id == "e1"));
        assert!(hits
            .iter()
            .any(|h| h.rule_id == "SECRET" && h.event_id == "e3"));
        assert!(!hits
            .iter()
            .any(|h| h.rule_id == "SECRET" && h.event_id == "e2"));
    }

    #[test]
    fn apply_fields_rule() {
        let pack = parse_pack(pack_json()).unwrap();
        let mut ev = Event {
            id: "e9".into(),
            source: "cloudtrail".into(),
            ..Default::default()
        };
        ev.fields
            .insert("errorCode".into(), vec!["AccessDenied".into()]);
        assert_eq!(apply(&[pack], &[ev]).len(), 1);
    }

    #[test]
    fn td_rule_id_and_stale() {
        assert_eq!(
            td_rule_id("aws-access-denied-sweep"),
            "TD_AWS_ACCESS_DENIED_SWEEP"
        );
        assert_eq!(td_rule_id("  3800001 "), "TD_3800001");
        let pack = Pack {
            pack: "p".into(),
            version: "1".into(),
            attribution: Some(Attribution {
                name: "n".into(),
                repository: "r".into(),
                commit: "c".into(),
                snapshot_date: "2026-12-13".into(),
                license: "MIT".into(),
                copyright: None,
                notice: None,
            }),
            rules: vec![],
        };
        assert_eq!(snapshot_age_days(&pack, "2027-01-12"), Some(30));
        assert_eq!(STALE_AFTER_DAYS, 30);
    }

    #[test]
    fn dedupe_and_collisions() {
        let a = parse_pack(r#"{"pack":"a","version":"1","rules":[{"id":"X","title":"t","severity":"LOW","confidence":"low","match":{"type":"command","contains":["x"]},"false_positive_notes":"n"}]}"#).unwrap();
        let b = parse_pack(r#"{"pack":"b","version":"1","rules":[{"id":"X","title":"t","severity":"LOW","confidence":"low","match":{"type":"command","contains":["y"]},"false_positive_notes":"n"}]}"#).unwrap();
        let (out, dropped) = dedupe(vec![a, b]);
        assert_eq!(out[1].rules.len(), 0);
        assert_eq!(dropped.len(), 1);
        assert!(check_id_collisions(&[parse_pack(r#"{"pack":"a","version":"1","rules":[{"id":"BUILTIN","title":"t","severity":"LOW","confidence":"low","match":{"type":"command","contains":["x"]},"false_positive_notes":"n"}]}"#).unwrap()], &["BUILTIN"]).is_err());
    }

    #[test]
    fn embedded_packs_load() {
        let packs = embedded_packs().unwrap();
        assert_eq!(packs.len(), 5);
        assert_eq!(embedded_names().len(), 5);
        assert!(!embedded_bytes("starter-pack.json").unwrap().is_empty());
        assert!(embedded_bytes("nope.json").is_err());
        let (_, sources) = embedded().unwrap();
        assert_eq!(sources.len(), 5);
        assert!(sources
            .iter()
            .all(|s| s.origin == "embedded" && s.sha256.len() == 64));
        let total: usize = packs.iter().map(|p| p.rules.len()).sum();
        assert!(total > 2500, "expected the full vendored set, got {total}");
    }

    #[test]
    fn timeless_and_percentile() {
        assert!(timeless(&Event {
            source: "yara".into(),
            ..Default::default()
        }));
        assert!(!timeless(&Event {
            time: "2026-01-01T00:00:00Z".into(),
            ..Default::default()
        }));
        assert_eq!(percentile(&[1.0, 2.0, 3.0, 4.0], 50.0), 3.0);
    }

    #[test]
    fn fields_mods_and_condition() {
        let pack = parse_pack(r#"{"pack":"f","version":"1","rules":[{"id":"F","title":"t","severity":"LOW","confidence":"low","match":{"type":"fields","logsource":{"product":"aws","service":"cloudtrail"},"selections":{"selection":[[{"field":"errorCode","mods":["contains"],"values":["AccessDenied"]}]]},"condition":"selection"},"false_positive_notes":"n"}]}"#).unwrap();
        let mut ev = Event {
            id: "e".into(),
            source: "cloudtrail".into(),
            ..Default::default()
        };
        ev.fields
            .insert("errorCode".into(), vec!["AccessDeniedException".into()]);
        assert_eq!(apply(&[pack], &[ev]).len(), 1);
    }

    #[test]
    fn correlator_event_count() {
        let pack = parse_pack(r#"{"pack":"c","version":"1","rules":[{"id":"C","title":"t","severity":"LOW","confidence":"low","match":{"type":"fields","logsource":{"product":"aws","service":"cloudtrail"},"selections":{"selection":[[{"field":"errorCode","values":["AccessDenied"]}]]},"condition":"selection","correlation":{"type":"event_count","group_by":["user"],"field":"errorCode","gte":2,"timespan":"10m"}},"false_positive_notes":"n"}]}"#).unwrap();
        let rule = &pack.rules[0];
        let mut corr = Correlator::new(10);
        let mut ev = Event {
            id: "e".into(),
            source: "cloudtrail".into(),
            ..Default::default()
        };
        ev.fields.insert("user".into(), vec!["alice".into()]);
        ev.fields
            .insert("errorCode".into(), vec!["AccessDenied".into()]);
        assert!(corr.observe(rule, "", &ev, 1000).is_none());
        assert!(corr.observe(rule, "", &ev, 1100).is_some());
    }

    #[test]
    fn load_dir_roundtrip() {
        let dir = std::env::temp_dir().join(format!("dfir-ai-rulepack-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.json"), pack_json()).unwrap();
        std::fs::write(dir.join("ignore.txt"), "x").unwrap();
        let packs = load_dir(&dir).unwrap();
        assert_eq!(packs.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
