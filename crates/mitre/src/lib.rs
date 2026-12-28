//! Pinned threat catalogs AgentDFIR maps its detections to, plus the ATLAS
//! relevance inventory that says, for every ATLAS technique, whether an
//! endpoint and agent forensic tool can observe it and which rules and
//! chains answer it.
//!
//! Everything here is embedded data, ported from the Go `internal/mitre`
//! package and regenerated from exact upstream releases:
//!
//! - `data/atlas.json` — MITRE ATLAS 2026.09: technique IDs, names, tactic membership
//! - `data/attack-enterprise.json` — MITRE ATT&CK Enterprise v20.0: active
//!   techniques, revoked -> replacement, deprecated
//! - `data/owasp.json` — OWASP Top 10 for LLM Applications 2025 and for
//!   Agentic Applications 2026 (hand-maintained)
//! - `data/migrations.json` — every catalog ID AgentDFIR stopped citing, and
//!   what replaced it
//! - `data/atlas-relevance.json` — one record per ATLAS technique
//!   (hand-maintained)
//!
//! Lookups are built lazily from the embedded JSON on first use and cached
//! in a [`OnceLock`]; every lookup answers "unknown" if the embedded tables
//! fail to parse (see [`load_error`]).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::OnceLock;

/// Pinned catalog versions. Tests keep them equal to the embedded data.
pub const ATLAS_VERSION: &str = "2026.09";
pub const ATTACK_VERSION: &str = "20.0";

const ATLAS_JSON: &str = include_str!("../data/atlas.json");
const ATTACK_JSON: &str = include_str!("../data/attack-enterprise.json");
const OWASP_JSON: &str = include_str!("../data/owasp.json");
const MIGRATIONS_JSON: &str = include_str!("../data/migrations.json");
const RELEVANCE_JSON: &str = include_str!("../data/atlas-relevance.json");

// ATT&CK technique status values.
pub const STATUS_ACTIVE: &str = "active";
pub const STATUS_REVOKED: &str = "revoked";
pub const STATUS_DEPRECATED: &str = "deprecated";
pub const STATUS_UNKNOWN: &str = "unknown";

// ATLAS relevance classes.
pub const CLASS_DIRECT: &str = "direct"; // the technique itself leaves agent/endpoint evidence AgentDFIR reads
pub const CLASS_SUPPORTING: &str = "supporting"; // only its precursors or effects are observable
pub const CLASS_OUT_OF_SCOPE: &str = "out_of_scope"; // happens outside the systems AgentDFIR examines
pub const CLASS_UNOBSERVABLE: &str = "unobservable"; // in scope, but leaves no evidence AgentDFIR can read

/// An ATLAS tactic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tactic {
    pub id: String,
    pub name: String,
}

/// An ATLAS technique or sub-technique.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Technique {
    pub id: String,
    pub name: String,
    pub tactics: Vec<String>,
}

/// The embedded ATLAS release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtlasCatalog {
    pub catalog: String,
    pub version: String,
    pub format_version: String,
    pub source_url: String,
    pub sha256: String,
    pub tactics: Vec<Tactic>,
    pub techniques: Vec<Technique>,
}

/// An ATT&CK Enterprise technique. `revoked_by` is set for revoked ones and
/// names the technique that replaced it. `tactics` holds the ATT&CK tactic
/// short names (kill chain phases, e.g. `credential-access`) of an active
/// technique.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttackTechnique {
    pub id: String,
    pub name: String,
    pub revoked_by: Option<String>,
    pub tactics: Vec<String>,
}

/// The embedded ATT&CK Enterprise release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttackCatalog {
    pub catalog: String,
    pub version: String,
    pub source_url: String,
    pub sha256: String,
    pub techniques: Vec<AttackTechnique>,
    pub revoked: Vec<AttackTechnique>,
    pub deprecated: Vec<AttackTechnique>,
}

/// One entry of an OWASP Top 10 list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwaspItem {
    pub id: String,
    pub name: String,
}

/// One pinned OWASP Top 10.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwaspList {
    pub name: String,
    pub version: String,
    pub source_url: String,
    pub items: Vec<OwaspItem>,
}

/// An ID AgentDFIR used to cite and what replaced it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Migration {
    pub old: String,
    pub new: String,
    /// `"ATT&CK Enterprise"` or `"ATLAS"`.
    pub catalog: String,
    /// Catalog release that forced the change.
    pub version: String,
    pub reason: String,
}

/// One record of the ATLAS relevance inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelevanceEntry {
    pub id: String,
    pub name: String,
    pub class: String,
    /// `P0` | `P1` | `P2`; empty for `out_of_scope`.
    pub priority: String,
    pub rationale: String,
    pub evidence_sources: Vec<String>,
    pub rules: Vec<String>,
    pub chains: Vec<String>,
    pub owasp: Vec<String>,
    pub tests: Vec<String>,
    pub exception: Option<String>,
    pub planned: Vec<String>,
}

impl RelevanceEntry {
    /// Whether the class is one AgentDFIR can see evidence of.
    pub fn observable(&self) -> bool {
        self.class == CLASS_DIRECT || self.class == CLASS_SUPPORTING
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitreMapping {
    pub atlas: Option<String>,
    pub attack: Option<String>,
}

/// Map a rule id to its MITRE ATLAS / ATT&CK techniques.
pub fn map_rule(rule_id: &str) -> MitreMapping {
    match rule_id {
        "reverse-shell" => MitreMapping {
            atlas: Some("AML.T0005".into()),
            attack: Some("T1059.004".into()),
        },
        "secret-exfil" => MitreMapping {
            atlas: Some("AML.T0010".into()),
            attack: Some("T1048".into()),
        },
        _ => MitreMapping {
            atlas: None,
            attack: None,
        },
    }
}

// ---------------------------------------------------------------------------
// Embedded data loading
// ---------------------------------------------------------------------------

struct Db {
    atlas: AtlasCatalog,
    attack: AttackCatalog,
    owasp: Vec<OwaspList>,
    migrations: Vec<Migration>,
    relevance: Vec<RelevanceEntry>,

    atlas_by_id: HashMap<String, Technique>,
    tactic_name: HashMap<String, String>,
    active: HashMap<String, String>,
    tactics: HashMap<String, Vec<String>>,
    revoked: HashMap<String, AttackTechnique>,
    deprecated: HashMap<String, String>,
    owasp_by_id: HashMap<String, OwaspItem>,
    relevance_by_id: HashMap<String, RelevanceEntry>,
}

impl Db {
    fn empty() -> Self {
        Db {
            atlas: AtlasCatalog {
                catalog: String::new(),
                version: String::new(),
                format_version: String::new(),
                source_url: String::new(),
                sha256: String::new(),
                tactics: Vec::new(),
                techniques: Vec::new(),
            },
            attack: AttackCatalog {
                catalog: String::new(),
                version: String::new(),
                source_url: String::new(),
                sha256: String::new(),
                techniques: Vec::new(),
                revoked: Vec::new(),
                deprecated: Vec::new(),
            },
            owasp: Vec::new(),
            migrations: Vec::new(),
            relevance: Vec::new(),
            atlas_by_id: HashMap::new(),
            tactic_name: HashMap::new(),
            active: HashMap::new(),
            tactics: HashMap::new(),
            revoked: HashMap::new(),
            deprecated: HashMap::new(),
            owasp_by_id: HashMap::new(),
            relevance_by_id: HashMap::new(),
        }
    }
}

fn str_field(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn opt_str_field(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(Value::as_str).map(str::to_owned)
}

fn str_vec_field(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn parse_json(name: &str, text: &str) -> Result<Value, String> {
    serde_json::from_str(text).map_err(|e| format!("{name}: {e}"))
}

fn load() -> Result<Db, String> {
    let atlas_v = parse_json("data/atlas.json", ATLAS_JSON)?;
    let attack_v = parse_json("data/attack-enterprise.json", ATTACK_JSON)?;
    let owasp_v = parse_json("data/owasp.json", OWASP_JSON)?;
    let migrations_v = parse_json("data/migrations.json", MIGRATIONS_JSON)?;
    let relevance_v = parse_json("data/atlas-relevance.json", RELEVANCE_JSON)?;

    let mut db = Db::empty();

    db.atlas = AtlasCatalog {
        catalog: str_field(&atlas_v, "catalog"),
        version: str_field(&atlas_v, "version"),
        format_version: str_field(&atlas_v, "format_version"),
        source_url: str_field(&atlas_v, "source_url"),
        sha256: str_field(&atlas_v, "sha256"),
        tactics: atlas_v
            .get("tactics")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .map(|t| Tactic {
                        id: str_field(t, "id"),
                        name: str_field(t, "name"),
                    })
                    .collect()
            })
            .unwrap_or_default(),
        techniques: atlas_v
            .get("techniques")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .map(|t| Technique {
                        id: str_field(t, "id"),
                        name: str_field(t, "name"),
                        tactics: str_vec_field(t, "tactics"),
                    })
                    .collect()
            })
            .unwrap_or_default(),
    };

    let parse_attack_techniques = |key: &str| -> Vec<AttackTechnique> {
        attack_v
            .get(key)
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .map(|t| AttackTechnique {
                        id: str_field(t, "id"),
                        name: str_field(t, "name"),
                        revoked_by: opt_str_field(t, "revoked_by"),
                        tactics: str_vec_field(t, "tactics"),
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    db.attack = AttackCatalog {
        catalog: str_field(&attack_v, "catalog"),
        version: str_field(&attack_v, "version"),
        source_url: str_field(&attack_v, "source_url"),
        sha256: str_field(&attack_v, "sha256"),
        techniques: parse_attack_techniques("techniques"),
        revoked: parse_attack_techniques("revoked"),
        deprecated: parse_attack_techniques("deprecated"),
    };

    db.owasp = owasp_v
        .get("lists")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|l| OwaspList {
                    name: str_field(l, "name"),
                    version: str_field(l, "version"),
                    source_url: str_field(l, "source_url"),
                    items: l
                        .get("items")
                        .and_then(Value::as_array)
                        .map(|entries| {
                            entries
                                .iter()
                                .map(|it| OwaspItem {
                                    id: str_field(it, "id"),
                                    name: str_field(it, "name"),
                                })
                                .collect()
                        })
                        .unwrap_or_default(),
                })
                .collect()
        })
        .unwrap_or_default();

    db.migrations = migrations_v
        .get("migrations")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|m| Migration {
                    old: str_field(m, "old"),
                    new: str_field(m, "new"),
                    catalog: str_field(m, "catalog"),
                    version: str_field(m, "version"),
                    reason: str_field(m, "reason"),
                })
                .collect()
        })
        .unwrap_or_default();

    db.relevance = relevance_v
        .get("entries")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|e| RelevanceEntry {
                    id: str_field(e, "id"),
                    name: str_field(e, "name"),
                    class: str_field(e, "class"),
                    priority: str_field(e, "priority"),
                    rationale: str_field(e, "rationale"),
                    evidence_sources: str_vec_field(e, "evidence_sources"),
                    rules: str_vec_field(e, "rules"),
                    chains: str_vec_field(e, "chains"),
                    owasp: str_vec_field(e, "owasp"),
                    tests: str_vec_field(e, "tests"),
                    exception: opt_str_field(e, "exception"),
                    planned: str_vec_field(e, "planned"),
                })
                .collect()
        })
        .unwrap_or_default();

    for t in &db.atlas.techniques {
        db.atlas_by_id.insert(t.id.clone(), t.clone());
    }
    for t in &db.atlas.tactics {
        db.tactic_name.insert(t.id.clone(), t.name.clone());
    }
    for t in &db.attack.techniques {
        db.active.insert(t.id.clone(), t.name.clone());
        db.tactics.insert(t.id.clone(), t.tactics.clone());
    }
    for t in &db.attack.revoked {
        db.revoked.insert(t.id.clone(), t.clone());
    }
    for t in &db.attack.deprecated {
        db.deprecated.insert(t.id.clone(), t.name.clone());
    }
    for list in &db.owasp {
        for item in &list.items {
            db.owasp_by_id.insert(item.id.clone(), item.clone());
        }
    }
    for entry in &db.relevance {
        db.relevance_by_id.insert(entry.id.clone(), entry.clone());
    }

    Ok(db)
}

static LOADED: OnceLock<Result<Db, String>> = OnceLock::new();
static EMPTY: OnceLock<Db> = OnceLock::new();

fn db() -> &'static Db {
    match LOADED.get_or_init(load) {
        Ok(db) => db,
        Err(_) => EMPTY.get_or_init(Db::empty),
    }
}

/// Whether the embedded tables failed to parse. Every lookup answers
/// "unknown" in that case; the tests keep this `None`.
pub fn load_error() -> Option<&'static str> {
    match LOADED.get_or_init(load) {
        Ok(_) => None,
        Err(e) => Some(e.as_str()),
    }
}

// ---------------------------------------------------------------------------
// ATLAS
// ---------------------------------------------------------------------------

/// The embedded ATLAS catalog.
pub fn atlas() -> &'static AtlasCatalog {
    &db().atlas
}

/// Whether `id` is a technique or sub-technique in ATLAS 2026.09.
pub fn valid_atlas(id: &str) -> bool {
    db().atlas_by_id.contains_key(id)
}

/// Look up an ATLAS technique.
pub fn atlas_technique(id: &str) -> Option<&'static Technique> {
    db().atlas_by_id.get(id)
}

/// The ATLAS technique name, or `None` when unknown.
pub fn atlas_name(id: &str) -> Option<&'static str> {
    db().atlas_by_id.get(id).map(|t| t.name.as_str())
}

/// The ATLAS tactic name, or `None` when unknown.
pub fn atlas_tactic_name(id: &str) -> Option<&'static str> {
    db().tactic_name.get(id).map(String::as_str)
}

// ---------------------------------------------------------------------------
// ATT&CK Enterprise
// ---------------------------------------------------------------------------

/// The embedded ATT&CK Enterprise catalog.
pub fn attack() -> &'static AttackCatalog {
    &db().attack
}

/// Classify an ATT&CK Enterprise technique ID in v20.0.
pub fn attack_status(id: &str) -> &'static str {
    let d = db();
    if d.active.contains_key(id) {
        STATUS_ACTIVE
    } else if d.revoked.contains_key(id) {
        STATUS_REVOKED
    } else if d.deprecated.contains_key(id) {
        STATUS_DEPRECATED
    } else {
        STATUS_UNKNOWN
    }
}

/// The tactic short names of an active technique; empty when unknown.
pub fn attack_tactics(id: &str) -> Vec<String> {
    db().tactics.get(id).cloned().unwrap_or_default()
}

/// Whether `id` is an active (not revoked, not deprecated) ATT&CK
/// Enterprise v20.0 technique or sub-technique.
pub fn valid_attack(id: &str) -> bool {
    db().active.contains_key(id)
}

/// The name of an active technique, or `None`.
pub fn attack_name(id: &str) -> Option<&'static str> {
    db().active.get(id).map(String::as_str)
}

/// The technique that replaced a revoked ID, or `None` when `id` is not
/// revoked.
pub fn attack_revoked_by(id: &str) -> Option<&'static str> {
    db().revoked.get(id).and_then(|t| t.revoked_by.as_deref())
}

// ---------------------------------------------------------------------------
// OWASP
// ---------------------------------------------------------------------------

/// The pinned OWASP Top 10 lists.
pub fn owasp() -> &'static [OwaspList] {
    &db().owasp
}

/// Whether `id` (LLM01…LLM10, ASI01…ASI10) is in a pinned list.
pub fn valid_owasp(id: &str) -> bool {
    db().owasp_by_id.contains_key(id)
}

/// The OWASP entry name, or `None`.
pub fn owasp_name(id: &str) -> Option<&'static str> {
    db().owasp_by_id.get(id).map(|it| it.name.as_str())
}

// ---------------------------------------------------------------------------
// Migrations and relevance
// ---------------------------------------------------------------------------

/// Every recorded ID migration.
pub fn migrations() -> Vec<Migration> {
    db().migrations.clone()
}

/// The recorded migration for `old`, if any.
pub fn migration_for(old: &str) -> Option<&'static Migration> {
    db().migrations.iter().find(|m| m.old == old)
}

/// The ATLAS relevance inventory, sorted by technique ID.
pub fn relevance() -> Vec<RelevanceEntry> {
    let mut out = db().relevance.clone();
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

/// The relevance record for an ATLAS technique ID, if any.
pub fn relevance_entry(id: &str) -> Option<&'static RelevanceEntry> {
    db().relevance_by_id.get(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_data_loads() {
        assert_eq!(load_error(), None);
    }

    #[test]
    fn pinned_versions() {
        let a = atlas();
        assert_eq!(a.version, ATLAS_VERSION);
        assert_eq!(a.format_version, "6.0.0");
        assert_eq!(
            a.sha256,
            "935efa93e28294432d3e2f537eb94991ef8d1f8c58341cd360ea3321ddb66688"
        );
        assert_eq!(
            a.source_url,
            "https://github.com/mitre-atlas/atlas-data/releases/download/v2026.09/ATLAS-2026.09.yaml"
        );
        let k = attack();
        assert_eq!(k.version, ATTACK_VERSION);
        assert_eq!(
            k.sha256,
            "81113ba98afa2928f3dcff62022539f7ce30c315c32e14422f11ff95ce534352"
        );
        assert!(
            k.source_url.ends_with("/enterprise-attack-20.0.json"),
            "{}",
            k.source_url
        );
    }

    #[test]
    fn atlas_catalog_shape() {
        let mut top = 0;
        let mut sub = 0;
        for tc in &atlas().techniques {
            if tc.id.matches('.').count() == 2 {
                sub += 1;
                // Parent technique (strip the ".NNN" sub-technique suffix).
                let parent = &tc.id[..tc.id.rfind('.').unwrap()];
                assert!(
                    atlas_technique(parent).is_some(),
                    "{parent}: parent technique missing"
                );
            } else {
                top += 1;
            }
            assert!(!tc.tactics.is_empty(), "{}: no tactic", tc.id);
            for ta in &tc.tactics {
                assert_ne!(
                    atlas_tactic_name(ta),
                    None,
                    "{}: unknown tactic {ta}",
                    tc.id
                );
            }
        }
        assert_eq!((top, sub), (120, 88), "ATLAS {ATLAS_VERSION}");
        for (id, name) in [
            ("AML.T0051", "LLM Prompt Injection"),
            ("AML.T0072", "Cyber Communication Channel"),
            ("AML.T0075", "Enterprise Resource Discovery"),
            ("AML.T0110.001", "Implementation"),
        ] {
            assert_eq!(atlas_name(id), Some(name), "{id}");
        }
        assert_eq!(atlas_name("AML.T9999"), None);
        assert!(!valid_atlas("AML.T9999"));
        assert_eq!(atlas_tactic_name("AML.TA0002"), Some("Reconnaissance"));
    }

    #[test]
    fn attack_catalog_shape() {
        let k = attack();
        assert_eq!(
            (k.techniques.len(), k.revoked.len(), k.deprecated.len()),
            (706, 149, 12)
        );
        for r in &k.revoked {
            if let Some(by) = &r.revoked_by {
                assert_ne!(
                    attack_status(by),
                    STATUS_UNKNOWN,
                    "{} revoked by unknown {by}",
                    r.id
                );
            }
        }
        assert_eq!(attack_status("T1059"), STATUS_ACTIVE);
        assert_eq!(attack_status("T1562.001"), STATUS_REVOKED);
        assert_eq!(attack_status("T1026"), STATUS_DEPRECATED);
        assert_eq!(attack_status("T9999"), STATUS_UNKNOWN);
        assert_eq!(attack_tactics("T1059"), vec!["execution"]);
        assert_eq!(attack_tactics("T1059.004"), vec!["execution"]);
        assert!(attack_tactics("T9999").is_empty());
        assert_eq!(
            attack_name("T1059"),
            Some("Command and Scripting Interpreter")
        );
        assert_eq!(attack_name("T1562.001"), None);
        assert_eq!(attack_revoked_by("T1562.001"), Some("T1685"));
        assert_eq!(attack_revoked_by("T1059"), None);
        assert!(valid_attack("T1059"));
        assert!(!valid_attack("T1562.001"));
        assert!(!valid_attack("T1026"));
    }

    #[test]
    fn migrations_match_catalogs() {
        let ms = migrations();
        assert!(!ms.is_empty());
        let mut seen = std::collections::HashSet::new();
        for m in &ms {
            assert!(seen.insert(m.old.clone()), "{} migrated twice", m.old);
            assert!(!m.reason.is_empty(), "{}: no reason", m.old);
            match m.catalog.as_str() {
                "ATT&CK Enterprise" => {
                    assert_eq!(m.version, ATTACK_VERSION);
                    assert_eq!(
                        attack_revoked_by(&m.old),
                        Some(m.new.as_str()),
                        "{}: catalog revoked-by mismatch",
                        m.old
                    );
                    assert!(valid_attack(&m.new), "{}: target not active", m.old);
                }
                "ATLAS" => {
                    assert_eq!(m.version, ATLAS_VERSION);
                    assert!(!valid_atlas(&m.old), "{}: old still valid", m.old);
                    assert!(valid_atlas(&m.new), "{}: target not valid", m.old);
                }
                other => panic!("{}: unknown catalog {other:?}", m.old),
            }
        }
        for (old, want) in [
            ("T1562", "T1685"),
            ("T1562.001", "T1685"),
            ("T1562.004", "T1686"),
            ("T1562.008", "T1685.002"),
            ("T1070.001", "T1685.005"),
            ("T1070.002", "T1685.006"),
        ] {
            assert_eq!(
                migration_for(old).map(|m| m.new.as_str()),
                Some(want),
                "missing migration {old} -> {want}"
            );
        }
    }

    #[test]
    fn owasp_lists() {
        let lists = owasp();
        assert_eq!(lists.len(), 2);
        let mut n = 0;
        for l in lists {
            assert!(!l.source_url.is_empty(), "{}", l.name);
            assert!(!l.version.is_empty(), "{}", l.name);
            assert_eq!(l.items.len(), 10, "{}", l.name);
            n += l.items.len();
        }
        assert_eq!(n, 20);
        assert_eq!(owasp_name("LLM01"), Some("Prompt Injection"));
        assert_eq!(owasp_name("ASI10"), Some("Rogue Agents"));
        assert!(!valid_owasp("LLM11"));
        assert!(valid_owasp("ASI01"));
    }

    #[test]
    fn relevance_inventory() {
        let entries = relevance();
        assert_eq!(entries.len(), 208);
        // Sorted by technique ID.
        assert!(entries.windows(2).all(|w| w[0].id < w[1].id));
        // One record per ATLAS technique.
        let atlas_ids: std::collections::HashSet<&str> =
            atlas().techniques.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(
            entries
                .iter()
                .map(|e| e.id.as_str())
                .collect::<std::collections::HashSet<_>>(),
            atlas_ids
        );
        let e = relevance_entry("AML.T0051").expect("AML.T0051 relevance");
        assert_eq!(e.name, "LLM Prompt Injection");
        assert_eq!(e.class, CLASS_DIRECT);
        assert_eq!(e.priority, "P1");
        assert!(e.observable());
        let e0 = relevance_entry("AML.T0000").expect("AML.T0000 relevance");
        assert_eq!(e0.class, CLASS_OUT_OF_SCOPE);
        assert!(!e0.observable());
        assert_eq!(relevance_entry("AML.T9999"), None);
        // Every relevance entry's name matches the ATLAS catalog.
        for entry in &entries {
            assert_eq!(
                atlas_name(&entry.id),
                Some(entry.name.as_str()),
                "{}",
                entry.id
            );
        }
    }

    #[test]
    fn maps_reverse_shell() {
        assert_eq!(
            map_rule("reverse-shell").attack.as_deref(),
            Some("T1059.004")
        );
        assert_eq!(
            map_rule("reverse-shell").atlas.as_deref(),
            Some("AML.T0005")
        );
        assert_eq!(map_rule("secret-exfil").attack.as_deref(), Some("T1048"));
        assert_eq!(map_rule("unknown-rule").atlas, None);
        assert_eq!(map_rule("unknown-rule").attack, None);
    }
}
