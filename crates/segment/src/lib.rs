//! The contract between a product parser and the incremental events
//! overlay.
//!
//! Port of `.upstream/internal/parsers/segment/segment.go`.
//!
//! A parser hands one artifact's worth of normalized output to a cache,
//! and skips an artifact the cache has already normalized in an earlier
//! round. The reason it could not simply be skipped is that a parser
//! carries state across artifacts: one monotonic sequence counter that
//! names every event, one entity map merged over the whole package, and
//! one relationship list de-duplicated over the whole package. Parse a
//! subset and all three are wrong — which would silently corrupt the
//! entity graph and the agent lineage the detection rules are built on.
//!
//! The contract here solves that by making a parser's per-artifact
//! contribution replayable rather than re-derivable:
//!
//! - Events are named from a sequence counter, so a cached artifact's
//!   events can be rebased onto whatever counter value the artifact now
//!   starts at (see [`rebase`]).
//! - Entities and relationships are recorded as the *calls* the parser
//!   made while reading the artifact, not as a merged result. Replaying
//!   those calls through the parser's own `add_entity`/`add_rel` gives
//!   exactly the graph a full parse would have built, because both
//!   merges are order-sensitive in the same way and idempotent on repeats.

use agentdfir_casepkg::ArtifactRecord;
use agentdfir_schema::{Entity, Event, Relationship};
use std::collections::{HashMap, HashSet};
use std::error::Error as StdError;

/// One artifact's cached contribution to a parse. Events have already been
/// written to the overlay by the cache; the parser only has to advance its
/// sequence counter by `events` and feed `entities` and `relationships`
/// through its own merge, in this order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Replay {
    pub events: i64,
    pub entities: Vec<Entity>,
    pub relationships: Vec<Relationship>,
}

/// A parser's view of the overlay. A parser calls [`Cache::begin`] before
/// each artifact it would read and [`Cache::end`] after each one it read.
///
/// `begin` returning `Ok(None)` means "no usable cache entry, parse it".
/// `begin` returning `Ok(Some(replay))` means the cache has already emitted
/// that artifact's events and the parser must not open the artifact.
pub trait Cache {
    fn begin(
        &self,
        art: &ArtifactRecord,
        base: i64,
    ) -> Result<Option<Replay>, Box<dyn StdError + Send + Sync>>;
    fn end(
        &self,
        art: &ArtifactRecord,
        base: i64,
        count: i64,
        ents: &[Entity],
        rels: &[Relationship],
    ) -> Result<(), Box<dyn StdError + Send + Sync>>;
}

/// Collects one artifact's entity and relationship calls while it is being
/// parsed fresh.
///
/// It de-duplicates the way the parsers themselves do, because a transcript
/// calls `add_entity` for the same session and agent on every single line
/// and storing all of those would make the cache larger than the evidence.
/// The two rules are chosen so replay cannot change the outcome:
///
/// - An entity call identical to the last call for that entity id is
///   dropped. Every parser's `add_entity` is idempotent on an identical
///   repeat, so dropping it is invisible. A call that differs (a new
///   attribute, say) is kept, in order, because the claude parser merges
///   attributes and the merge order decides the result.
/// - A relationship call is kept only if no earlier call in this artifact
///   had the same `(from, to, type)`. That is `add_rel`'s own rule, so the
///   dropped ones would have been discarded anyway.
#[derive(Debug, Default)]
pub struct Recorder {
    pub entities: Vec<Entity>,
    pub relationships: Vec<Relationship>,
    last_ent: HashMap<String, Entity>,
    seen_rel: HashSet<String>,
}

impl Recorder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one `add_entity` call. The attribute map is copied, not
    /// referenced: a parser merges attributes by writing into the map
    /// already held in its entity table, and that is the same map the
    /// caller just handed here — so a recorded call that kept the
    /// reference would keep changing after it was recorded, and end up
    /// persisted holding attributes contributed by later artifacts.
    pub fn entity(&mut self, e: Entity) {
        let e = Entity {
            attributes: e.attributes.clone(),
            ..e
        };
        if let Some(prev) = self.last_ent.get(&e.entity_id) {
            if same_entity(prev, &e) {
                return;
            }
        }
        self.last_ent.insert(e.entity_id.clone(), e.clone());
        self.entities.push(e);
    }

    /// Record one `add_rel` call.
    pub fn rel(&mut self, rel: Relationship) {
        let key = format!("{}\0{}\0{}", rel.from, rel.to, rel.type_);
        if !self.seen_rel.insert(key) {
            return;
        }
        self.relationships.push(rel);
    }
}

fn same_entity(a: &Entity, b: &Entity) -> bool {
    a.entity_id == b.entity_id
        && a.kind == b.kind
        && a.label == b.label
        && a.product == b.product
        && a.attributes == b.attributes
}

/// Copy a cached artifact's entity calls before they are replayed.
///
/// The mirror image of [`Recorder::entity`]: a parser that already holds an
/// entity merges new attributes by writing into the map it holds, and after a
/// replay that map is the cache's own — so the next artifact's merge would
/// write back into the cached segment, and the state file written at the
/// end of the round would describe that segment as having contributed
/// attributes it never saw.
pub fn clone_entities(ents: &[Entity]) -> Vec<Entity> {
    ents.iter()
        .map(|e| Entity {
            attributes: e.attributes.clone(),
            ..e.clone()
        })
        .collect()
}

/// Move a cached event from the sequence number it was written at to the
/// one it now has. An artifact that grew, or one collected before it in an
/// earlier round, shifts every following artifact's numbering, so a
/// segment is only reusable if its contents can be renumbered.
///
/// Event ids are the sequence number rendered with a per-parser prefix
/// ("evt-", "evt-x-", "evt-g-"), so renumbering regenerates the id from the
/// format the cache was told to use. `id_format` is a `printf`-style
/// pattern such as `"evt-x-%06d"`.
pub fn rebase(ev: &mut Event, id_format: &str, delta: i64) {
    if delta == 0 {
        return;
    }
    ev.sequence += delta;
    ev.event_id = format_id(id_format, ev.sequence);
    // ResultRef names the paired call or result, which parsers only pair
    // inside one artifact, so it moves by the same delta.
    if let Some(r) = &ev.result_ref {
        if !r.is_empty() {
            ev.result_ref = Some(rebase_id(r, id_format, delta));
        }
    }
}

/// Renumber event ids embedded in derived data (a relationship's
/// `derived_from`). The ids are a fixed prefix followed by the decimal
/// sequence number, so the trailing digit run is the number; a reference
/// that does not end in digits is left alone rather than corrupted.
pub fn rebase_refs(refs: &[String], id_format: &str, delta: i64) -> Vec<String> {
    if delta == 0 || refs.is_empty() {
        return refs.to_vec();
    }
    refs.iter()
        .map(|id| rebase_id(id, id_format, delta))
        .collect()
}

fn rebase_id(id: &str, id_format: &str, delta: i64) -> String {
    let cut = id.rfind(|c: char| !c.is_ascii_digit()).map_or(0, |i| i + 1);
    if cut == id.len() {
        return id.to_string();
    }
    match id[cut..].parse::<i64>() {
        Ok(n) => format_id(id_format, n + delta),
        Err(_) => id.to_string(),
    }
}

/// Render `n` through an id format such as `"evt-x-%06d"` or `"evt-%d"`.
/// A format without a `%d` placeholder is returned unchanged.
pub fn format_id(id_format: &str, n: i64) -> String {
    let bytes = id_format.as_bytes();
    let mut out = String::with_capacity(id_format.len() + 8);
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'%' {
                out.push('%');
                i += 2;
                continue;
            }
            // Parse %[0][width]d
            let mut j = i + 1;
            let zero_pad = j < bytes.len() && bytes[j] == b'0';
            if zero_pad {
                j += 1;
            }
            let mut width = String::new();
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                width.push(bytes[j] as char);
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'd' {
                let w: usize = width.parse().unwrap_or(0);
                if zero_pad && w > 0 {
                    out.push_str(&format!("{n:0>w$}"));
                } else if w > 0 {
                    out.push_str(&format!("{n:w$}"));
                } else {
                    out.push_str(&n.to_string());
                }
                i = j + 1;
                continue;
            }
            // Unknown specifier: copy verbatim.
            out.push('%');
            i += 1;
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn ent(id: &str, attrs: &[(&str, &str)]) -> Entity {
        Entity {
            entity_id: id.to_string(),
            kind: "agent".to_string(),
            label: id.to_string(),
            product: None,
            attributes: attrs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<BTreeMap<_, _>>(),
        }
    }

    #[test]
    fn recorder_does_not_alias_the_callers_attributes() {
        let mut live = BTreeMap::new();
        live.insert("sidechain".to_string(), "true".to_string());
        let mut r = Recorder::new();
        r.entity(Entity {
            entity_id: "agent:a".into(),
            kind: "agent".into(),
            label: "a".into(),
            product: None,
            attributes: live.clone(),
        });
        live.insert("later".to_string(), "from another artifact".to_string());
        assert_eq!(r.entities[0].attributes.len(), 1);
        assert_eq!(r.entities[0].attributes["sidechain"], "true");
    }

    #[test]
    fn recorder_keeps_an_empty_map_distinct_from_no_map() {
        let mut r = Recorder::new();
        r.entity(ent("agent:a", &[]));
        r.entity(Entity {
            entity_id: "agent:b".into(),
            kind: "agent".into(),
            label: "b".into(),
            product: None,
            attributes: BTreeMap::new(),
        });
        // Both are empty BTreeMaps in Rust (no nil), so the distinction is
        // that a recorded call always carries its own map, never a shared
        // reference: mutating the caller's map must not leak in.
        assert!(r.entities[0].attributes.is_empty());
        assert!(r.entities[1].attributes.is_empty());
    }

    #[test]
    fn recorder_drops_identical_repeats_and_keeps_changes() {
        let mut r = Recorder::new();
        let plain = ent("agent:a", &[]);
        let side = ent("agent:a", &[("sidechain", "true")]);
        r.entity(plain.clone());
        r.entity(plain.clone());
        r.entity(side.clone());
        r.entity(side.clone());
        r.entity(plain.clone());
        assert_eq!(r.entities.len(), 3);
        assert!(r.entities[0].attributes.is_empty());
        assert_eq!(r.entities[1].attributes["sidechain"], "true");
        assert!(r.entities[2].attributes.is_empty());
    }

    #[test]
    fn recorder_dedups_relationships_on_the_whole_edge() {
        let mut r = Recorder::new();
        let rel = |to: &str, ty: &str| Relationship {
            from: "agent:a".into(),
            to: to.into(),
            type_: ty.into(),
            derived_from: vec![],
            corroboration_state: "OBSERVED".into(),
        };
        r.rel(rel("tool:Bash", "invoked"));
        r.rel(rel("tool:Bash", "invoked"));
        r.rel(rel("tool:Bash", "blocked_by"));
        r.rel(rel("session:s", "invoked"));
        assert_eq!(r.relationships.len(), 3);
    }

    #[test]
    fn clone_entities_returns_independent_maps() {
        let cached = vec![
            ent("agent:a", &[("sidechain", "true")]),
            ent("agent:b", &[]),
        ];
        let mut out = clone_entities(&cached);
        out[0]
            .attributes
            .insert("added".into(), "by a later artifact".into());
        assert!(!cached[0].attributes.contains_key("added"));
        assert!(out[1].attributes.is_empty());
        assert!(clone_entities(&[]).is_empty());
    }

    #[test]
    fn rebase_renumbers_event_and_id() {
        let mut ev = Event {
            sequence: 4,
            event_id: "evt-x-000004".into(),
            ..Default::default()
        };
        rebase(&mut ev, "evt-x-%06d", 7);
        assert_eq!((ev.sequence, ev.event_id.as_str()), (11, "evt-x-000011"));
        rebase(&mut ev, "evt-x-%06d", 0);
        assert_eq!((ev.sequence, ev.event_id.as_str()), (11, "evt-x-000011"));
    }

    #[test]
    fn rebase_moves_result_ref() {
        let mut ev = Event {
            sequence: 5,
            event_id: "evt-000005".into(),
            result_ref: Some("evt-000003".into()),
            ..Default::default()
        };
        rebase(&mut ev, "evt-%06d", 10);
        assert_eq!(ev.event_id, "evt-000015");
        assert_eq!(ev.result_ref.as_deref(), Some("evt-000013"));
        let mut none = Event {
            sequence: 1,
            event_id: "evt-x-000001".into(),
            ..Default::default()
        };
        rebase(&mut none, "evt-x-%06d", 2);
        assert_eq!(none.result_ref, None);
    }

    #[test]
    fn rebase_refs_renumbers_and_leaves_unknown_forms_alone() {
        let got = rebase_refs(
            &[
                "evt-000004".into(),
                "evt-000000".into(),
                "sha256:abcdef".into(),
                "".into(),
            ],
            "evt-%06d",
            3,
        );
        assert_eq!(got, vec!["evt-000007", "evt-000003", "sha256:abcdef", ""]);
        assert_eq!(
            rebase_refs(&["evt-000004".into()], "evt-%06d", 0)[0],
            "evt-000004"
        );
    }

    #[test]
    fn format_id_handles_widths_and_percent() {
        assert_eq!(format_id("evt-%06d", 42), "evt-000042");
        assert_eq!(format_id("evt-%d", 42), "evt-42");
        assert_eq!(format_id("evt-%3d", 42), "evt- 42");
        assert_eq!(format_id("100%%-%d", 7), "100%-7");
        assert_eq!(format_id("plain", 7), "plain");
    }
}
