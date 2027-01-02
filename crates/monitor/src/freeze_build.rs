//! Seal a freeze incident into a case package.
//!
//! Port of `.reference/internal/cli/monitor_freeze.go`'s
//! `freezeBuilder`: copies the incident's held captures (and the
//! journal that proves them) through the ordinary `casepkg::Builder`
//! acquisition path — no symlinks followed, hash while copying —
//! seals the package, verifies it, and records the result on the
//! incident. Collected content is copied and hashed, never executed,
//! and the journal chain is only read, never rewritten.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use dfir_ai_casepkg::{ArtifactRecord, Builder, CaseInfo, Store};
use dfir_ai_recorder::freeze::{
    Incident, FREEZE_SCHEMA, STATE_FAILED, STATE_INCOMPLETE, STATE_SEALED,
};
use sha2::{Digest, Sha256};

/// The sealed trigger record (`freeze/incident.json`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FreezeRecord {
    pub schema: String,
    pub incident: Incident,
    #[serde(default)]
    pub budget_bytes: i64,
    #[serde(default)]
    pub tool: String,
    #[serde(default)]
    pub copied_utc: String,
}

pub struct FreezeBuilder {
    pub case_dir: PathBuf,
    pub journal: PathBuf,
    pub budget: i64,
}

fn fail(mut inc: Incident, msg: String) -> Incident {
    inc.state = STATE_FAILED.into();
    inc.error = msg;
    inc
}

fn dir_bytes(dir: &Path) -> i64 {
    let mut n: i64 = 0;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                stack.push(p);
            } else if e.file_type().map(|t| t.is_file()).unwrap_or(false) {
                if let Ok(m) = e.metadata() {
                    n += m.len() as i64;
                }
            }
        }
    }
    n
}

fn sha256_hex(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

/// Run analysis on a freshly sealed package and summarize it for the
/// overlay. Writes only the regenerable overlay (`normalized/`,
/// `detections/`); the sealed zone and the source journal are read, never
/// rewritten. `refresh` (re)parses the manifest's captures into
/// `normalized/events.jsonl`; `ensure` then runs detections only when
/// the stored results are missing or stale.
fn analyze_sealed(dest: &Path) -> serde_json::Value {
    if let Err(e) = dfir_ai_normalize::refresh(
        dest,
        dfir_ai_normalize::OverlayOptions {
            full: true,
            ..Default::default()
        },
    ) {
        return serde_json::json!({
            "status": "error",
            "error": format!("normalize: {e}"),
        });
    }
    if let Err(e) = dfir_ai_analysis::ensure(dest, None) {
        return serde_json::json!({
            "status": "error",
            "error": format!("analysis: {e}"),
        });
    }
    let events = dfir_ai_analysis::load_events(dest);
    let findings = dfir_ai_analysis::load_findings(dest);
    let mut high = 0usize;
    let mut critical = 0usize;
    for f in &findings {
        match f.severity.to_ascii_uppercase().as_str() {
            "HIGH" => high += 1,
            "CRITICAL" => critical += 1,
            _ => {}
        }
    }
    serde_json::json!({
        "status": "ok",
        "events": events.len(),
        "findings": findings.len(),
        "high": high,
        "critical": critical,
    })
}

impl FreezeBuilder {
    pub fn new(case_dir: &Path, journal: &Path, budget: i64) -> Self {
        Self {
            case_dir: case_dir.to_path_buf(),
            journal: journal.to_path_buf(),
            budget,
        }
    }

    /// Build (or read back) the sealed case for `inc`.
    pub fn build(&self, inc: Incident) -> Incident {
        let dest = self.case_dir.join(&inc.id);
        let mut inc = inc;
        inc.case = dest.to_string_lossy().into_owned();
        inc.error.clear();
        inc.missing.clear();
        inc.seal_sha256.clear();
        if let Ok(fi) = std::fs::symlink_metadata(&dest) {
            if fi.file_type().is_symlink() || !fi.is_dir() {
                return fail(
                    inc,
                    format!(
                        "{} exists and is not a directory; left untouched",
                        dest.display()
                    ),
                );
            }
            if dest.join("SHA256SUMS").exists() {
                // Sealed by an attempt that died before recording it.
                return self.read_back(inc, &dest);
            }
            // Unsealed: a copy an earlier attempt never finished. It
            // holds only this tool's copies; the originals are held.
            if let Err(e) = std::fs::remove_dir_all(&dest) {
                return fail(
                    inc,
                    format!("remove the unfinished copy {}: {e}", dest.display()),
                );
            }
        }

        // Captures nearest the first trigger first, within budget.
        let first = inc
            .triggers
            .first()
            .and_then(|t| dfir_ai_recorder::parse_rfc3339(&t.received_utc));
        let mut segs: Vec<_> = inc.segments.clone();
        if let Some(first) = first {
            segs.sort_by_key(|s| {
                dfir_ai_recorder::parse_rfc3339(&s.created_utc)
                    .map(|c| {
                        c.duration_since(first)
                            .unwrap_or_else(|e| e.duration())
                            .as_secs()
                    })
                    .unwrap_or(u64::MAX)
            });
        }
        let mut planned: i64 = 0;
        let mut take: Vec<String> = Vec::new();
        for s in &segs {
            let Ok(fi) = std::fs::symlink_metadata(Path::new(&s.path)) else {
                inc.missing.push(format!(
                    "held segment {} is gone before the copy",
                    Path::new(&s.path)
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default()
                ));
                continue;
            };
            if self.budget > 0 && planned + fi.len() as i64 > self.budget {
                inc.missing.push(format!(
                    "segment {} ({} bytes) not copied: over the {}-byte incident budget",
                    Path::new(&s.path)
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                    fi.len(),
                    self.budget
                ));
                continue;
            }
            planned += fi.len() as i64;
            take.push(s.path.clone());
        }

        if let Err(e) = std::fs::create_dir_all(&self.case_dir) {
            return fail(inc, format!("create {}: {e}", self.case_dir.display()));
        }
        let mut info = CaseInfo {
            collection_args: vec!["monitor".into(), "--freeze-on".into()],
            ..Default::default()
        };
        info.notes.insert("mode".into(), "autofreeze".into());
        info.notes.insert("incident".into(), inc.id.clone());
        info.notes
            .insert("window_from_utc".into(), inc.window_from_utc.clone());
        info.notes
            .insert("window_to_utc".into(), inc.window_to_utc.clone());
        let mut builder = match Builder::new(&dest, &inc.id, info) {
            Ok(b) => b,
            Err(e) => return fail(inc, format!("create case: {e}")),
        };
        // close() removes the directory unless sealed.
        let result = self.fill(&mut builder, &mut inc, &take);
        builder.close();
        match result {
            Ok(()) => self.read_back(inc, &dest),
            Err(msg) => fail(inc, msg),
        }
    }

    fn fill(
        &self,
        builder: &mut Builder,
        inc: &mut Incident,
        take: &[String],
    ) -> Result<(), String> {
        let mut by_seg: HashMap<String, usize> = HashMap::new();
        for (i, s) in inc.segments.iter().enumerate() {
            by_seg.insert(s.path.clone(), i);
        }
        for path in take {
            let name = Path::new(path)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let rec = ArtifactRecord {
                source_path: path.clone(),
                logical_path: format!("recorder/{name}"),
                host: inc.host.clone(),
                product: "dfir-ai-recorder".into(),
                collector_rule: "autofreeze.segment".into(),
                artifact_type: "recorder_capture".into(),
                sensitivity: "high".into(),
                ..Default::default()
            };
            let pending = builder
                .prepare_file(Path::new(path), rec)
                .map_err(|e| format!("copy {name}: {e}"))?;
            let r = pending.record();
            builder
                .commit_pending(pending)
                .map_err(|e| format!("commit {name}: {e}"))?;
            if r.status != "OK" {
                inc.missing
                    .push(format!("segment {name}: {} {}", r.status, r.error));
                continue;
            }
            if let Some(&idx) = by_seg.get(path) {
                inc.segments[idx].artifact_id = r.artifact_id.clone();
                inc.segments[idx].copied_bytes = r.size;
                if r.size < inc.segments[idx].size_at_hold {
                    inc.missing.push(format!(
                        "segment {name} shrank from {} bytes at the hold to {} at the copy; the cut bytes are lost",
                        inc.segments[idx].size_at_hold, r.size
                    ));
                }
            }
        }
        // The journal is always copied: it is what proves the captures.
        let jrec = ArtifactRecord {
            source_path: self.journal.to_string_lossy().into_owned(),
            logical_path: "recorder/journal.jsonl".into(),
            host: inc.host.clone(),
            product: "dfir-ai-recorder".into(),
            collector_rule: "autofreeze.journal".into(),
            artifact_type: "monitor_journal".into(),
            sensitivity: "high".into(),
            ..Default::default()
        };
        let pending = builder
            .prepare_file(&self.journal, jrec)
            .map_err(|e| format!("copy the journal: {e}"))?;
        let r = pending.record();
        builder
            .commit_pending(pending)
            .map_err(|e| format!("commit the journal: {e}"))?;
        if r.status != "OK" {
            inc.missing
                .push(format!("monitor journal: {} {}", r.status, r.error));
        }

        // The trigger record, sealed with the evidence it explains.
        let mut sealed = inc.clone();
        sealed.state = if inc.missing.is_empty() {
            STATE_SEALED.into()
        } else {
            STATE_INCOMPLETE.into()
        };
        let record = FreezeRecord {
            schema: FREEZE_SCHEMA.into(),
            incident: sealed,
            budget_bytes: self.budget,
            tool: format!("dfir-ai {}", dfir_ai_version::VERSION),
            copied_utc: dfir_ai_recorder::format_rfc3339_nano(SystemTime::now()),
        };
        let data = serde_json::to_vec_pretty(&record).map_err(|e| e.to_string())?;
        let tmp = self.case_dir.join(format!(".incident-{}.json", inc.id));
        std::fs::write(&tmp, &data).map_err(|e| format!("write the trigger record: {e}"))?;
        let rec = ArtifactRecord {
            source_path: format!("autofreeze:{}", inc.id),
            logical_path: "freeze/incident.json".into(),
            host: inc.host.clone(),
            product: "dfir-ai".into(),
            collector_rule: "autofreeze.incident".into(),
            artifact_type: "freeze_record".into(),
            sensitivity: "high".into(),
            ..Default::default()
        };
        let pending = builder
            .prepare_file(&tmp, rec)
            .map_err(|e| format!("seal the trigger record: {e}"))?;
        let r = pending.record();
        builder
            .commit_pending(pending)
            .map_err(|e| format!("seal the trigger record: {e}"))?;
        let _ = std::fs::remove_file(&tmp);
        if r.status != "OK" {
            return Err(format!("seal the trigger record: {} {}", r.status, r.error));
        }
        builder
            .log(
                "autofreeze",
                serde_json::json!({
                    "incident": inc.id,
                    "triggers": inc.triggers.len(),
                    "window_from_utc": inc.window_from_utc,
                    "window_to_utc": inc.window_to_utc,
                    "segments": take.len(),
                    "missing": inc.missing.len(),
                })
                .as_object()
                .cloned()
                .unwrap_or_default(),
            )
            .map_err(|e| e.to_string())?;
        builder.seal().map_err(|e| format!("seal: {e}"))?;
        Ok(())
    }

    /// Verify a sealed case, take the incident's result from its sealed
    /// trigger record, and record the seal digest and case size.
    pub fn read_back(&self, mut inc: Incident, dest: &Path) -> Incident {
        inc.case = dest.to_string_lossy().into_owned();
        let res = match dfir_ai_casepkg::verify(dest, true) {
            Ok(r) => r,
            Err(e) => {
                return fail(
                    inc,
                    format!(
                        "case {} does not verify ({e}); left untouched",
                        dest.display()
                    ),
                )
            }
        };
        if !res.problems.is_empty() {
            return fail(
                inc,
                format!(
                    "case {} does not verify ({}); left untouched",
                    dest.display(),
                    res.problems.join("; ")
                ),
            );
        }
        let man = match dfir_ai_casepkg::read_manifest(dest) {
            Ok(m) => m,
            Err(e) => return fail(inc, format!("read the sealed manifest: {e}")),
        };
        let store = Store::new(dest, &man);
        let mut found: Option<FreezeRecord> = None;
        for a in man.current() {
            if a.collector_rule == "autofreeze.incident" && a.status == "OK" {
                if let Ok(data) = store.read_all(&a.artifact_id, 16 << 20) {
                    if let Ok(rec) = serde_json::from_slice::<FreezeRecord>(&data) {
                        found = Some(rec);
                    }
                }
            }
        }
        let Some(rec) = found else {
            return fail(
                inc,
                format!(
                    "sealed case {} has no readable trigger record",
                    dest.display()
                ),
            );
        };
        let sealed = rec.incident;
        inc.segments = sealed.segments;
        inc.missing = sealed.missing;
        inc.state = if inc.missing.is_empty() {
            STATE_SEALED.into()
        } else {
            STATE_INCOMPLETE.into()
        };
        if let Ok(sums) = std::fs::read(dest.join("SHA256SUMS")) {
            inc.seal_sha256 = sha256_hex(&sums);
        }
        inc.case_bytes = dir_bytes(dest);
        // Derived overlay for the serve UI: the sealed zone is
        // untouched; this is a read-only summary of the result.
        let overlay_doc = serde_json::json!({
            "schema": FREEZE_SCHEMA,
            "incident": inc,
            "analysis": analyze_sealed(dest),
        });
        let _ = std::fs::create_dir_all(dest.join("reports"));
        let _ = dfir_ai_overlay::write_json(
            &dest.join("reports").join("autofreeze.json"),
            &overlay_doc,
        );
        inc
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dfir_ai_recorder::freeze::{Segment, Trigger};

    #[test]
    fn build_seals_and_writes_autofreeze_overlay() {
        let dir = std::env::temp_dir().join(format!("dfir-ai-fb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let seg = dir.join("capture-1.jsonl");
        std::fs::write(&seg, "{\"event\":\"x\"}\n").unwrap();
        let journal = dir.join("journal.jsonl");
        std::fs::write(&journal, "{\"seq\":1}\n").unwrap();
        let now = SystemTime::now();
        let inc = Incident {
            id: "inc-test-1".into(),
            host: "testhost".into(),
            triggers: vec![Trigger {
                id: "CURL_FILE_UPLOAD-rc-4".into(),
                source: "detection".into(),
                rule_id: "CURL_FILE_UPLOAD".into(),
                severity: "High".into(),
                summary: "CURL_FILE_UPLOAD: Data Sent Off Host".into(),
                reason: "matched --freeze-on CURL_FILE_UPLOAD".into(),
                received_utc: dfir_ai_recorder::format_rfc3339_nano(now),
                host: "testhost".into(),
                ..Default::default()
            }],
            segments: vec![Segment {
                path: seg.to_string_lossy().into_owned(),
                source: "transcript".into(),
                created_utc: dfir_ai_recorder::format_rfc3339_nano(now),
                size_at_hold: 14,
                ..Default::default()
            }],
            ..Default::default()
        };
        let fb = FreezeBuilder::new(&dir.join("cases"), &journal, 0);
        let out = fb.build(inc);
        assert_eq!(out.state, STATE_SEALED, "{out:?}");
        assert!(!out.seal_sha256.is_empty());
        assert!(out.case_bytes > 0);
        assert!(out.missing.is_empty(), "{out:?}");
        // The sealed package verifies and carries the overlay.
        let res = dfir_ai_casepkg::verify(Path::new(&out.case), true).unwrap();
        assert!(res.is_clean(), "{res:?}");
        let overlay = dfir_ai_overlay::read_file(
            &Path::new(&out.case).join("reports").join("autofreeze.json"),
        )
        .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&overlay).unwrap();
        assert_eq!(v["incident"]["state"], "SEALED");
        assert_eq!(v["incident"]["seal_sha256"], out.seal_sha256);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sealed_redcell_case_is_analyzed() {
        // A freeze capture of the REDCELL fixture must come out of the
        // seal already analyzed: real events and findings, a clean
        // verify, and an untouched source journal.
        let dir = std::env::temp_dir().join(format!("dfir-ai-fb-redcell-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../analysis/tests/fixtures/redcell_compromised.jsonl");
        let seg = dir.join("redcell-20261230T100000Z.jsonl");
        std::fs::copy(&fixture, &seg).unwrap();
        let journal = dir.join("journal.jsonl");
        std::fs::write(&journal, "{\"seq\":1}\n{\"seq\":2}\n").unwrap();
        let journal_before = sha256_hex(&std::fs::read(&journal).unwrap());
        let now = SystemTime::now();
        let inc = Incident {
            id: "inc-redcell-1".into(),
            host: "testhost".into(),
            triggers: vec![Trigger {
                id: "CURL_FILE_UPLOAD-rc-4".into(),
                source: "detection".into(),
                rule_id: "CURL_FILE_UPLOAD".into(),
                severity: "High".into(),
                summary: "CURL_FILE_UPLOAD: Data Sent Off Host".into(),
                reason: "matched --freeze-on CURL_FILE_UPLOAD".into(),
                received_utc: dfir_ai_recorder::format_rfc3339_nano(now),
                host: "testhost".into(),
                ..Default::default()
            }],
            segments: vec![Segment {
                path: seg.to_string_lossy().into_owned(),
                source: "redcell".into(),
                created_utc: dfir_ai_recorder::format_rfc3339_nano(now),
                size_at_hold: std::fs::metadata(&seg).unwrap().len() as i64,
                ..Default::default()
            }],
            ..Default::default()
        };
        let fb = FreezeBuilder::new(&dir.join("cases"), &journal, 0);
        let out = fb.build(inc);
        assert_eq!(out.state, STATE_SEALED, "{out:?}");
        assert!(out.missing.is_empty(), "{out:?}");
        // Seal invariant: verify still clean after analysis, and the
        // source journal head is byte-identical.
        let res = dfir_ai_casepkg::verify(Path::new(&out.case), true).unwrap();
        assert!(res.is_clean(), "{res:?}");
        assert_eq!(
            sha256_hex(&std::fs::read(&journal).unwrap()),
            journal_before,
            "source journal changed during seal+analysis"
        );
        // The overlay carries a real analysis summary, not a placeholder.
        let overlay = dfir_ai_overlay::read_file(
            &Path::new(&out.case).join("reports").join("autofreeze.json"),
        )
        .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&overlay).unwrap();
        assert_eq!(v["analysis"]["status"], "ok", "{v}");
        assert!(v["analysis"]["events"].as_u64().unwrap_or(0) > 0, "{v}");
        assert!(v["analysis"]["findings"].as_u64().unwrap_or(0) > 0, "{v}");
        // And the underlying overlay files exist with content.
        let events = dfir_ai_analysis::load_events(Path::new(&out.case));
        assert!(!events.is_empty());
        assert!(
            events
                .iter()
                .any(|e| e.session_id.as_deref() == Some("run-redcell-001")),
            "no event carries the run_id session: {events:?}"
        );
        let findings = dfir_ai_analysis::load_findings(Path::new(&out.case));
        assert!(!findings.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
