//! Seal the REDCELL fixture into a case package, the way a freeze
//! incident would be sealed, and print the resulting incident.
//!
//! Usage: `seal_redcell <out-dir> [fixture-path]`
//!
//! The fixture defaults to `crates/analysis/tests/fixtures/redcell_compromised.jsonl`
//! relative to the repository root. The sealed package lands in
//! `<out-dir>/cases/inc-redcell-1` and is analyzed on seal, so
//! `normalized/events.jsonl` and `detections/findings.json` are
//! populated. Collected content is copied and hashed, never executed.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use dfir_ai_monitor::freeze_build::FreezeBuilder;
use dfir_ai_recorder::freeze::{Incident, Segment, Trigger};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let Some(out) = args.next() else {
        eprintln!("usage: seal_redcell <out-dir> [fixture-path]");
        std::process::exit(2);
    };
    let fixture = args
        .next()
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../analysis/tests/fixtures/redcell_compromised.jsonl")
        });
    let dir = PathBuf::from(&out);
    std::fs::create_dir_all(&dir)?;
    let seg = dir.join("redcell-20261230T100000Z.jsonl");
    std::fs::copy(&fixture, &seg)?;
    let journal = dir.join("journal.jsonl");
    std::fs::write(&journal, "{\"seq\":1}\n{\"seq\":2}\n")?;
    let now = SystemTime::now();
    let inc = Incident {
        id: "inc-redcell-1".into(),
        host: std::env::var("DFIR_AI_HOST")
            .unwrap_or_else(|_| std::env::var("HOSTNAME").unwrap_or_else(|_| "unknown".into())),
        triggers: vec![Trigger {
            id: "CURL_FILE_UPLOAD-rc-4".into(),
            source: "detection".into(),
            rule_id: "CURL_FILE_UPLOAD".into(),
            severity: "High".into(),
            summary: "CURL_FILE_UPLOAD: Data Sent Off Host".into(),
            reason: "matched --freeze-on CURL_FILE_UPLOAD".into(),
            received_utc: dfir_ai_recorder::format_rfc3339_nano(now),
            host: String::new(),
            ..Default::default()
        }],
        segments: vec![Segment {
            path: seg.to_string_lossy().into_owned(),
            source: "redcell".into(),
            created_utc: dfir_ai_recorder::format_rfc3339_nano(now),
            size_at_hold: std::fs::metadata(&seg)?.len() as i64,
            ..Default::default()
        }],
        ..Default::default()
    };
    let fb = FreezeBuilder::new(&dir.join("cases"), &journal, 0);
    let out_inc = fb.build(inc);
    println!("{}", serde_json::to_string_pretty(&out_inc)?);
    if out_inc.state != "SEALED" {
        std::process::exit(1);
    }
    Ok(())
}
