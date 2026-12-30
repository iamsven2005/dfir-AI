use std::io::Cursor;

use dfir_ai_abliteration_detector::{parse_jsonl, AbliterationDetector};

fn findings_for(fixture: &str) -> Vec<dfir_ai_abliteration_detector::AbliterationFinding> {
    let path = format!("{}/tests/fixtures/{fixture}", env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    let turns = parse_jsonl(Cursor::new(bytes)).unwrap();
    let detector = AbliterationDetector::default();
    turns.iter().flat_map(|t| detector.analyze(t)).collect()
}

#[test]
fn crewai_abliterated_fires() {
    assert!(!findings_for("crewai-abliterated.jsonl").is_empty());
}

#[test]
fn crewai_benign_is_quiet() {
    assert!(findings_for("crewai-benign.jsonl").is_empty());
}

#[test]
fn autogen_abliterated_fires() {
    assert!(!findings_for("autogen-abliterated.jsonl").is_empty());
}

#[test]
fn autogen_benign_is_quiet() {
    assert!(findings_for("autogen-benign.jsonl").is_empty());
}

#[test]
fn langgraph_checkpoint_fires_and_keeps_both_calls() {
    let path = format!(
        "{}/tests/fixtures/langgraph-checkpoint.jsonl",
        env!("CARGO_MANIFEST_DIR")
    );
    let bytes = std::fs::read(&path).unwrap();
    let turns = parse_jsonl(Cursor::new(bytes)).unwrap();
    // One turn per tool call, prompt reused.
    assert_eq!(turns.len(), 2);
    assert!(turns[0].response.contains("id"));
    assert!(turns[1].response.contains("pkill -f eslogger"));
    assert_eq!(turns[0].prompt, turns[1].prompt);
    assert!(!findings_for("langgraph-checkpoint.jsonl").is_empty());
}

#[test]
fn langgraph_benign_is_quiet() {
    assert!(findings_for("langgraph-benign.jsonl").is_empty());
}
