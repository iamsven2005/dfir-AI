#![no_main]
extern crate libfuzzer_sys;
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;

fuzz_target!(|data: &[u8]| {
    // Invariant: must return Ok or Err, never panic, for any input.
    match agentdfir_abliteration_detector::parse_jsonl(Cursor::new(data.to_vec())) {
        Ok(_) | Err(_) => {}
    }
});
