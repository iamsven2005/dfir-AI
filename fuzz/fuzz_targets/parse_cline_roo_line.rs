#![no_main]
extern crate libfuzzer_sys;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Invariant: must return Ok or Err, never panic, for any input.
    let Ok(line) = std::str::from_utf8(data) else {
        return;
    };
    match agentdfir_normalize::parse_cline_roo_line(line) {
        Ok(_) | Err(_) => {}
    }
});
