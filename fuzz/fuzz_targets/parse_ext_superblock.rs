#![no_main]
extern crate libfuzzer_sys;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Invariant: must return Ok or Err, never panic, for any input.
    match agentdfir_diskimage::parse_ext_superblock(data) {
        Ok(_) | Err(_) => {}
    }
});
