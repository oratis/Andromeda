#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| andromeda_executor::fuzzing::preflight(data));
