#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| andromeda_pax::fuzzing::read(data));
