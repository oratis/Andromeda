//! Support for the crash-injection suite (T03 §6, T03-12): a kernel over a
//! real volume, started the way `andromedad` starts its storage (T04
//! startup steps 4 and 6), and the invariants I1–I7 to check after a
//! recovery (`invariants::check`), for the property tests of part 3 too.
#![allow(dead_code)] // each test file uses part of it

pub mod invariants;
pub mod kernel;
