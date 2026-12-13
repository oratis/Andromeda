//! The generation store (T08 §4.4, T08-3): a content-addressed object
//! library, one immutable directory per generation (`manifest.json`,
//! `meta.json`), and the `current`, `good` and `pinned.json` pointers.
//!
//! A generation records only the overlay on the factory layer: what was
//! put, replaced or whited out. What is in effect is the factory layer
//! with the current generation's overlay on top (§4.1). Materializing it
//! and switching the `harness` link is T08-4; changes, apply and rollback
//! build on this store.
//!
//! Invariants:
//! - a generation's files are written, synced and in place before any
//!   pointer names it, so a crash leaves at most an unreferenced directory;
//! - pointers are replaced atomically (write, sync, rename, sync the
//!   directory);
//! - every object read back is checked against its digest, and a
//!   generation whose objects do not match is corrupt and cannot be used.

mod digest;
mod factory;
pub(crate) mod fsutil;
mod generation;
mod generations;
mod objects;
mod prune;

pub use digest::{Digest, InvalidDigest, TreeIndex, tree_digest};
pub use generation::{
    Domain, Entry, EntryOp, MAX_PATH, Manifest, Meta, Source, VerifyCheck, VerifyResult, check_path,
};
pub use generations::{GenerationStore, Pointers, StoreError, StoreLock};
pub use objects::ObjectStore;
pub use prune::{OBJECT_GRACE, Pruned, Retention};
