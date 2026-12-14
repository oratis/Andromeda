//! What is in effect (T08 §4.4, T08-4). The Andromeda domain is
//! materialized as `harness.d/<N>/`: the factory layer with generation N's
//! overlay on top, read-only. The `harness` symlink is switched to it
//! atomically. `GET /v2/harness` gets its grouped view from
//! [`harness_view`] (§4.11).
//!
//! The LISA domain is aligned into `$LISA_HOME` by apply (T08-8), not here.

mod components;
mod materialize;

pub use components::{Component, HarnessView, Item, harness_view};
pub use materialize::{
    FactoryUpdate, Layout, Started, ViewDamage, ViewError, check_view, damage, ensure_active,
    ensure_active_with, factory_update_of, linked_generation, materialize, switch_to,
};
pub(crate) use materialize::{
    activate, conflicts_between, prune, rematerialize, remove_view, remove_views_of, view_of,
};
