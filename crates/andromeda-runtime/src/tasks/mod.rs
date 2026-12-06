//! The v0.1 task API (`/v1/tasks`), moved here unchanged (T03 §4.6): the
//! file store under `kernel/tasks/`, the task service and capability
//! admission. Its wire shapes and disk format do not change.

pub(crate) mod admission;
pub(crate) mod service;
pub(crate) mod store;
