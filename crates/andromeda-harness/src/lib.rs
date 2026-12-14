//! Harness scaffold and capability store (T08).
//!
//! The manifests the store validates (T08 §4.3), the generation store
//! (§4.4), and running a change's package diff (T08-10, [`package_apply`]).
//! The change pipeline and drift handling build on them.

pub mod apply;
pub mod change;
pub mod manifest;
pub mod package_apply;
pub mod reload;
pub mod store;
pub mod tool_call;
pub mod tool_exec;
pub mod view;

pub use manifest::harness::{BudgetWindow, Budgets, HarnessToml, PostureOverrides, Warning};
pub use manifest::packages::{PackageDiff, PackageEntry, PackagesToml};
pub use manifest::schedule::{Cron, ScheduleAction, ScheduleManifest, When};
pub use manifest::service::{
    RESERVED_SERVICE_NAMES, ReadyKind, ReadySpec, RestartPolicy, ServiceAccount, ServiceManifest,
    ServiceSource, StopSignal, StopSpec, start_order,
};
pub use manifest::tool::{RESERVED_PREFIX, ToolFacts, ToolManifest};
pub use manifest::{ManifestError, ManifestErrorKind};
