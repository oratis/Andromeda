//! `harness/harness.toml` (T08 §4.3): Ring 1 parameters of the harness,
//! the model budgets of F05 §3.2 and the posture overrides of T07 §4.7.

use std::collections::BTreeMap;
use std::path::PathBuf;

use andromeda_core::{ChangeDirection, PermissionMode};
use serde::Deserialize;

use super::{ManifestError, parse, schema_one};

const FILE: &str = "harness.toml";

macro_rules! section {
    ($(#[$m:meta])* $name:ident { $($(#[$fm:meta])* $field:ident : $ty:ty = $default:expr),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
        #[serde(deny_unknown_fields, default)]
        pub struct $name { $($(#[$fm])* pub $field: $ty),+ }
        impl Default for $name {
            fn default() -> Self { Self { $($field: $default),+ } }
        }
    };
}

section!(
    /// Nothing reads these yet: a session's mode and lifetime come from
    /// T02's templates ([`HarnessToml::unused_changes`]).
    Session {
        default_mode: PermissionMode = PermissionMode::AskMutating,
        interactive_ttl_hours: u32 = 12,
        autonomous_ttl_hours: u32 = 1,
    }
);

section!(
    /// Meant for LISA's start parameters (T11). A change restarts `lisa`,
    /// which is not given them yet ([`HarnessToml::unused_changes`]).
    Loop {
        max_iterations: u32 = 32,
        compact: bool = true,
    }
);

section!(Generations {
    /// With `keep_days`, for the cleanup (T08-15), which nothing runs yet
    /// ([`HarnessToml::unused_changes`]).
    keep: u32 = 50,
    keep_days: u32 = 90,
    auto_mark_good_after_minutes: u32 = 30,
});

section!(Drift {
    scan_interval_seconds: u32 = 30,
});

section!(Verify {
    total_timeout_seconds: u32 = 120,
    lisa_health_timeout_seconds: u32 = 30,
});

/// One budget window. Only the dimensions the gateway counts are allowed
/// (F05 §3.2); an omitted dimension is unlimited, 0 forbids it entirely.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetWindow {
    pub requests: Option<u64>,
    pub tokens_in: Option<u64>,
    pub tokens_out: Option<u64>,
    pub cost_usd_micros: Option<u64>,
}

/// Session origins a daily budget can be scoped to (F05 §3.2).
pub const BUDGET_ORIGINS: &[&str] = &["interactive", "task", "channel", "heartbeat", "subagent"];

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Budgets {
    pub daily: Option<BudgetWindow>,
    pub monthly: Option<BudgetWindow>,
    #[serde(default)]
    pub origin_daily: BTreeMap<String, BudgetWindow>,
    pub unattributed_daily: Option<BudgetWindow>,
}

impl Budgets {
    fn windows(&self) -> impl Iterator<Item = &BudgetWindow> {
        self.daily
            .iter()
            .chain(&self.monthly)
            .chain(self.origin_daily.values())
            .chain(&self.unattributed_daily)
    }
}

/// Posture overrides (T07 §4.7). `force_kind` only tightens; the other two
/// loosen and therefore need out-of-band confirmation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PostureOverrides {
    pub force_kind: String,
    pub not_personal: Vec<PathBuf>,
    pub assume_boundary: String,
}

impl PostureOverrides {
    /// The direction of a change from `old` to `new` (T07 §4.7): forcing
    /// `personal` tightens, declaring mounts non-personal or assuming a
    /// boundary loosens. A mixed change is a loosening.
    #[must_use]
    pub fn direction(old: &Self, new: &Self) -> ChangeDirection {
        let mut tighten = false;
        let mut loosen = false;
        match (old.force_kind.is_empty(), new.force_kind.is_empty()) {
            (true, false) => tighten = true,
            (false, true) => loosen = true,
            _ => {}
        }
        if new
            .not_personal
            .iter()
            .any(|p| !old.not_personal.contains(p))
        {
            loosen = true;
        }
        if old
            .not_personal
            .iter()
            .any(|p| !new.not_personal.contains(p))
        {
            tighten = true;
        }
        if old.assume_boundary != new.assume_boundary {
            if new.assume_boundary.is_empty() {
                tighten = true;
            } else {
                loosen = true;
            }
        }
        match (tighten, loosen) {
            (_, true) => ChangeDirection::Loosen,
            (true, false) => ChangeDirection::Tighten,
            (false, false) => ChangeDirection::Neutral,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessToml {
    pub schema: u32,
    #[serde(default)]
    pub session: Session,
    #[serde(default, rename = "loop")]
    pub loop_: Loop,
    #[serde(default)]
    pub generations: Generations,
    #[serde(default)]
    pub drift: Drift,
    #[serde(default)]
    pub verify: Verify,
    #[serde(default)]
    pub budget: Budgets,
    #[serde(default)]
    pub posture: PostureOverrides,
}

/// Non-fatal findings, reported with the change preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Warning {
    /// A cost budget is set but no price table is enabled: no cost can be
    /// counted, so every call in that scope is refused (`unpriced_model`),
    /// unless `[pricing] unpriced = "allow"` lets them through unbounded by
    /// the cost dimension (F05 §3.2, T05 §4.8.3).
    CostBudgetWithoutPricing,
}

impl Warning {
    /// The stable finding code for the change preview (T08 §4.5).
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::CostBudgetWithoutPricing => "cost_budget_without_pricing",
        }
    }
}

/// The finding code of a change to keys nothing reads
/// ([`HarnessToml::unused_changes`]).
pub const UNUSED_SETTING: &str = "unused_setting";

impl HarnessToml {
    /// The keys whose values differ between `old` and `new` and that
    /// nothing in this version reads: such a change is applied and has no
    /// effect, which its validation says ([`UNUSED_SETTING`]). A key that
    /// gets a reader leaves this list.
    #[must_use]
    pub fn unused_changes(old: &Self, new: &Self) -> Vec<&'static str> {
        // By name, so that a key added to these sections is decided here.
        let Session {
            default_mode,
            interactive_ttl_hours,
            autonomous_ttl_hours,
        } = &old.session;
        let Loop {
            max_iterations,
            compact,
        } = &old.loop_;
        let Generations {
            keep,
            keep_days,
            auto_mark_good_after_minutes: _,
        } = &old.generations;
        let (session, loop_, generations) = (&new.session, &new.loop_, &new.generations);
        [
            (
                "session.default_mode",
                *default_mode != session.default_mode,
            ),
            (
                "session.interactive_ttl_hours",
                *interactive_ttl_hours != session.interactive_ttl_hours,
            ),
            (
                "session.autonomous_ttl_hours",
                *autonomous_ttl_hours != session.autonomous_ttl_hours,
            ),
            (
                "loop.max_iterations",
                *max_iterations != loop_.max_iterations,
            ),
            ("loop.compact", *compact != loop_.compact),
            ("generations.keep", *keep != generations.keep),
            ("generations.keep_days", *keep_days != generations.keep_days),
        ]
        .into_iter()
        .filter_map(|(key, changed)| changed.then_some(key))
        .collect()
    }

    /// Parse and validate.
    ///
    /// # Errors
    /// Syntax, unknown keys, an unsupported schema, or a semantic rule.
    pub fn parse(text: &str, pricing_enabled: bool) -> Result<(Self, Vec<Warning>), ManifestError> {
        let manifest: Self = parse(FILE, text)?;
        let warnings = manifest.validate(pricing_enabled)?;
        Ok((manifest, warnings))
    }

    /// # Errors
    /// The first violated rule.
    pub fn validate(&self, pricing_enabled: bool) -> Result<Vec<Warning>, ManifestError> {
        let err = |m: String| ManifestError::new(FILE, m);
        schema_one(FILE, self.schema)?;
        for (key, value) in [
            (
                "session.interactive_ttl_hours",
                self.session.interactive_ttl_hours,
            ),
            (
                "session.autonomous_ttl_hours",
                self.session.autonomous_ttl_hours,
            ),
            ("loop.max_iterations", self.loop_.max_iterations),
            ("generations.keep", self.generations.keep),
            ("generations.keep_days", self.generations.keep_days),
            (
                "generations.auto_mark_good_after_minutes",
                self.generations.auto_mark_good_after_minutes,
            ),
            (
                "drift.scan_interval_seconds",
                self.drift.scan_interval_seconds,
            ),
            (
                "verify.total_timeout_seconds",
                self.verify.total_timeout_seconds,
            ),
            (
                "verify.lisa_health_timeout_seconds",
                self.verify.lisa_health_timeout_seconds,
            ),
        ] {
            if value == 0 {
                return Err(err(format!("{key} must be greater than 0")));
            }
        }
        if self.verify.lisa_health_timeout_seconds > self.verify.total_timeout_seconds {
            return Err(err(
                "verify.lisa_health_timeout_seconds cannot exceed verify.total_timeout_seconds"
                    .into(),
            ));
        }
        if let Some(origin) = self
            .budget
            .origin_daily
            .keys()
            .find(|o| !BUDGET_ORIGINS.contains(&o.as_str()))
        {
            return Err(err(format!(
                "budget.origin_daily.{origin}: unknown origin (expected one of {})",
                BUDGET_ORIGINS.join(", ")
            )));
        }
        if !matches!(self.posture.force_kind.as_str(), "" | "personal") {
            return Err(err(format!(
                "posture.force_kind: only \"\" or \"personal\" are allowed, found \"{}\"",
                self.posture.force_kind
            )));
        }
        if !matches!(
            self.posture.assume_boundary.as_str(),
            "" | "container" | "vm"
        ) {
            return Err(err(format!(
                "posture.assume_boundary: expected \"\", \"container\" or \"vm\", found \"{}\"",
                self.posture.assume_boundary
            )));
        }
        if let Some(p) = self.posture.not_personal.iter().find(|p| {
            !p.is_absolute()
                || p.as_os_str().as_encoded_bytes().contains(&0)
                || p.components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
        }) {
            return Err(err(format!(
                "posture.not_personal: \"{}\" must be an absolute path without \"..\" or NUL",
                p.display()
            )));
        }
        let mut warnings = Vec::new();
        if !pricing_enabled && self.budget.windows().any(|w| w.cost_usd_micros.is_some()) {
            warnings.push(Warning::CostBudgetWithoutPricing);
        }
        Ok(warnings)
    }
}
