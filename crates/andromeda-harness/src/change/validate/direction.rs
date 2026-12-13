//! V12 for `harness.toml` (T02 §4.10: "the other Ring 1 kinds' direction
//! is T08's, by the same principle"): whatever cannot be shown to be no
//! wider counts as loosening.
//!
//! - the default permission mode, the session lifetimes and the budgets
//!   follow T02's `template` row: a stricter mode, a shorter lifetime, a
//!   lower limit or a limit where there was none tightens, the opposite
//!   loosens;
//! - the posture overrides follow T07 §4.7 ([`PostureOverrides::direction`]);
//! - `[loop]`: a higher `max_iterations` or turning `compact` off loosens
//!   (more model calls per turn, longer contexts: more budget burned), the
//!   opposite tightens (T02's owner, 2026-12-12; an untainted session's
//!   raise was allowed unasked while it counted as neutral);
//! - the store's own safety margins: keeping fewer generations or for
//!   fewer days, marking a generation good sooner, scanning for drift less
//!   often, or giving verification longer loosens.

use andromeda_core::{ChangeDirection, PermissionMode};

use crate::manifest::harness::{BudgetWindow, Budgets, Loop};
use crate::{HarnessToml, PostureOverrides};

use ChangeDirection::{Loosen, Neutral, Tighten};

/// The direction of a change from `old` to `new`.
#[must_use]
pub fn harness_direction(old: &HarnessToml, new: &HarnessToml) -> ChangeDirection {
    let (o, n) = (old, new);
    // Every `[loop]` key by name: a new one must be given a direction here
    // or this does not compile, instead of counting as neutral (#354
    // review).
    let Loop {
        max_iterations: old_iterations,
        compact: old_compact,
    } = o.loop_;
    let Loop {
        max_iterations: new_iterations,
        compact: new_compact,
    } = n.loop_;
    [
        mode(o.session.default_mode, n.session.default_mode),
        lower_tightens(
            o.session.interactive_ttl_hours,
            n.session.interactive_ttl_hours,
        ),
        lower_tightens(
            o.session.autonomous_ttl_hours,
            n.session.autonomous_ttl_hours,
        ),
        budgets(&o.budget, &n.budget),
        PostureOverrides::direction(&o.posture, &n.posture),
        lower_tightens(old_iterations, new_iterations),
        on_tightens(old_compact, new_compact),
        higher_tightens(o.generations.keep, n.generations.keep),
        higher_tightens(o.generations.keep_days, n.generations.keep_days),
        higher_tightens(
            o.generations.auto_mark_good_after_minutes,
            n.generations.auto_mark_good_after_minutes,
        ),
        lower_tightens(o.drift.scan_interval_seconds, n.drift.scan_interval_seconds),
        lower_tightens(
            o.verify.total_timeout_seconds,
            n.verify.total_timeout_seconds,
        ),
        lower_tightens(
            o.verify.lisa_health_timeout_seconds,
            n.verify.lisa_health_timeout_seconds,
        ),
    ]
    .into_iter()
    .fold(Neutral, ChangeDirection::combine)
}

fn mode(old: PermissionMode, new: PermissionMode) -> ChangeDirection {
    if old == new {
        Neutral
    } else if new.stricter(old) == new {
        Tighten
    } else {
        Loosen
    }
}

fn lower_tightens(old: u32, new: u32) -> ChangeDirection {
    match new.cmp(&old) {
        std::cmp::Ordering::Less => Tighten,
        std::cmp::Ordering::Equal => Neutral,
        std::cmp::Ordering::Greater => Loosen,
    }
}

fn higher_tightens(old: u32, new: u32) -> ChangeDirection {
    lower_tightens(new, old)
}

/// A safety switch: turning it on tightens, off loosens.
fn on_tightens(old: bool, new: bool) -> ChangeDirection {
    match (old, new) {
        (false, true) => Tighten,
        (true, false) => Loosen,
        _ => Neutral,
    }
}

/// A limit where there was none, or a lower one, tightens; dropping a
/// limit or raising it loosens. An absent window limits nothing.
fn limit(old: Option<u64>, new: Option<u64>) -> ChangeDirection {
    match (old, new) {
        (None, None) => Neutral,
        (None, Some(_)) => Tighten,
        (Some(_), None) => Loosen,
        (Some(o), Some(n)) => match n.cmp(&o) {
            std::cmp::Ordering::Less => Tighten,
            std::cmp::Ordering::Equal => Neutral,
            std::cmp::Ordering::Greater => Loosen,
        },
    }
}

fn window(old: Option<&BudgetWindow>, new: Option<&BudgetWindow>) -> ChangeDirection {
    let none = BudgetWindow::default();
    let (o, n) = (old.unwrap_or(&none), new.unwrap_or(&none));
    [
        limit(o.requests, n.requests),
        limit(o.tokens_in, n.tokens_in),
        limit(o.tokens_out, n.tokens_out),
        limit(o.cost_usd_micros, n.cost_usd_micros),
    ]
    .into_iter()
    .fold(Neutral, ChangeDirection::combine)
}

fn budgets(old: &Budgets, new: &Budgets) -> ChangeDirection {
    let mut direction = window(old.daily.as_ref(), new.daily.as_ref());
    direction = ChangeDirection::combine(
        direction,
        window(old.monthly.as_ref(), new.monthly.as_ref()),
    );
    direction = ChangeDirection::combine(
        direction,
        window(
            old.unattributed_daily.as_ref(),
            new.unattributed_daily.as_ref(),
        ),
    );
    for origin in old.origin_daily.keys().chain(new.origin_daily.keys()) {
        direction = ChangeDirection::combine(
            direction,
            window(old.origin_daily.get(origin), new.origin_daily.get(origin)),
        );
    }
    direction
}

#[cfg(test)]
mod tests {
    use super::harness_direction;
    use crate::HarnessToml;
    use andromeda_core::ChangeDirection::{self, Loosen, Neutral, Tighten};

    fn d(old: &str, new: &str) -> ChangeDirection {
        let parse = |t: &str| {
            HarnessToml::parse(&format!("schema = 1\n{t}"), true)
                .unwrap()
                .0
        };
        harness_direction(&parse(old), &parse(new))
    }

    #[test]
    fn each_field_moves_the_way_t02_says() {
        let mode = |m: &str| format!("[session]\ndefault_mode = \"{m}\"\n");
        assert_eq!(d("", ""), Neutral);
        assert_eq!(d(&mode("ask_mutating"), &mode("auto")), Loosen);
        assert_eq!(d(&mode("ask_mutating"), &mode("read_only")), Tighten);
        assert_eq!(d(&mode("read_only"), &mode("ask_mutating")), Loosen);
        assert_eq!(d("", "[session]\ninteractive_ttl_hours = 24\n"), Loosen);
        assert_eq!(d("", "[session]\nautonomous_ttl_hours = 1\n"), Neutral);
        assert_eq!(d("", "[budget.daily]\nrequests = 10\n"), Tighten);
        assert_eq!(
            d(
                "[budget.daily]\nrequests = 10\n",
                "[budget.daily]\nrequests = 11\n"
            ),
            Loosen
        );
        assert_eq!(d("[budget.monthly]\ntokens_in = 5\n", ""), Loosen);
        assert_eq!(
            d("", "[budget.origin_daily.channel]\ncost_usd_micros = 1\n"),
            Tighten
        );
        assert_eq!(d("[budget.origin_daily.task]\nrequests = 1\n", ""), Loosen);
        assert_eq!(d("", "[posture]\nforce_kind = \"personal\"\n"), Tighten);
        assert_eq!(d("", "[posture]\nassume_boundary = \"vm\"\n"), Loosen);
        // `[loop]` from the defaults (32, compact on).
        assert_eq!(d("", "[loop]\nmax_iterations = 64\n"), Loosen);
        assert_eq!(d("", "[loop]\nmax_iterations = 8\n"), Tighten);
        assert_eq!(d("", "[loop]\nmax_iterations = 32\n"), Neutral);
        assert_eq!(d("", "[loop]\ncompact = false\n"), Loosen);
        assert_eq!(d("[loop]\ncompact = false\n", ""), Tighten);
        assert_eq!(
            d("", "[loop]\nmax_iterations = 8\ncompact = false\n"),
            Loosen,
            "one loosening makes the whole a loosening"
        );
        assert_eq!(d("", "[generations]\nkeep = 5\n"), Loosen);
        assert_eq!(
            d("", "[generations]\nauto_mark_good_after_minutes = 5\n"),
            Loosen
        );
        assert_eq!(d("", "[drift]\nscan_interval_seconds = 300\n"), Loosen);
        assert_eq!(d("", "[drift]\nscan_interval_seconds = 5\n"), Tighten);
        assert_eq!(d("", "[verify]\ntotal_timeout_seconds = 600\n"), Loosen);
        // Mixed: one loosening makes the whole a loosening.
        assert_eq!(
            d(
                "",
                "[budget.daily]\nrequests = 10\n[session]\ndefault_mode = \"auto\"\n"
            ),
            Loosen
        );
    }
}
