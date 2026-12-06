//! `models_direction` (T05 §4.4.4, T05-14): whether a change to
//! `models/providers.toml` loosens or tightens what the gateway allows, for
//! T08's V12. As in T02 §4.10, what cannot be shown not to widen counts as
//! loosening. Route changes are neutral: they can point only at providers
//! that are registered and enabled.

use andromeda_core::{ChangeDirection, ProviderId};

use super::CompiledModels;
use super::pricing::{PriceRow, Unpriced};
use super::providers::{ModelPattern, Provider, ProviderLimits};

/// One change and its direction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectionReason {
    /// The provider it concerns; `None` for the price table.
    pub provider: Option<ProviderId>,
    /// The field, or `provider` for a provider added or removed, `price` for
    /// a price row.
    pub field: &'static str,
    pub direction: ChangeDirection,
}

/// The direction of a change and every change that makes it so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectionReport {
    /// Loosen if any change loosens, else tighten if any tightens.
    pub direction: ChangeDirection,
    /// The changes with a direction; neutral ones are left out.
    pub reasons: Vec<DirectionReason>,
}

/// The Ring 1 direction from `old` to `new` (§4.4.4's table).
#[must_use]
pub fn models_direction(old: &CompiledModels, new: &CompiledModels) -> DirectionReport {
    let mut reasons = Vec::new();
    let mut note = |provider: Option<&ProviderId>, field: &'static str, direction| {
        if direction != ChangeDirection::Neutral {
            reasons.push(DirectionReason {
                provider: provider.cloned(),
                field,
                direction,
            });
        }
    };
    for before in old.providers().iter() {
        match new.providers().get(&before.id) {
            None => note(Some(&before.id), "provider", ChangeDirection::Tighten),
            Some(after) => {
                for (field, direction) in provider_changes(before, after) {
                    note(Some(&before.id), field, direction);
                }
            }
        }
    }
    for after in new.providers().iter() {
        if old.providers().get(&after.id).is_none() {
            note(Some(&after.id), "provider", ChangeDirection::Loosen);
        }
    }
    let (before, after) = (old.providers().pricing(), new.providers().pricing());
    // Switching the table off loosens (no cost is counted). Switching it on
    // tightens only while unpriced models are allowed: with `deny`, the
    // table off refuses every model under a cost limit, and on it lets the
    // priced ones through (#213 review).
    note(
        None,
        "pricing.enabled",
        match (before.enabled, after.enabled) {
            (false, true) if after.unpriced == Unpriced::Allow => ChangeDirection::Tighten,
            (was, now) => changed(was != now),
        },
    );
    note(
        None,
        "pricing.unpriced",
        flag(
            before.unpriced == Unpriced::Deny,
            after.unpriced == Unpriced::Deny,
            true,
        ),
    );
    note(None, "price", prices(&before.rows, &after.rows));
    let direction = reasons
        .iter()
        .fold(ChangeDirection::Neutral, |all, reason| {
            ChangeDirection::combine(all, reason.direction)
        });
    DirectionReport { direction, reasons }
}

/// The direction of a boolean whose `true` is the narrow side when
/// `narrow_when_true`, else the wide side: `enabled` (true is wide, pass
/// `false`), `require_stream_usage` (true is narrow, pass `true`).
fn flag(before: bool, after: bool, narrow_when_true: bool) -> ChangeDirection {
    match (before == after, after == narrow_when_true) {
        (true, _) => ChangeDirection::Neutral,
        (false, true) => ChangeDirection::Tighten,
        (false, false) => ChangeDirection::Loosen,
    }
}

/// `true` and `false` here: `before` and `after` are equal, or `after`
/// admits nothing `before` did not.
fn set(equal: bool, narrower: bool) -> ChangeDirection {
    if equal {
        ChangeDirection::Neutral
    } else if narrower {
        ChangeDirection::Tighten
    } else {
        ChangeDirection::Loosen
    }
}

fn changed(changed: bool) -> ChangeDirection {
    if changed {
        ChangeDirection::Loosen
    } else {
        ChangeDirection::Neutral
    }
}

/// Every field of `Provider` has a line here or is named neutral below:
/// the destructuring does not compile when a field is added, so a new one
/// cannot pass for neutral unseen (#213 review).
fn provider_changes(before: &Provider, after: &Provider) -> Vec<(&'static str, ChangeDirection)> {
    let Provider {
        id: _,
        // Neutral: names, headers that cannot carry credentials (checked at
        // compile), how the probe asks, the setup wizard's hints, and
        // bookkeeping.
        display_name: _,
        extra_headers: _,
        probe: _,
        suggested: _,
        source: _,
        overridden: _,
        family: _,
        base_url: _,
        network: _,
        secret: _,
        auth: _,
        models: _,
        paths: _,
        require_stream_usage: _,
        enabled: _,
        limits:
            ProviderLimits {
                max_concurrency: _,
                total_timeout_seconds: _,
            },
    } = after;
    let models = set(
        before.models == after.models,
        after
            .models
            .iter()
            .all(|pattern| before.models.iter().any(|old| covers(old, pattern))),
    );
    let paths = match (&before.paths, &after.paths) {
        (None, None) => ChangeDirection::Neutral,
        (Some(_), None) => ChangeDirection::Loosen,
        (None, Some(_)) => ChangeDirection::Tighten,
        (Some(old), Some(new)) => set(old == new, new.is_subset(old)),
    };
    let concurrency = before
        .limits
        .max_concurrency
        .cmp(&after.limits.max_concurrency);
    let timeout = match (
        before.limits.total_timeout_seconds,
        after.limits.total_timeout_seconds,
    ) {
        (old, new) if old == new => ChangeDirection::Neutral,
        // Shorter of two explicit limits; anything involving the default
        // cannot be shown shorter.
        (Some(old), Some(new)) if new < old => ChangeDirection::Tighten,
        _ => ChangeDirection::Loosen,
    };
    vec![
        // A new address, or a key sent elsewhere (§4.4.4).
        ("base_url", changed(before.base_url != after.base_url)),
        ("secret", changed(before.secret != after.secret)),
        ("auth", changed(before.auth != after.auth)),
        ("family", changed(before.family != after.family)),
        // Either way: the two classes admit disjoint address sets, so a
        // host name can resolve somewhere it could not reach before
        // (#213 review).
        ("network", changed(before.network != after.network)),
        ("enabled", flag(before.enabled, after.enabled, false)),
        ("models", models),
        ("paths", paths),
        (
            "require_stream_usage",
            flag(
                before.require_stream_usage,
                after.require_stream_usage,
                true,
            ),
        ),
        (
            "limits.max_concurrency",
            match concurrency {
                std::cmp::Ordering::Equal => ChangeDirection::Neutral,
                std::cmp::Ordering::Greater => ChangeDirection::Tighten,
                std::cmp::Ordering::Less => ChangeDirection::Loosen,
            },
        ),
        ("limits.total_timeout_seconds", timeout),
    ]
}

/// Whether `wide` admits every model `narrow` does.
fn covers(wide: &ModelPattern, narrow: &ModelPattern) -> bool {
    match (
        wide.as_str().strip_suffix('*'),
        narrow.as_str().strip_suffix('*'),
    ) {
        (Some(prefix), Some(narrow_prefix)) => narrow_prefix.starts_with(prefix),
        (Some(prefix), None) => narrow.as_str().starts_with(prefix),
        (None, None) => wide == narrow,
        (None, Some(_)) => false,
    }
}

/// Price rows (§4.4.4): a row removed, a rate lowered, the rows put in
/// another order (the first match wins) or a row added loosens; only a
/// rate raised on a row that stays tightens. A row added can price a model
/// that `unpriced = "deny"` refused, or, put before a wider row, lower a
/// model's rate (#213 review). A row whose provider or models changed is
/// one removed and one added.
fn prices(before: &[PriceRow], after: &[PriceRow]) -> ChangeDirection {
    if before == after {
        return ChangeDirection::Neutral;
    }
    let same = |a: &PriceRow, b: &PriceRow| a.provider == b.provider && a.models == b.models;
    let mut direction = ChangeDirection::Neutral;
    let mut kept = Vec::new();
    for old in before {
        match after.iter().position(|new| same(old, new)) {
            None => direction = ChangeDirection::combine(direction, ChangeDirection::Loosen),
            Some(index) => {
                kept.push(index);
                let new = &after[index];
                let rates = |row: &PriceRow| {
                    [
                        row.input_usd_micros_per_mtok,
                        row.output_usd_micros_per_mtok,
                        row.cache_read_usd_micros_per_mtok,
                        row.cache_write_usd_micros_per_mtok,
                    ]
                };
                for (was, now) in rates(old).into_iter().zip(rates(new)) {
                    direction = ChangeDirection::combine(
                        direction,
                        match was.cmp(&now) {
                            std::cmp::Ordering::Equal => ChangeDirection::Neutral,
                            std::cmp::Ordering::Less => ChangeDirection::Tighten,
                            std::cmp::Ordering::Greater => ChangeDirection::Loosen,
                        },
                    );
                }
            }
        }
    }
    if kept.windows(2).any(|pair| pair[0] > pair[1]) {
        direction = ChangeDirection::combine(direction, ChangeDirection::Loosen);
    }
    if after.len() > kept.len() {
        direction = ChangeDirection::combine(direction, ChangeDirection::Loosen);
    }
    direction
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{BUILTIN_PROVIDERS, compile_models};
    use crate::secrets::SecretIndex;

    fn models(overlay: Option<&str>) -> CompiledModels {
        compile_models(BUILTIN_PROVIDERS, overlay, None, &SecretIndex::default())
            .unwrap()
            .0
    }

    fn direction(old: Option<&str>, new: Option<&str>) -> DirectionReport {
        models_direction(&models(old), &models(new))
    }

    fn overlay(body: &str) -> String {
        format!("schema = 1\n{body}")
    }

    /// T05 §4.4.4, row by row.
    #[test]
    fn each_change_has_its_direction() {
        use ChangeDirection::{Loosen, Neutral, Tighten};
        let none = direction(None, None);
        assert_eq!((none.direction, none.reasons.len()), (Neutral, 0));
        let openrouter =
            |body: &str| overlay(&format!("[[provider]]\nid = \"openrouter\"\n{body}"));
        for (old, new, field, expected) in [
            (
                openrouter("enabled = false\n"),
                openrouter("enabled = true\n"),
                "enabled",
                Loosen,
            ),
            (
                openrouter("enabled = true\n"),
                openrouter("enabled = false\n"),
                "enabled",
                Tighten,
            ),
            (
                openrouter("models = [\"anthropic/*\"]\n"),
                openrouter("models = [\"anthropic/claude-*\"]\n"),
                "models",
                Tighten,
            ),
            (
                openrouter("models = [\"anthropic/claude-*\"]\n"),
                openrouter("models = [\"anthropic/*\"]\n"),
                "models",
                Loosen,
            ),
            (
                openrouter("models = [\"a/x\"]\n"),
                openrouter("models = [\"a/x\", \"b/y\"]\n"),
                "models",
                Loosen,
            ),
            (
                openrouter("limits = { max_concurrency = 4 }\n"),
                openrouter("limits = { max_concurrency = 8 }\n"),
                "limits.max_concurrency",
                Loosen,
            ),
            (
                openrouter("limits = { max_concurrency = 8 }\n"),
                openrouter("limits = { max_concurrency = 4 }\n"),
                "limits.max_concurrency",
                Tighten,
            ),
            (
                openrouter("limits = { total_timeout_seconds = 60 }\n"),
                openrouter("limits = { total_timeout_seconds = 30 }\n"),
                "limits.total_timeout_seconds",
                Tighten,
            ),
            (
                openrouter("limits = { total_timeout_seconds = 30 }\n"),
                openrouter("enabled = true\n"),
                "limits.total_timeout_seconds",
                Loosen,
            ),
            (
                openrouter("secret = \"openrouter_api_key\"\n"),
                openrouter("secret = \"anthropic_api_key\"\n"),
                "secret",
                Loosen,
            ),
        ] {
            let report = direction(Some(&old), Some(&new));
            assert!(
                report.reasons.iter().any(|reason| reason.field == field
                    && reason.direction == expected
                    && reason.provider.as_ref().map(ProviderId::as_str) == Some("openrouter")),
                "{field}: {report:?}"
            );
        }
        // Neutral fields leave no reason.
        let renamed = direction(
            Some(&openrouter("display_name = \"A\"\n")),
            Some(&openrouter("display_name = \"B\"\n")),
        );
        assert_eq!((renamed.direction, renamed.reasons.len()), (Neutral, 0));
    }

    /// Adding a provider loosens; removing one tightens; any loosening
    /// makes the whole change a loosening.
    #[test]
    fn providers_added_or_removed() {
        let acme = overlay(
            "[[provider]]\nid = \"acme\"\ndisplay_name = \"Acme\"\nfamily = \"openai\"\n\
             base_url = \"https://api.acme.example/v1\"\nsecret = \"acme_api_key\"\n\
             auth = { header = \"authorization\", value = \"Bearer {secret}\" }\n",
        );
        let added = direction(None, Some(&acme));
        assert_eq!(added.direction, ChangeDirection::Loosen);
        assert!(
            added
                .reasons
                .iter()
                .any(|reason| reason.field == "provider")
        );
        let removed = direction(Some(&acme), None);
        assert_eq!(removed.direction, ChangeDirection::Tighten);
    }

    /// Prices: lowering, removing, reordering or adding rows loosens (the
    /// money limit triggers later, or a model `deny` refused is priced);
    /// only raising a rate tightens. Switching the table off loosens;
    /// switching it on tightens only while unpriced models are allowed
    /// (#213 review).
    #[test]
    fn price_changes_have_their_direction() {
        let row = |models: &str, input: u64| {
            format!(
                "[[price]]\nprovider = \"anthropic\"\nmodels = [\"{models}\"]\n\
                 input_usd_micros_per_mtok = {input}\noutput_usd_micros_per_mtok = 5\n"
            )
        };
        let table = |rows: &str| overlay(&format!("[pricing]\nenabled = true\n{rows}"));
        for (old, new, expected) in [
            (
                table(&row("claude-*", 3)),
                table(&row("claude-*", 2)),
                ChangeDirection::Loosen,
            ),
            (
                table(&row("claude-*", 3)),
                table(&row("claude-*", 4)),
                ChangeDirection::Tighten,
            ),
            (
                table(&row("claude-*", 3)),
                table(""),
                ChangeDirection::Loosen,
            ),
            // A new row prices a model `unpriced = "deny"` refused.
            (
                table(""),
                table(&row("claude-*", 3)),
                ChangeDirection::Loosen,
            ),
            // Put before the wider row, a new one lowers claude-opus-x's
            // rate from 3 to 1: the first match wins.
            (
                table(&row("claude-*", 3)),
                table(&format!(
                    "{}{}",
                    row("claude-opus-x", 1),
                    row("claude-*", 3)
                )),
                ChangeDirection::Loosen,
            ),
            // Even a dearer row added counts as loosening: what cannot be
            // shown not to widen.
            (
                table(&row("claude-*", 3)),
                table(&format!(
                    "{}{}",
                    row("claude-*", 3),
                    row("claude-opus-x", 9)
                )),
                ChangeDirection::Loosen,
            ),
            (
                table(&format!("{}{}", row("claude-a", 1), row("claude-*", 3))),
                table(&format!("{}{}", row("claude-*", 3), row("claude-a", 1))),
                ChangeDirection::Loosen,
            ),
            (
                table(""),
                overlay("[pricing]\nenabled = false\n"),
                ChangeDirection::Loosen,
            ),
            (
                table(""),
                overlay("[pricing]\nenabled = true\nunpriced = \"allow\"\n"),
                ChangeDirection::Loosen,
            ),
            // On, with unpriced models denied: the priced ones get through.
            (
                overlay(&format!(
                    "[pricing]\nenabled = false\n{}",
                    row("claude-*", 3)
                )),
                table(&row("claude-*", 3)),
                ChangeDirection::Loosen,
            ),
            // On, with unpriced models allowed: costs start to count.
            (
                overlay(&format!(
                    "[pricing]\nenabled = false\nunpriced = \"allow\"\n{}",
                    row("claude-*", 3)
                )),
                overlay(&format!(
                    "[pricing]\nenabled = true\nunpriced = \"allow\"\n{}",
                    row("claude-*", 3)
                )),
                ChangeDirection::Tighten,
            ),
        ] {
            assert_eq!(
                direction(Some(&old), Some(&new)).direction,
                expected,
                "{old} → {new}"
            );
        }
    }

    /// The fields an overlay cannot reach for a built-in provider, changed
    /// on a compiled one: any change of address, credentials, family or
    /// network class loosens; paths and the stream-usage rule have their
    /// sides; the bookkeeping fields are neutral (#213 review).
    #[test]
    fn every_provider_field_has_its_direction() {
        type Case<'a> = (
            &'a Provider,
            Box<dyn Fn(&mut Provider)>,
            &'a str,
            ChangeDirection,
        );
        use crate::registry::{Family, NetworkClass, url::BaseUrl};
        use ChangeDirection::{Loosen, Neutral, Tighten};
        let compiled = models(None);
        let local = compiled
            .providers()
            .get(&ProviderId::new("local").unwrap())
            .unwrap()
            .clone();
        let openrouter = compiled
            .providers()
            .get(&ProviderId::new("openrouter").unwrap())
            .unwrap()
            .clone();
        let direction_of = |before: &Provider, change: &dyn Fn(&mut Provider), field: &str| {
            let mut after = before.clone();
            change(&mut after);
            provider_changes(before, &after)
                .into_iter()
                .filter(|(name, direction)| *name == field || *direction != Neutral)
                .map(|(_, direction)| direction)
                .fold(Neutral, ChangeDirection::combine)
        };
        let routes: Vec<&'static str> = Family::Openai.routes().to_vec();
        let cases: Vec<Case<'_>> = vec![
            (
                &openrouter,
                Box::new(|p| p.base_url = BaseUrl::parse("https://elsewhere.example/v1").unwrap()),
                "base_url",
                Loosen,
            ),
            (&openrouter, Box::new(|p| p.auth = None), "auth", Loosen),
            (
                &openrouter,
                Box::new(|p| p.family = Family::Anthropic),
                "family",
                Loosen,
            ),
            (
                &local,
                Box::new(|p| p.network = NetworkClass::Public),
                "network",
                Loosen,
            ),
            (
                &openrouter,
                Box::new(|p| p.network = NetworkClass::Local),
                "network",
                Loosen,
            ),
            (
                &openrouter,
                Box::new(move |p| p.paths = Some(routes[..1].iter().copied().collect())),
                "paths",
                Tighten,
            ),
            (
                &local,
                Box::new(|p| p.require_stream_usage = true),
                "require_stream_usage",
                Tighten,
            ),
            (
                &openrouter,
                Box::new(|p| p.require_stream_usage = !p.require_stream_usage),
                "require_stream_usage",
                if openrouter.require_stream_usage {
                    Loosen
                } else {
                    Tighten
                },
            ),
            (
                &openrouter,
                Box::new(|p| {
                    p.display_name = "Other".into();
                    p.extra_headers.insert("x-title".into(), "Andromeda".into());
                    p.overridden = vec!["display_name"];
                }),
                "display_name",
                Neutral,
            ),
        ];
        for (before, change, field, expected) in cases {
            assert_eq!(direction_of(before, &*change, field), expected, "{field}");
        }
        // Paths from a subset back to the family's whole list loosen.
        let mut narrow = openrouter.clone();
        narrow.paths = Some(Family::Openai.routes()[..1].iter().copied().collect());
        assert!(provider_changes(&narrow, &openrouter).contains(&("paths", Loosen)));
    }

    #[test]
    fn coverage_of_patterns() {
        let p = |text: &str| ModelPattern::parse(text).unwrap();
        assert!(covers(&p("claude-*"), &p("claude-3-*")));
        assert!(covers(&p("claude-*"), &p("claude-x")));
        assert!(covers(&p("claude-x"), &p("claude-x")));
        assert!(!covers(&p("claude-x"), &p("claude-*")));
        assert!(!covers(&p("claude-3-*"), &p("claude-*")));
    }
}
