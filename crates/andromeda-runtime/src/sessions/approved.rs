//! The harness proxy's Live list, its envelope half (T06 §4.9.3): the
//! `Network` grants with source `Approval` in the live envelopes issued to
//! the harness. `harness_egress_hosts` (T02) gives the rest.
//!
//! Each open session keeps the ones of its envelope ([`of`]), refreshed
//! whenever the envelope may have changed: at creation, when the session is
//! loaded (at start, and again at first use), and after every record folded
//! in (a re-issue, approval grants). [`collect`] takes the ones live at a
//! moment; a session that leaves the map takes its grants with it.
//!
//! Collecting is O(grants): about 920 µs in release for 64 sessions with
//! 256 approved grants each, 24 µs with 8 each. So the result is kept in a
//! [`Memo`]: dropped whenever a session comes, goes or its list changes,
//! and valid until the next moment a grant starts or ends.

use std::sync::Arc;

use andromeda_core::{Budget, Envelope, GrantSource, HostPattern, Principal, Resource};
use chrono::{DateTime, Utc};

/// One approved `Network` grant of an envelope, with the window in which
/// both it and its envelope are valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ApprovedNet {
    /// Sorts and dedupes: the kind and the host or suffix.
    key: String,
    host: HostPattern,
    port: Option<u16>,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
}

fn unlimited(budget: &Budget) -> bool {
    *budget == Budget::default()
}

/// `exact:<host>` or `suffix:<.suffix>`, from the pattern's wire form.
fn key(host: &HostPattern) -> Option<String> {
    let wire = serde_json::to_value(host).ok()?;
    let kind = wire.get("match")?.as_str()?;
    let name = wire.get("host").or_else(|| wire.get("suffix"))?.as_str()?;
    Some(format!("{kind}:{name}"))
}

/// The approved `Network` grants of `env`: source `Approval`, issued to the
/// harness for this session, with no finite budget. Proxied traffic is not
/// counted against a grant, so one with a budget would outlast it there;
/// its host stays reachable through the calls that do count. Nothing for
/// an envelope not issued to the harness.
// The closure on the budget stays when #398 boxes `Grant.budget`: it
// coerces `&Box<Budget>` where the bare function would not.
#[allow(clippy::redundant_closure)]
pub(super) fn of(env: &Envelope) -> Vec<ApprovedNet> {
    if env.issued_to != Principal::Harness {
        return Vec::new();
    }
    env.grants
        .iter()
        .filter_map(|g| {
            let Resource::Network { host, port } = &g.resource else {
                return None;
            };
            if !matches!(g.source, GrantSource::Approval { .. })
                || g.issued_to != Principal::Harness
                || g.session.is_some_and(|s| s != env.session)
                || !g.budget.as_ref().is_none_or(|b| unlimited(b))
            {
                return None;
            }
            Some(ApprovedNet {
                key: key(host)?,
                host: host.clone(),
                port: *port,
                from: g.issued_at.max(env.issued_at),
                until: g
                    .expires_at
                    .map_or(env.expires_at, |end| end.min(env.expires_at)),
            })
        })
        .collect()
}

/// The Live list's envelope half as last collected, and the moments
/// between which it holds: from when it was collected until a grant in any
/// list starts or ends.
#[derive(Debug)]
pub(super) struct Memo {
    built: DateTime<Utc>,
    until: DateTime<Utc>,
    list: Arc<[(HostPattern, Option<u16>)]>,
}

/// The grants of `lists` valid at `now`, from `memo` while it holds, else
/// collected again and kept there. The caller drops `memo` (sets `None`)
/// whenever a list is added, removed or changed.
pub(super) fn live<'a>(
    memo: &mut Option<Memo>,
    lists: impl Iterator<Item = &'a [ApprovedNet]> + Clone,
    now: DateTime<Utc>,
) -> Arc<[(HostPattern, Option<u16>)]> {
    if let Some(m) = memo
        && m.built <= now
        && now < m.until
    {
        return Arc::clone(&m.list);
    }
    let until = lists
        .clone()
        .flatten()
        .flat_map(|a| [a.from, a.until])
        .filter(|t| *t > now)
        .min()
        .unwrap_or(DateTime::<Utc>::MAX_UTC);
    let list: Arc<[(HostPattern, Option<u16>)]> = collect(lists, now).into();
    *memo = Some(Memo {
        built: now,
        until,
        list: Arc::clone(&list),
    });
    list
}

/// The grants of `lists` valid at `now`, each host and port once, sorted.
pub(super) fn collect<'a>(
    lists: impl Iterator<Item = &'a [ApprovedNet]>,
    now: DateTime<Utc>,
) -> Vec<(HostPattern, Option<u16>)> {
    let mut live: Vec<&ApprovedNet> = lists
        .flatten()
        .filter(|a| a.from <= now && now < a.until)
        .collect();
    live.sort_unstable_by(|a, b| (&a.key, a.port).cmp(&(&b.key, b.port)));
    live.dedup_by(|a, b| a.key == b.key && a.port == b.port);
    live.into_iter().map(|a| (a.host.clone(), a.port)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(host: &str, port: Option<u16>, until: DateTime<Utc>) -> ApprovedNet {
        let pattern = if host.starts_with('.') {
            HostPattern::suffix(host).unwrap()
        } else {
            HostPattern::exact(host).unwrap()
        };
        ApprovedNet {
            key: key(&pattern).unwrap(),
            host: pattern,
            port,
            from: DateTime::<Utc>::MIN_UTC,
            until,
        }
    }

    /// The cost T06's proxy pays per connection: 64 sessions with 256
    /// approved grants each (the envelope's ceiling, all of them approved
    /// `Network` grants: the worst case), and a realistic 8 each. Run with
    /// `cargo test --release -p andromeda-runtime approved -- --ignored
    /// --nocapture`.
    #[test]
    #[ignore = "a measurement, run in release"]
    fn measure_collect() {
        let now = Utc::now();
        let later = now + chrono::TimeDelta::hours(1);
        for per in [256_usize, 8] {
            let lists: Vec<Vec<ApprovedNet>> = (0..64)
                .map(|s| {
                    (0..per)
                        .map(|g| net(&format!("h{}.s{s}.example.com", g % 128), Some(443), later))
                        .collect()
                })
                .collect();
            let runs = 200_u32;
            let start = std::time::Instant::now();
            let mut total = 0;
            for _ in 0..runs {
                total += collect(lists.iter().map(Vec::as_slice), now).len();
            }
            let each = start.elapsed() / runs;
            println!(
                "64 sessions x {per} approved grants: {each:?} per collect ({} hosts)",
                total / runs as usize
            );
            let mut memo = None;
            live(&mut memo, lists.iter().map(Vec::as_slice), now);
            let start = std::time::Instant::now();
            for _ in 0..runs {
                std::hint::black_box(live(&mut memo, lists.iter().map(Vec::as_slice), now));
            }
            println!("  kept: {:?} per call", start.elapsed() / runs);
        }
    }

    #[test]
    fn collect_takes_the_live_ones_once_sorted() {
        let now = Utc::now();
        let later = now + chrono::TimeDelta::hours(1);
        let a = vec![
            net("b.example.com", Some(443), later),
            net(".a.example.com", None, later),
            net("gone.example.com", None, now),
        ];
        let b = vec![
            net("b.example.com", Some(443), later),
            net("b.example.com", None, later),
        ];
        let got = collect([a.as_slice(), b.as_slice()].into_iter(), now);
        let keys: Vec<(String, Option<u16>)> =
            got.iter().map(|(h, p)| (key(h).unwrap(), *p)).collect();
        assert_eq!(
            keys,
            [
                ("exact:b.example.com".to_owned(), None),
                ("exact:b.example.com".to_owned(), Some(443)),
                ("suffix:.a.example.com".to_owned(), None),
            ]
        );
    }
}

#[cfg(test)]
mod memo_tests {
    use super::*;

    fn net(host: &str, from: DateTime<Utc>, until: DateTime<Utc>) -> ApprovedNet {
        let pattern = HostPattern::exact(host).unwrap();
        ApprovedNet {
            key: key(&pattern).unwrap(),
            host: pattern,
            port: None,
            from,
            until,
        }
    }

    fn hosts(list: &[(HostPattern, Option<u16>)]) -> Vec<String> {
        list.iter().map(|(h, _)| key(h).unwrap()).collect()
    }

    /// The kept list holds until a grant starts or ends, and not for an
    /// earlier moment than it was collected at.
    #[test]
    fn the_kept_list_ends_when_a_grant_starts_or_ends() {
        let t = |m: i64| DateTime::<Utc>::UNIX_EPOCH + chrono::TimeDelta::minutes(m);
        let lists = [vec![
            net("a.example.com", t(0), t(10)),
            net("b.example.com", t(5), t(20)),
        ]];
        let mut memo = None;
        let at =
            |memo: &mut Option<Memo>, m| hosts(&live(memo, lists.iter().map(Vec::as_slice), t(m)));
        assert_eq!(at(&mut memo, 1), ["exact:a.example.com"]);
        assert_eq!(
            at(&mut memo, 6),
            ["exact:a.example.com", "exact:b.example.com"],
            "b started"
        );
        assert_eq!(at(&mut memo, 10), ["exact:b.example.com"], "a ended");
        assert_eq!(
            at(&mut memo, 1),
            ["exact:a.example.com"],
            "earlier than collected"
        );
        assert_eq!(at(&mut memo, 20), Vec::<String>::new());
    }
}
