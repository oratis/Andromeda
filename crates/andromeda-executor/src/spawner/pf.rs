//! The egress packet filter (T06 §4.9.4): an nftables table that lets the
//! harness and tool accounts send packets only to loopback, so the outside
//! world is reachable only through the egress proxy on `127.0.0.1:7780`.
//! The tool account gets no DNS either, not even from a loopback resolver
//! (`127.0.0.53`, Docker's `127.0.0.11`): the proxy resolves names (#157
//! decision).
//!
//! The helper loads it at startup step 5 while it still holds
//! `CAP_NET_ADMIN`, by running the image's `nft` (no netlink crate), reads
//! it back as JSON and compares every chain and rule. After step 7 the
//! capability is gone, so the helper cannot list the table again; the
//! selfcheck's `egress` check confirms the filter by its effect instead
//! (T06 §4.5.4), at startup and every minute.

use std::io::Write;
use std::process::{Command, Stdio};

use chrono::{DateTime, Utc};
use serde_json::{Value, json};

/// The image's nftables binary. A fixed path: no `PATH` lookup as root.
pub const NFT: &str = "/usr/sbin/nft";
/// The table's name in the `inet` family.
pub const TABLE: &str = "andromeda";
/// v0.1's TCP compatibility port, closed to the principals.
pub const V01_TCP_PORT: u16 = 7777;
/// LISA's web UI, closed to the tool account (L-R1).
pub const LISA_WEB_PORT: u16 = 5757;
/// DNS and DNS over TLS, closed to the tool account on loopback too.
pub const DNS_PORTS: [u16; 2] = [53, 853];
/// Docker's embedded resolver on a user-defined network. It listens on a
/// random port of this address (its NAT rule maps `:53` there), so the
/// tool account is refused the whole address, whatever the port (#157
/// re-review).
pub const DOCKER_RESOLVER: &str = "127.0.0.11";

fn uids(harness_uid: u32, tool_uid: u32) -> [u32; 2] {
    let mut uids = [harness_uid, tool_uid];
    uids.sort_unstable();
    uids
}

/// The nftables script: one transaction that replaces the table.
///
/// The DNS rule matches the port the connection was opened to
/// (`ct original proto-dst`), not the packet's: Docker's embedded resolver
/// is `127.0.0.11:53` rewritten by a NAT rule in the output hook to a
/// random port before this filter sees it.
#[must_use]
pub fn script(harness_uid: u32, tool_uid: u32) -> String {
    let [a, b] = uids(harness_uid, tool_uid);
    let [dns, dot] = DNS_PORTS;
    format!(
        "table inet {TABLE}
delete table inet {TABLE}
table inet {TABLE} {{
  chain output {{
    type filter hook output priority filter; policy accept;
    ct state established,related accept
    meta skuid {{ {a}, {b} }} jump principals
  }}
  chain principals {{
    oifname \"lo\" tcp dport {V01_TCP_PORT} reject with tcp reset
    oifname \"lo\" meta skuid {tool_uid} tcp dport {LISA_WEB_PORT} reject with tcp reset
    oifname \"lo\" meta skuid {tool_uid} meta l4proto {{ tcp, udp }} ct original proto-dst {{ {dns}, {dot} }} reject with icmpx admin-prohibited
    oifname \"lo\" meta skuid {tool_uid} ip daddr {DOCKER_RESOLVER} reject with icmpx admin-prohibited
    oifname \"lo\" accept
    meta l4proto tcp reject with tcp reset
    reject with icmpx admin-prohibited
  }}
}}
"
    )
}

fn eq(left: &Value, right: &Value) -> Value {
    json!({"match": {"op": "==", "left": left, "right": right}})
}

/// The chains and rules `nft -j list table inet andromeda` must show, in
/// order, without handles (libnftables-json(5), checked against nft 1.1).
#[must_use]
pub fn expected(harness_uid: u32, tool_uid: u32) -> Vec<Value> {
    let [a, b] = uids(harness_uid, tool_uid);
    let oif_lo = eq(&json!({"meta": {"key": "oifname"}}), &json!("lo"));
    let dport = |port: u16| {
        eq(
            &json!({"payload": {"protocol": "tcp", "field": "dport"}}),
            &json!(port),
        )
    };
    let reset = json!({"reject": {"type": "tcp reset"}});
    let prohibited = json!({"reject": {"type": "icmpx", "expr": "admin-prohibited"}});
    let tool = eq(&json!({"meta": {"key": "skuid"}}), &json!(tool_uid));
    let rule = |chain: &str, expr: Vec<Value>| json!({"rule": {"family": "inet", "table": TABLE, "chain": chain, "expr": expr}});
    vec![
        json!({"table": {"family": "inet", "name": TABLE}}),
        json!({"chain": {"family": "inet", "table": TABLE, "name": "output",
                         "type": "filter", "hook": "output", "prio": 0, "policy": "accept"}}),
        json!({"chain": {"family": "inet", "table": TABLE, "name": "principals"}}),
        rule(
            "output",
            vec![
                json!({"match": {"op": "in", "left": {"ct": {"key": "state"}},
                                 "right": ["established", "related"]}}),
                json!({"accept": null}),
            ],
        ),
        rule(
            "output",
            vec![
                eq(&json!({"meta": {"key": "skuid"}}), &json!({"set": [a, b]})),
                json!({"jump": {"target": "principals"}}),
            ],
        ),
        rule(
            "principals",
            vec![oif_lo.clone(), dport(V01_TCP_PORT), reset.clone()],
        ),
        rule(
            "principals",
            vec![
                oif_lo.clone(),
                tool.clone(),
                dport(LISA_WEB_PORT),
                reset.clone(),
            ],
        ),
        rule(
            "principals",
            vec![
                oif_lo.clone(),
                tool.clone(),
                eq(
                    &json!({"meta": {"key": "l4proto"}}),
                    &json!({"set": ["tcp", "udp"]}),
                ),
                eq(
                    &json!({"ct": {"key": "proto-dst", "dir": "original"}}),
                    &json!({"set": DNS_PORTS}),
                ),
                prohibited.clone(),
            ],
        ),
        rule(
            "principals",
            vec![
                oif_lo.clone(),
                tool,
                eq(
                    &json!({"payload": {"protocol": "ip", "field": "daddr"}}),
                    &json!(DOCKER_RESOLVER),
                ),
                prohibited.clone(),
            ],
        ),
        rule("principals", vec![oif_lo, json!({"accept": null})]),
        rule(
            "principals",
            vec![
                eq(&json!({"meta": {"key": "l4proto"}}), &json!("tcp")),
                reset,
            ],
        ),
        rule("principals", vec![prohibited]),
    ]
}

/// Drop what the kernel assigns (`handle`) and the listing's `metainfo`.
fn normalized(listing: &str) -> Result<Vec<Value>, String> {
    let parsed: Value = serde_json::from_str(listing).map_err(|e| format!("nft -j: {e}"))?;
    let items = parsed["nftables"]
        .as_array()
        .ok_or("nft -j: no nftables array")?;
    Ok(items
        .iter()
        .filter(|item| item.get("metainfo").is_none())
        .map(|item| {
            let mut item = item.clone();
            if let Some(object) = item.as_object_mut() {
                for inner in object.values_mut() {
                    if let Some(fields) = inner.as_object_mut() {
                        fields.remove("handle");
                    }
                }
            }
            item
        })
        .collect())
}

/// Compare a JSON listing of the table with what was loaded, item by item.
///
/// # Errors
/// The first difference.
pub fn verify(listing: &str, harness_uid: u32, tool_uid: u32) -> Result<(), String> {
    let have = normalized(listing)?;
    let want = expected(harness_uid, tool_uid);
    if have.len() != want.len() {
        return Err(format!(
            "table has {} items, expected {}",
            have.len(),
            want.len()
        ));
    }
    match have.iter().zip(&want).position(|(h, w)| h != w) {
        None => Ok(()),
        Some(i) => Err(format!(
            "item {i} differs: {} (expected {})",
            have[i], want[i]
        )),
    }
}

fn nft(args: &[&str], stdin: Option<&str>) -> Result<String, String> {
    let mut child = Command::new(NFT)
        .args(args)
        .env_clear()
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{NFT}: {e}"))?;
    if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
        pipe.write_all(text.as_bytes())
            .map_err(|e| format!("{NFT}: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("{NFT}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{NFT} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    String::from_utf8(out.stdout).map_err(|e| format!("{NFT}: {e}"))
}

/// Startup step 5: load the table in one transaction, read it back and
/// compare. Returns when it was verified.
///
/// # Errors
/// `nft` is missing or failed, or the table read back differs.
pub fn install(harness_uid: u32, tool_uid: u32) -> Result<DateTime<Utc>, String> {
    nft(&["-f", "-"], Some(&script(harness_uid, tool_uid)))?;
    let listing = nft(&["-j", "list", "table", "inet", TABLE], None)?;
    verify(&listing, harness_uid, tool_uid)?;
    Ok(Utc::now())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `nft -j list table inet andromeda` from nftables 1.1.3 (Debian
    /// trixie) after loading `script(951, 1000)`.
    const LISTING: &str = r#"{"nftables": [{"metainfo": {"version": "1.1.3", "release_name": "Commodore Bullmoose #4", "json_schema_version": 1}}, {"table": {"family": "inet", "name": "andromeda", "handle": 2}}, {"chain": {"family": "inet", "table": "andromeda", "name": "output", "handle": 1, "type": "filter", "hook": "output", "prio": 0, "policy": "accept"}}, {"chain": {"family": "inet", "table": "andromeda", "name": "principals", "handle": 2}}, {"rule": {"family": "inet", "table": "andromeda", "chain": "output", "handle": 3, "expr": [{"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": ["established", "related"]}}, {"accept": null}]}}, {"rule": {"family": "inet", "table": "andromeda", "chain": "output", "handle": 5, "expr": [{"match": {"op": "==", "left": {"meta": {"key": "skuid"}}, "right": {"set": [951, 1000]}}}, {"jump": {"target": "principals"}}]}}, {"rule": {"family": "inet", "table": "andromeda", "chain": "principals", "handle": 6, "expr": [{"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "lo"}}, {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 7777}}, {"reject": {"type": "tcp reset"}}]}}, {"rule": {"family": "inet", "table": "andromeda", "chain": "principals", "handle": 7, "expr": [{"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "lo"}}, {"match": {"op": "==", "left": {"meta": {"key": "skuid"}}, "right": 1000}}, {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 5757}}, {"reject": {"type": "tcp reset"}}]}}, {"rule": {"family": "inet", "table": "andromeda", "chain": "principals", "handle": 10, "expr": [{"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "lo"}}, {"match": {"op": "==", "left": {"meta": {"key": "skuid"}}, "right": 1000}}, {"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": {"set": ["tcp", "udp"]}}}, {"match": {"op": "==", "left": {"ct": {"key": "proto-dst", "dir": "original"}}, "right": {"set": [53, 853]}}}, {"reject": {"type": "icmpx", "expr": "admin-prohibited"}}]}}, {"rule": {"family": "inet", "table": "andromeda", "chain": "principals", "handle": 11, "expr": [{"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "lo"}}, {"match": {"op": "==", "left": {"meta": {"key": "skuid"}}, "right": 1000}}, {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "127.0.0.11"}}, {"reject": {"type": "icmpx", "expr": "admin-prohibited"}}]}}, {"rule": {"family": "inet", "table": "andromeda", "chain": "principals", "handle": 12, "expr": [{"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "lo"}}, {"accept": null}]}}, {"rule": {"family": "inet", "table": "andromeda", "chain": "principals", "handle": 13, "expr": [{"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": "tcp"}}, {"reject": {"type": "tcp reset"}}]}}, {"rule": {"family": "inet", "table": "andromeda", "chain": "principals", "handle": 14, "expr": [{"reject": {"type": "icmpx", "expr": "admin-prohibited"}}]}}]}"#;

    #[test]
    fn the_script_names_the_resolved_accounts() {
        // Harness 1000, tool 951: the set is sorted, LISA's web UI is
        // closed to the tool account only.
        let text = script(1000, 951);
        assert!(text.contains("meta skuid { 951, 1000 } jump principals"));
        assert!(text.contains("meta skuid 951 tcp dport 5757 reject"));
        assert!(text.contains(
            "meta skuid 951 meta l4proto { tcp, udp } ct original proto-dst { 53, 853 } reject"
        ));
        assert!(text.starts_with("table inet andromeda\ndelete table inet andromeda\n"));
    }

    #[test]
    fn the_read_back_listing_must_match_rule_for_rule() {
        verify(LISTING, 951, 1000).unwrap();
        // Another tool account, a missing rule, a changed port, an extra
        // rule: each is refused.
        assert!(verify(LISTING, 951, 1001).is_err());
        let dropped = LISTING.replace(
            r#", {"rule": {"family": "inet", "table": "andromeda", "chain": "principals", "handle": 13, "expr": [{"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": "tcp"}}, {"reject": {"type": "tcp reset"}}]}}"#,
            "",
        );
        assert_ne!(dropped, LISTING);
        assert!(verify(&dropped, 951, 1000).is_err());
        // The DNS rule must match the original port: a rule on the packet's
        // port misses a resolver behind NAT (Docker's 127.0.0.11).
        let packet_port = LISTING.replace(
            r#"{"ct": {"key": "proto-dst", "dir": "original"}}"#,
            r#"{"payload": {"protocol": "th", "field": "dport"}}"#,
        );
        assert_ne!(packet_port, LISTING);
        assert!(verify(&packet_port, 951, 1000).is_err());
        let harness_dns = LISTING.replace(
            r#"{"meta": {"key": "skuid"}}, "right": 1000}}, {"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}"#,
            r#"{"meta": {"key": "skuid"}}, "right": 951}}, {"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}"#,
        );
        assert_ne!(harness_dns, LISTING);
        assert!(verify(&harness_dns, 951, 1000).is_err());
        let moved = LISTING.replace("\"right\": 5757", "\"right\": 5758");
        assert!(verify(&moved, 951, 1000).is_err());
        let extra = format!(
            "{}{}",
            LISTING.strip_suffix("]}").unwrap(),
            r#", {"rule": {"family": "inet", "table": "andromeda", "chain": "principals", "handle": 11, "expr": [{"accept": null}]}}]}"#
        );
        assert!(serde_json::from_str::<Value>(&extra).is_ok());
        assert!(verify(&extra, 951, 1000).is_err());
        assert!(verify(r#"{"nftables": []}"#, 951, 1000).is_err());
        assert!(verify("not json", 951, 1000).is_err());
    }
}
