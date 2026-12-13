//! The test-port claim (`support/ports.rs`, #398's step 8 flake): a port
//! one test process holds is never handed to another while it lives, and
//! is free again once that process has ended.

#[path = "support/ports.rs"]
#[allow(dead_code)]
mod ports;

use std::collections::BTreeSet;
use std::io::{BufRead as _, BufReader, Write as _};
use std::process::{Command, Stdio};

/// Set in a child of these tests: how many ports it claims.
const CHILD: &str = "ANDROMEDA_TEST_PORTS_CHILD";
/// The port the parent holds, which no child may get.
const HELD: &str = "ANDROMEDA_TEST_PORTS_HELD";
/// Where every child starts its search, so that all of them contend for
/// the same ports at the same time.
const BASE: u16 = 27_000;
const CHILDREN: usize = 4;
const EACH: usize = 30;

/// Does nothing but as a child of `test_processes_never_share_a_port`:
/// claims `CHILD` ports searching from `BASE`, reports them and whether it
/// could lock the parent's port, and holds its claims until its stdin
/// closes.
#[test]
fn child_claims_ports_and_holds_them() {
    let Ok(n) = std::env::var(CHILD) else {
        return;
    };
    let n: usize = n.parse().unwrap();
    let claimed: Vec<String> = (0..n)
        .map(|_| ports::free_port_from(BASE).to_string())
        .collect();
    let held: u16 = std::env::var(HELD).unwrap().parse().unwrap();
    let mut out = std::io::stdout().lock();
    writeln!(out, "PORTS {}", claimed.join(" ")).unwrap();
    writeln!(out, "HELD {}", ports::port_lock(held).is_some()).unwrap();
    out.flush().unwrap();
    drop(out);
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
}

/// Four processes claim 30 ports each from the same starting point while
/// this one holds a port there: no two claims are the same port, none of
/// them is this process's, and this process can lock none of theirs while
/// they live. Once they have exited (their locks dropped by the kernel),
/// their ports can be claimed again.
#[test]
fn test_processes_never_share_a_port() {
    if std::env::var(CHILD).is_ok() {
        return;
    }
    let held = ports::free_port_from(BASE);
    let mut children: Vec<_> = (0..CHILDREN)
        .map(|_| {
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "child_claims_ports_and_holds_them",
                    "--nocapture",
                    "--test-threads",
                    "1",
                ])
                .env(CHILD, EACH.to_string())
                .env(HELD, held.to_string())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    let mut claimed: Vec<u16> = Vec::new();
    // Kept open until each child ends: its harness still prints after.
    let mut readers = Vec::new();
    for child in &mut children {
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let mut got_ports = false;
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap() > 0 {
            // libtest's "test ... " precedes the child's first line.
            if let Some((_, list)) = line.split_once("PORTS ") {
                claimed.extend(list.split_whitespace().map(|p| p.parse::<u16>().unwrap()));
                got_ports = true;
            } else if let Some((_, could)) = line.split_once("HELD ") {
                assert_eq!(
                    could.trim_end(),
                    "false",
                    "a child locked the parent's port {held}"
                );
                break;
            }
            line.clear();
        }
        assert!(got_ports, "a child reported no ports");
        readers.push(reader);
    }
    assert_eq!(claimed.len(), CHILDREN * EACH);
    let distinct: BTreeSet<u16> = claimed.iter().copied().collect();
    assert_eq!(
        distinct.len(),
        claimed.len(),
        "two processes got one port: {claimed:?}"
    );
    assert!(
        !distinct.contains(&held),
        "a child got the parent's port {held}"
    );
    for port in &claimed {
        assert!(
            ports::port_lock(*port).is_none(),
            "{port} is claimable while its holder lives"
        );
    }
    for (mut child, mut reader) in children.into_iter().zip(readers) {
        drop(child.stdin.take());
        std::io::copy(&mut reader, &mut std::io::sink()).unwrap();
        assert!(child.wait().unwrap().success());
    }
    for port in &claimed {
        assert!(
            ports::port_lock(*port).is_some(),
            "{port} is still claimed after its holder ended"
        );
    }
}
