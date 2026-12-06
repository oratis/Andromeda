//! The fuzz targets on stable, in every `cargo test` (T06-19): a seeded
//! xorshift generator mutates the seeds (the golden files, specs, proxy
//! heads, listings, account files, selfcheck arguments) byte by byte and
//! as JSON, and builds random frame streams. Every input goes through
//! every entry point of `andromeda_executor::fuzzing`; none may panic.
//!
//! `ANDROMEDA_FUZZ_ITERATIONS` and `ANDROMEDA_FUZZ_SEED` run it longer or
//! elsewhere. Without a seed, each run takes a new one from the clock and
//! prints it, so CI explores new inputs (#199 review); a failure prints the
//! seed and iteration that reproduce it.
//! The coverage-guided targets are in `fuzz/` (T06 §6).

use andromeda_executor::fuzzing;
use andromeda_executor::proto::{Direction, Frame, MAX_FRAME_LEN};
use serde_json::{Map, Value};

const DEFAULT_ITERATIONS: u64 = 3000;

/// xorshift64* (Vigna): deterministic, no dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// Uniform enough in `0..n`; `n` is never 0.
    fn below(&mut self, n: usize) -> usize {
        let n = u64::try_from(n.max(1)).expect("usize fits u64");
        usize::try_from(self.next() % n).expect("below n")
    }

    fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }

    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }

    fn bytes(&mut self, max: usize) -> Vec<u8> {
        let len = self.below(max + 1);
        (0..len).map(|_| self.byte()).collect()
    }
}

const INTERESTING_BYTES: &[u8] = b"\0\x01\x05\x06\x7f\x80\xff\r\n \"\\:/.,{}[]-+=@%?#";
const INTERESTING_TEXT: &[&str] = &[
    "",
    "/",
    "..",
    "/../etc",
    "/etc/apt",
    "/proc/self/root",
    "./",
    "a\u{0}b",
    "\u{202e}x",
    "é",
    "-o",
    "--",
    "http://apt-x:y@127.0.0.1:0",
    "http://apt-x:y@[::1]:7780",
    "127.0.0.1",
    "\r\n",
    "root",
    "deny_all",
    "kill",
    "tool",
];
const INTERESTING_NUMBERS: &[&str] = &[
    "0",
    "-1",
    "1",
    "65535",
    "65536",
    "4294967295",
    "4294967296",
    "18446744073709551615",
    "-9223372036854775808",
    "1e300",
    "0.5",
];

/// One byte-level mutation.
fn mutate_bytes(rng: &mut Rng, data: &mut Vec<u8>, seeds: &[Vec<u8>]) {
    let len = data.len();
    match rng.below(9) {
        0 if len > 0 => {
            let at = rng.below(len);
            data[at] ^= 1 << rng.below(8);
        }
        1 if len > 0 => {
            let at = rng.below(len);
            data[at] = INTERESTING_BYTES[rng.below(INTERESTING_BYTES.len())];
        }
        2 => {
            let at = rng.below(len + 1);
            let insert = rng.bytes(8);
            data.splice(at..at, insert);
        }
        3 if len > 0 => {
            let at = rng.below(len);
            let end = (at + 1 + rng.below(16)).min(len);
            data.drain(at..end);
        }
        4 => data.truncate(rng.below(len + 1)),
        5 if len > 0 => {
            // Duplicate a slice in place: repeated frames, keys, lines.
            let at = rng.below(len);
            let end = (at + 1 + rng.below(64)).min(len);
            let copy = data[at..end].to_vec();
            data.splice(at..at, copy);
        }
        6 if !seeds.is_empty() => {
            // Splice in part of another seed.
            let other = &seeds[rng.below(seeds.len())];
            let from = rng.below(other.len() + 1);
            let end = (from + rng.below(256)).min(other.len());
            let at = rng.below(len + 1);
            data.splice(at..at, other[from..end].iter().copied());
        }
        7 if len >= 4 => {
            // Rewrite a big-endian length at some offset.
            let at = rng.below(len - 3);
            let value = match rng.below(4) {
                0 => 0,
                1 => MAX_FRAME_LEN,
                2 => MAX_FRAME_LEN + 1,
                _ => u32::try_from(rng.below(64)).expect("small"),
            };
            data[at..at + 4].copy_from_slice(&value.to_be_bytes());
        }
        _ => {
            let at = rng.below(len + 1);
            data.insert(at, INTERESTING_BYTES[rng.below(INTERESTING_BYTES.len())]);
        }
    }
}

/// One structural mutation of a JSON value: a leaf replaced by an
/// interesting value, a key removed or added, an array grown.
fn mutate_json(rng: &mut Rng, value: &mut Value) {
    match value {
        Value::Object(map) if !map.is_empty() && !rng.chance(4) => {
            let key = map
                .keys()
                .nth(rng.below(map.len()))
                .cloned()
                .expect("a key");
            match rng.below(8) {
                0 => {
                    map.remove(&key);
                }
                1 => {
                    map.insert(format!("{key}_x"), Value::Null);
                }
                _ => mutate_json(rng, map.get_mut(&key).expect("present")),
            }
        }
        Value::Array(items) if !items.is_empty() && !rng.chance(4) => {
            let at = rng.below(items.len());
            if rng.chance(4) {
                let copy = items[at].clone();
                items.push(copy);
            } else {
                mutate_json(rng, &mut items[at]);
            }
        }
        _ => *value = leaf(rng),
    }
}

fn leaf(rng: &mut Rng) -> Value {
    match rng.below(6) {
        0 => Value::Null,
        1 => Value::Bool(rng.chance(2)),
        2 => serde_json::from_str(INTERESTING_NUMBERS[rng.below(INTERESTING_NUMBERS.len())])
            .expect("a number"),
        3 => Value::String("x".repeat(rng.below(5000))),
        4 => Value::Array(Vec::new()),
        _ if rng.chance(8) => Value::Object(Map::new()),
        _ => Value::String(INTERESTING_TEXT[rng.below(INTERESTING_TEXT.len())].to_owned()),
    }
}

/// A random stream of frames, mostly well-formed, some broken.
fn random_frames(rng: &mut Rng) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..=rng.below(6) {
        let frame = match rng.below(6) {
            0 => Frame::Control(String::from_utf8_lossy(&rng.bytes(64)).into_owned()),
            1 => Frame::Stdout(rng.bytes(64)),
            2 => Frame::Stderr(rng.bytes(64)),
            3 => Frame::Stdin(rng.bytes(64)),
            4 => Frame::Pty(rng.bytes(64)),
            _ => Frame::StdinClose,
        };
        let direction = if rng.chance(2) {
            Direction::ToHelper
        } else {
            Direction::ToClient
        };
        if let Ok(bytes) = frame.encode(direction) {
            out.extend_from_slice(&bytes);
        } else {
            // The wrong direction: hand-made, so the reader must refuse it.
            let payload = rng.bytes(8);
            let len = u32::try_from(payload.len() + 1).expect("small");
            out.extend_from_slice(&len.to_be_bytes());
            out.push(1 + rng.byte() % 6);
            out.extend_from_slice(&payload);
        }
    }
    if rng.chance(3) {
        mutate_bytes(rng, &mut out, &[]);
    }
    out
}

fn input(rng: &mut Rng, seeds: &[Vec<u8>]) -> Vec<u8> {
    if rng.chance(5) {
        return random_frames(rng);
    }
    let seed = &seeds[rng.below(seeds.len())];
    if rng.chance(2)
        && let Ok(mut value) = serde_json::from_slice::<Value>(seed)
    {
        for _ in 0..=rng.below(3) {
            mutate_json(rng, &mut value);
        }
        return value.to_string().into_bytes();
    }
    let mut data = seed.clone();
    for _ in 0..=rng.below(4) {
        mutate_bytes(rng, &mut data, seeds);
    }
    data
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// A fuzz target: one entry point of `fuzzing`.
type Target = fn(&[u8]);

/// What cargo-fuzz found, minimized, with the target that found it.
const FOUND: &[(Target, &[u8])] = &[
    // A form feed in the authority: the host reached the policy and the
    // resolver with it, and the forwarded `Host` header carried it.
    (
        fuzzing::proxy_head,
        b"GET http://debian\x0c/e HTTP/1.1\r\nHost: deb.debian.org\r\n\r\n",
    ),
];

#[test]
fn every_found_crash_stays_fixed() {
    for (target, data) in FOUND {
        target(data);
        fuzzing::all(data);
    }
}

/// A new golden file or frame type becomes a seed (#199 follow-up: the
/// terminal's `0x06` frame and `resize` came after the seeds).
#[test]
fn every_golden_file_and_frame_type_is_a_seed() {
    let seeds = fuzzing::seeds();
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
    let mut files: Vec<String> = std::fs::read_dir(&dir)
        .expect("tests/golden")
        .map(|entry| {
            entry
                .expect("a directory entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    files.sort();
    assert_eq!(
        files,
        fuzzing::golden_names(),
        "every golden file is a seed"
    );
    for name in &files {
        let text = std::fs::read(dir.join(name)).expect("a golden file");
        assert!(seeds.contains(&text), "{name} is not a seed");
    }
    // Seeds that are one encoded frame: length, type, payload.
    let types: std::collections::BTreeSet<u8> = seeds
        .iter()
        .filter(|seed| {
            seed.len() > 4
                && u32::from_be_bytes([seed[0], seed[1], seed[2], seed[3]]) as usize
                    == seed.len() - 4
        })
        .map(|seed| seed[4])
        .collect();
    assert_eq!(
        types.into_iter().collect::<Vec<_>>(),
        [1, 2, 3, 4, 5, 6],
        "every frame type"
    );
    // And the frames entry point reads each of them, the terminal's `0x06`
    // in the terminal mode (#271 review: pipe-mode readers refused it at
    // the header, so the terminal mode's readers had no coverage).
    let read: std::collections::BTreeSet<u8> = seeds
        .iter()
        .flat_map(|seed| fuzzing::frames_read(seed))
        .collect();
    assert_eq!(
        read.into_iter().collect::<Vec<_>>(),
        [1, 2, 3, 4, 5, 6],
        "every frame type read"
    );
}

/// The entry point each golden file seeds, by name; a new golden file
/// needs a line here (#271 review: `hangup.json` and
/// `kernel_daemon_spec.json` came after the seeds). `exec_wire.ndjson` is
/// the `ExecService`'s wire, which no entry point reads yet.
const READ_BY: [(&str, &[&str]); 15] = [
    ("apt.json", &["messages"]),
    ("apt_done.json", &["messages"]),
    ("apt_phase.json", &["messages"]),
    ("exec_wire.ndjson", &[]),
    ("exit.json", &["messages"]),
    ("hangup.json", &["messages"]),
    ("hello.json", &["messages"]),
    ("hello_ok.json", &["messages"]),
    ("kernel_daemon_spec.json", &["specs"]),
    ("kill_all_ok.json", &["messages"]),
    ("pty_written.json", &["messages"]),
    ("resize.json", &["messages"]),
    ("spawn.json", &["messages"]),
    ("spawn_pty.json", &["messages"]),
    ("started.json", &["messages"]),
];

#[test]
fn every_golden_file_reaches_the_entry_point_it_seeds() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
    assert_eq!(
        READ_BY.iter().map(|(name, _)| *name).collect::<Vec<_>>(),
        fuzzing::golden_names(),
        "every golden file has an entry point"
    );
    for (name, entry_points) in READ_BY {
        let text = std::fs::read(dir.join(name)).expect("a golden file");
        assert_eq!(
            fuzzing::read_by(&text).into_iter().collect::<Vec<_>>(),
            entry_points,
            "{name}"
        );
    }
}

/// Every message type of the protocol, both ways, has a seed that decodes
/// to it (#271 NOTE: `list`, `attach`, `signal`, `unblock` and `ping`,
/// among others, had none).
#[test]
fn every_message_type_is_a_seed() {
    assert_eq!(
        fuzzing::unseeded_message_types(),
        Vec::<&str>::new(),
        "message types without a seed"
    );
}

#[test]
fn every_seed_passes_every_entry_point() {
    for seed in fuzzing::seeds() {
        fuzzing::all(&seed);
    }
}

/// A new seed each run, from the clock.
fn clock_seed() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0x00a1_d70e_da19, |d| {
            d.as_secs() ^ u64::from(d.subsec_nanos()) << 32
        })
}

#[test]
fn mutated_inputs_never_panic() {
    let iterations = env_u64("ANDROMEDA_FUZZ_ITERATIONS", DEFAULT_ITERATIONS);
    let start = env_u64("ANDROMEDA_FUZZ_SEED", clock_seed());
    eprintln!("ANDROMEDA_FUZZ_SEED={start}");
    let seeds = fuzzing::seeds();
    for i in 0..iterations {
        // One generator per iteration: any failure replays alone.
        let mut rng = Rng((start ^ i.wrapping_mul(0x9e37_79b9_7f4a_7c15)) | 1);
        let data = input(&mut rng, &seeds);
        let outcome = std::panic::catch_unwind(|| fuzzing::all(&data));
        assert!(
            outcome.is_ok(),
            "ANDROMEDA_FUZZ_SEED={start} iteration {i} panicked on {:?}",
            String::from_utf8_lossy(&data)
        );
    }
}
