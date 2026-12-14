//! The reader's fuzz target on stable, in every `cargo test` (T10-18): each
//! seed of `fuzz/seeds/reader/` is accepted (`valid-*`) or refused as its
//! name says, then a seeded xorshift generator mutates the seeds byte by
//! byte (flips, overwrites, truncations, insertions) and every input goes
//! through `andromeda_pax::fuzzing::read`, which may not panic: an archive
//! the reader accepts must also round-trip through the writer.
//!
//! `ANDROMEDA_FUZZ_ITERATIONS` and `ANDROMEDA_FUZZ_SEED` run it longer or
//! elsewhere; a failure prints the seed and iteration. The coverage-guided
//! target is in `fuzz/`.

use std::path::Path;

use andromeda_pax::fuzzing;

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

    fn below(&mut self, n: usize) -> usize {
        let n = u64::try_from(n.max(1)).unwrap_or(u64::MAX);
        usize::try_from(self.next() % n).unwrap_or(0)
    }
}

fn seeds() -> Vec<(String, Vec<u8>)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/reader");
    let mut seeds: Vec<(String, Vec<u8>)> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| {
            let path = e.unwrap().path();
            (
                path.file_stem().unwrap().to_string_lossy().into_owned(),
                std::fs::read(&path).unwrap(),
            )
        })
        .collect();
    seeds.sort();
    assert!(seeds.len() >= 20, "the seeds are missing");
    seeds
}

#[test]
fn every_seed_is_accepted_or_refused_as_named() {
    for (name, bytes) in seeds() {
        let accepted = fuzzing::entries(&bytes).is_some();
        assert_eq!(accepted, name.starts_with("valid-"), "{name}");
        fuzzing::read(&bytes);
    }
}

#[test]
fn mutated_seeds_never_panic() {
    let iterations = std::env::var("ANDROMEDA_FUZZ_ITERATIONS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(DEFAULT_ITERATIONS);
    let seed = std::env::var("ANDROMEDA_FUZZ_SEED")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(1, |d| {
                    u64::try_from(d.as_nanos() % u128::from(u64::MAX)).unwrap_or(1) | 1
                });
            eprintln!("ANDROMEDA_FUZZ_SEED={now}");
            now
        });
    let seeds = seeds();
    let mut rng = Rng(seed);
    let byte = |rng: &mut Rng| u8::try_from(rng.below(256)).unwrap_or(0);
    for i in 0..iterations {
        let (_, base) = &seeds[rng.below(seeds.len())];
        let mut data = base.clone();
        for _ in 0..=rng.below(4) {
            match rng.below(4) {
                0 if !data.is_empty() => {
                    let at = rng.below(data.len());
                    data[at] ^= 1 << rng.below(8);
                }
                1 if !data.is_empty() => {
                    let at = rng.below(data.len());
                    data[at] = byte(&mut rng);
                }
                2 => data.truncate(rng.below(data.len() + 1)),
                _ => {
                    let at = rng.below(data.len() + 1);
                    let b = byte(&mut rng);
                    data.insert(at, b);
                }
            }
        }
        let result = std::panic::catch_unwind(|| fuzzing::read(&data));
        assert!(
            result.is_ok(),
            "panicked: ANDROMEDA_FUZZ_SEED={seed}, iteration {i}"
        );
    }
}
