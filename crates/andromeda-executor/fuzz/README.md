# Executor fuzz targets (T06-19)

Coverage-guided fuzzing of the executor's parsers with libFuzzer. Each
target calls one entry point of `andromeda_executor::fuzzing`; the stable
smoke test `tests/fuzz_smoke.rs` runs the same entry points in every
`cargo test`. What each target checks is listed in T06 §6
(`docs/v0.2/dev/T06-executor.md`).

| Target | Input |
|---|---|
| `frames` | a byte stream on `spawner.sock`, both directions |
| `messages` | a control payload (`ClientMessage`, `HelperMessage`) |
| `specs` | a launcher spec file (`SpawnSpec`, `AptSpec`) |
| `proxy_head` | an egress proxy request head |
| `preflight` | a `dpkg-deb --contents` listing |
| `accounts` | before and after account files, NUL-separated |
| `selfcheck_args` | `selfcheck` arguments, NUL-separated |

This crate is its own workspace with its own `Cargo.lock`, so
`libfuzzer-sys` never enters the root lockfile. Its `target/`, `corpus/`
and `artifacts/` are not tracked.

The lockfile is kept in step by CI and Dependabot:
- CI's `rust` job runs `cargo check --locked` on this crate. When the
  executor's dependencies change, refresh it with `cargo update
  --workspace` here and commit it with the change.
- Dependabot has an entry for this directory.

`cargo deny` covers the root workspace only. This crate is a development
tool that is never shipped, and libFuzzer's NCSA licence is outside the
root allowlist.

## Seed the corpus

From the repository root:

```sh
cargo run -p andromeda-executor --example fuzz_seeds -- \
  crates/andromeda-executor/fuzz/corpus \
  frames messages specs proxy_head preflight accounts selfcheck_args
```

## Run with cargo-fuzz (nightly)

```sh
cd crates/andromeda-executor/fuzz
cargo +nightly fuzz run proxy_head corpus/proxy_head -- -max_total_time=600
```

## Run on stable

libFuzzer only needs the coverage instrumentation, which stable rustc
provides; AddressSanitizer is not needed for code without `unsafe`.

```sh
cd crates/andromeda-executor/fuzz
RUSTFLAGS="-Cpasses=sancov-module \
  -Cllvm-args=-sanitizer-coverage-level=4 \
  -Cllvm-args=-sanitizer-coverage-inline-8bit-counters \
  -Cllvm-args=-sanitizer-coverage-pc-table \
  -Cllvm-args=-sanitizer-coverage-trace-compares \
  --cfg fuzzing -Cdebug-assertions -Coverflow-checks" \
  cargo build --release --locked --target "$(rustc -vV | sed -n 's/^host: //p')" --bins
mkdir -p artifacts
./target/*/release/proxy_head -max_total_time=600 -timeout=10 \
  -artifact_prefix=artifacts/ corpus/proxy_head
```

`--target` keeps the instrumentation out of build scripts and proc macros.
A crash is written to `artifacts/`; replay it by passing the file to the
target binary, minimize it with `-minimize_crash=1`, and add it to `FOUND`
in `tests/fuzz_smoke.rs` with the fix.
