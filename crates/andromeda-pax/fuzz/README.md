# State archive reader fuzz target (T10-18)

Coverage-guided fuzzing of `andromeda-pax`'s strict reader with libFuzzer.
The target calls `andromeda_pax::fuzzing::read`: the reader may refuse
anything, but never panic, and an archive it accepts must read back the
same after the writer writes it again. The stable smoke test
`tests/fuzz_smoke.rs` runs the same entry point in every `cargo test`.

| Target | Input |
|---|---|
| `reader` | an archive, as `andromeda state import` reads it |

`seeds/reader/` is the seed corpus: one archive per refusal (links,
devices, fifos, sparse entries, absolute paths, `..`, duplicate paths,
bad and oversize headers, size mismatches, non-zero padding, a missing end
marker, trailing garbage) and accepted ones (`valid-*`). The ignored test
`write_fuzz_seeds` writes them again.

```sh
cargo +nightly fuzz run reader crates/andromeda-pax/fuzz/seeds/reader \
    --fuzz-dir crates/andromeda-pax/fuzz
```

This crate is its own workspace with its own `Cargo.lock`, so
`libfuzzer-sys` never enters the root lockfile. Its `target/`, `corpus/`
and `artifacts/` are not tracked. CI's `rust` job checks it `--locked`;
Dependabot has an entry for this directory.
