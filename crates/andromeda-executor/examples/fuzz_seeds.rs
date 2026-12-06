//! Write the fuzz seeds as a cargo-fuzz corpus (T06-19): every seed into
//! `<dir>/<target>/` for each target named after `<dir>`, so each target
//! starts from valid inputs of every kind.
//!
//! `cargo run -p andromeda-executor --example fuzz_seeds -- fuzz/corpus frames messages`

use std::path::PathBuf;
use std::process::ExitCode;

use andromeda_executor::fuzzing;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(dir) = args.next().map(PathBuf::from) else {
        eprintln!("usage: fuzz_seeds <corpus dir> <target>...");
        return ExitCode::from(2);
    };
    let seeds = fuzzing::seeds();
    for target in args {
        let target = dir.join(target);
        if let Err(err) = std::fs::create_dir_all(&target) {
            eprintln!("{}: {err}", target.display());
            return ExitCode::FAILURE;
        }
        for (n, seed) in seeds.iter().enumerate() {
            let path = target.join(format!("seed-{n:03}"));
            if let Err(err) = std::fs::write(&path, seed) {
                eprintln!("{}: {err}", path.display());
                return ExitCode::FAILURE;
            }
        }
    }
    ExitCode::SUCCESS
}
