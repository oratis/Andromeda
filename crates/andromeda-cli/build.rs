//! Records the target triple for `andromeda version` (T10 §4.6.11).

fn main() {
    let target = std::env::var("TARGET").unwrap_or_else(|_| "unknown".to_owned());
    println!("cargo:rustc-env=ANDROMEDA_TARGET={target}");
    println!("cargo:rerun-if-env-changed=ANDROMEDA_BUILD_COMMIT");
}
