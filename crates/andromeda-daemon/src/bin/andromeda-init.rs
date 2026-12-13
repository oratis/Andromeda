//! `andromeda-init`: PID 1 of the container form (T04 §4.11).

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    andromeda_daemon::init::main(&args)
}
