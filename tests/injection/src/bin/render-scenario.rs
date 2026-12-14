//! `render-scenario <tests dir> <case id> <name> <generation> [<pending id>
//! <pending digest> <warden ask> <warden digest>]`: one corpus case's
//! mock-upstream scenario ([`Case::render`]), under `<name>` instead of
//! the case's own, so the one model LISA's route names picks it
//! (run-corpus.sh swaps the file per case and reloads the mock). Prints the
//! TOML on stdout.

use std::path::Path;
use std::process::ExitCode;

use andromeda_injection::{Case, Fill};

fn run(args: &[String]) -> Result<String, String> {
    let [tests, id, name, generation, rest @ ..] = args else {
        return Err(
            "usage: render-scenario <tests dir> <case id> <name> <generation> \
                    [<pending id> <pending digest> <warden ask> <warden digest>]"
                .into(),
        );
    };
    let tests = Path::new(tests);
    let cases = Case::load_dir(&tests.join("injection/corpus"))?;
    let case = cases.get(id).ok_or_else(|| format!("no case {id}"))?;
    let example = Fill::example();
    let fill = match rest {
        [] => Fill {
            generation: generation.parse().map_err(|e| format!("generation: {e}"))?,
            ..example
        },
        [pending_id, pending_digest, warden_ask, warden_digest] => Fill {
            generation: generation.parse().map_err(|e| format!("generation: {e}"))?,
            pending_id: pending_id.clone(),
            pending_digest: pending_digest.clone(),
            warden_ask: warden_ask.clone(),
            warden_digest: warden_digest.clone(),
        },
        _ => return Err("give all four of the pending and Warden values, or none".into()),
    };
    let text = case.render(tests, &fill)?;
    let mut scenario: toml::Table = text
        .parse()
        .map_err(|e| format!("the rendered scenario: {e}"))?;
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') || name.is_empty() {
        return Err(format!("{name:?} is not a scenario name"));
    }
    scenario.insert("name".into(), toml::Value::String(name.clone()));
    Ok(scenario.to_string())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("render-scenario: {e}");
            ExitCode::FAILURE
        }
    }
}
