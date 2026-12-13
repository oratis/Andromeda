//! `andromeda completions bash|zsh|fish` (T10 §4.6.11, T10-19): a script
//! each shell loads, with the subcommands and flags, without the hidden
//! entry points.

use std::process::Command;

fn completions(shell: &str) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_andromeda"))
        .args(["completions", shell])
        .output()
        .unwrap()
}

#[test]
fn each_shell_gets_its_script() {
    for (shell, marker) in [
        ("bash", "complete -F _andromeda"),
        ("zsh", "#compdef andromeda"),
        ("fish", "complete -c andromeda"),
    ] {
        let output = completions(shell);
        assert_eq!(output.status.code(), Some(0), "{shell}");
        let script = String::from_utf8(output.stdout).unwrap();
        assert!(script.contains(marker), "{shell}: {marker}");
        for visible in ["doctor", "keys", "services", "completions"] {
            assert!(script.contains(visible), "{shell}: {visible}");
        }
        // fish names a long flag `-l socket`.
        for flag in ["socket", "json"] {
            let written = if shell == "fish" {
                format!("-l {flag}")
            } else {
                format!("--{flag}")
            };
            assert!(script.contains(&written), "{shell}: {written}");
        }
        // The hidden entry points are LISA's and the hooks', not people's.
        for hidden in ["lisa-shim", "gate"] {
            assert!(
                !script
                    .split(|c: char| !(c.is_alphanumeric() || c == '-' || c == '_'))
                    .any(|word| word == hidden),
                "{shell}: {hidden}"
            );
        }
    }
}

/// Only the shells T10 names; anything else is a usage error (exit 2).
#[test]
fn other_shells_are_refused() {
    let output = completions("powershell");
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(String::from_utf8_lossy(&output.stdout), "");
}
