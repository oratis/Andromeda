use std::process::Command;

fn assert_archived(command: &[&str]) {
    let output = Command::new(env!("CARGO_BIN_EXE_andromeda"))
        .args(command)
        .args(["--unknown-old-option", "old-value"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(output.stdout.len(), 0);
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        format!(
            "andromeda {} was archived with the v0.1 desktop line; see the legacy/desktop branch.\n",
            command.join(" ")
        )
    );
}

#[test]
fn hardware_commands_explain_the_archive() {
    for command in ["diagnose", "check", "keygen", "sign"] {
        assert_archived(&["hardware", command]);
    }
}

/// `hardware probe` has a successor (T10 §4.6.10): `doctor --probe`.
#[test]
fn hardware_probe_names_its_successor() {
    let output = Command::new(env!("CARGO_BIN_EXE_andromeda"))
        .args(["hardware", "probe", "--unknown-old-option"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(output.stdout.len(), 0);
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        "andromeda hardware probe was replaced by andromeda doctor --probe.\n"
    );
    let json = Command::new(env!("CARGO_BIN_EXE_andromeda"))
        .args(["--json", "hardware", "probe"])
        .output()
        .unwrap();
    assert_eq!(json.status.code(), Some(2));
    let error: serde_json::Value = serde_json::from_slice(&json.stderr).unwrap();
    assert_eq!(error["error"], "replaced", "{error}");
}

#[test]
fn migration_scan_explains_the_archive() {
    assert_archived(&["migration", "scan"]);
}
