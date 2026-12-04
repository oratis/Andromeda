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

#[test]
fn migration_scan_explains_the_archive() {
    assert_archived(&["migration", "scan"]);
}
