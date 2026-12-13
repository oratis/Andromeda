//! `andromeda completions bash|zsh|fish` (T10 §4.6.11, T10-19): the shell
//! completion script on stdout, generated from the command definitions by
//! `clap_complete`. Subcommands and flags only, no dynamic completion of
//! IDs; the hidden entry points (`gate`, `lisa-shim`, `mcp`, the removed
//! v0.1 commands) are left out, as `--help` leaves them out. The image
//! build installs one per shell (T12, `stage-andromeda.sh`).

use crate::failure::CliError;
use crate::output::Output;

/// The shells T10 §4.6.11 names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum Shell {
    Bash,
    Zsh,
    Fish,
}

impl From<Shell> for clap_complete::Shell {
    fn from(shell: Shell) -> Self {
        match shell {
            Shell::Bash => Self::Bash,
            Shell::Zsh => Self::Zsh,
            Shell::Fish => Self::Fish,
        }
    }
}

/// Writes `shell`'s script for `command` (the whole CLI) on stdout.
pub(crate) fn run(command: &clap::Command, shell: Shell) -> Result<(), CliError> {
    let mut script = Vec::new();
    clap_complete::generate(
        clap_complete::Shell::from(shell),
        &mut shown(command),
        "andromeda",
        &mut script,
    );
    Output::raw(&script)
}

/// `command` as people use it, at every level: its hidden subcommands and
/// arguments left out, which `clap_complete` would otherwise offer in all
/// three shells.
fn shown(command: &clap::Command) -> clap::Command {
    let mut shown = clap::Command::new(command.get_name().to_owned())
        .args(
            command
                .get_arguments()
                .filter(|argument| !argument.is_hide_set())
                .cloned(),
        )
        .subcommands(
            command
                .get_subcommands()
                .filter(|subcommand| !subcommand.is_hide_set())
                .map(shown),
        );
    if let Some(about) = command.get_about() {
        shown = shown.about(about.clone());
    }
    if let Some(version) = command.get_version() {
        shown = shown.version(version.to_owned());
    }
    shown
}
