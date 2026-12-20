//! `andromeda completions bash|zsh|fish` (T10 §4.6.11, T10-19): the shell
//! completion script on stdout, generated from the command definitions by
//! `clap_complete`. Subcommands and flags only, no dynamic completion of
//! IDs. The hidden subcommands, at every level (`gate`, `lisa-shim`, the
//! archived v0.1 ones), are left out, as `--help` leaves them out; `mcp`
//! is documented and stays. The image build installs one script per shell (T12,
//! `stage-andromeda.sh`). The script is not JSON: `--json` changes nothing.

use clap_complete::aot::{Bash, Fish, Generator, Zsh};

use crate::failure::CliError;
use crate::output::Output;

/// The shells T10 §4.6.11 names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum Shell {
    Bash,
    Zsh,
    Fish,
}

/// Writes `shell`'s script for `command` (the whole CLI) on stdout. Only
/// these three generators are linked in (not Elvish or PowerShell).
pub(crate) fn run(command: &clap::Command, shell: Shell) -> Result<(), CliError> {
    let mut script = Vec::new();
    let mut shown = shown(command);
    match shell {
        Shell::Bash => write(Bash, &mut shown, &mut script),
        Shell::Zsh => write(Zsh, &mut shown, &mut script),
        Shell::Fish => write(Fish, &mut shown, &mut script),
    }
    Output::raw(&script)
}

fn write(generator: impl Generator, command: &mut clap::Command, script: &mut Vec<u8>) {
    clap_complete::aot::generate(generator, command, "andromeda", script);
}

/// `command` without its hidden subcommands, at every level, which
/// `clap_complete` would offer in all three shells (`gate`, `lisa-shim`,
/// the archived `migration` and `hardware`, whose report is now
/// `doctor --probe`).
/// Everything else is kept as it is: every argument (hidden ones too, so no
/// conflict or group refers to one that is gone; the generators leave
/// hidden arguments out themselves), the groups, the aliases, and the
/// settings that shape completion. `help` is generated afresh from what is
/// left when the command is built.
fn shown(command: &clap::Command) -> clap::Command {
    let visible: Vec<String> = command.get_visible_aliases().map(str::to_owned).collect();
    let hidden: Vec<String> = command
        .get_all_aliases()
        .filter(|alias| !visible.iter().any(|shown| shown == alias))
        .map(str::to_owned)
        .collect();
    let mut shown = clap::Command::new(command.get_name().to_owned())
        .args(command.get_arguments().cloned())
        .groups(command.get_groups().cloned())
        .subcommands(
            command
                .get_subcommands()
                .filter(|subcommand| !subcommand.is_hide_set())
                .map(shown),
        )
        .visible_aliases(visible)
        .aliases(hidden)
        .disable_help_subcommand(command.is_disable_help_subcommand_set())
        .disable_help_flag(command.is_disable_help_flag_set())
        .disable_version_flag(command.is_disable_version_flag_set())
        .subcommand_required(command.is_subcommand_required_set())
        .propagate_version(command.is_propagate_version_set());
    if let Some(about) = command.get_about() {
        shown = shown.about(about.clone());
    }
    if let Some(version) = command.get_version() {
        shown = shown.version(version.to_owned());
    }
    shown
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use clap::CommandFactory as _;

    use super::shown;

    /// Every subcommand path, every argument and alias under it, and the
    /// hidden subcommands, at every level.
    #[derive(Default)]
    struct Tree {
        commands: BTreeSet<String>,
        hidden: BTreeSet<String>,
        arguments: BTreeSet<String>,
        aliases: BTreeSet<String>,
        groups: BTreeSet<String>,
    }

    fn walk(command: &clap::Command, path: &str, tree: &mut Tree) {
        for argument in command.get_arguments() {
            tree.arguments
                .insert(format!("{path} {}", argument.get_id()));
        }
        for group in command.get_groups() {
            tree.groups.insert(format!("{path} {}", group.get_id()));
        }
        for subcommand in command.get_subcommands() {
            let at = format!("{path} {}", subcommand.get_name());
            if subcommand.is_hide_set() {
                tree.hidden.insert(at);
                continue;
            }
            tree.commands.insert(at.clone());
            for alias in subcommand.get_all_aliases() {
                tree.aliases.insert(format!("{at} = {alias}"));
            }
            walk(subcommand, &at, tree);
        }
    }

    /// What completion offers is what `--help` shows: no hidden subcommand
    /// at any level, and every visible command, argument, alias and group
    /// kept (#359 review).
    #[test]
    fn people_complete_what_help_shows() {
        // As `run` does: from the command as declared, built afterwards.
        let mut kept = shown(&crate::Cli::command());
        kept.build();
        let mut full = crate::Cli::command();
        full.build();
        let (mut before, mut after) = (Tree::default(), Tree::default());
        walk(&full, "andromeda", &mut before);
        walk(&kept, "andromeda", &mut after);
        for path in [
            "andromeda gate",
            "andromeda lisa-shim",
            "andromeda hardware",
        ] {
            assert!(before.hidden.contains(path), "{path}");
        }
        assert!(after.hidden.is_empty(), "{:?}", after.hidden);
        assert_eq!(after.commands, before.commands);
        assert_eq!(after.aliases, before.aliases);
        assert_eq!(after.groups, before.groups);
        // The arguments of the commands kept, hidden ones included.
        let hidden: Vec<&String> = before.hidden.iter().collect();
        let expected: BTreeSet<String> = before
            .arguments
            .iter()
            .filter(|argument| {
                !hidden
                    .iter()
                    .any(|path| argument.starts_with(&format!("{path} ")))
            })
            .cloned()
            .collect();
        assert_eq!(after.arguments, expected);
        assert!(
            after.commands.contains("andromeda mcp"),
            "mcp is documented"
        );
        assert_eq!(
            kept.is_disable_help_subcommand_set(),
            full.is_disable_help_subcommand_set()
        );
        assert_eq!(kept.get_version(), full.get_version());
    }
}
