//! Output rules (T10 §4.4).
//!
//! 1. stdout carries data only; banners, notes, warnings and errors go to
//!    stderr.
//! 2. `--json`: a command backed by one endpoint prints that endpoint's
//!    response body, pretty, unchanged.
//! 3. `--json` errors: stdout stays empty and the last stderr line is
//!    `{"error":…,"message":…,"exit_code":…}`.
//! 4. Text that came from the harness or a model is passed through
//!    [`sanitize`] before it reaches a terminal.

use std::fmt::Write as _;

use serde::Serialize;

use crate::failure::CliError;
use crate::messages::{Lang, Msg};

/// How the current invocation prints.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Output {
    pub(crate) json: bool,
    pub(crate) quiet: bool,
    pub(crate) lang: Lang,
}

impl Output {
    pub(crate) fn render(self, message: &Msg) -> String {
        message.render(self.lang)
    }

    /// Prints a JSON document on stdout, pretty.
    pub(crate) fn data(value: &impl Serialize) -> Result<(), CliError> {
        let text = serde_json::to_string_pretty(value)
            .map_err(|error| CliError::runtime(error.to_string()))?;
        println!("{text}");
        Ok(())
    }

    /// Prints one human-readable data line on stdout.
    pub(crate) fn line(self, message: &Msg) {
        println!("{}", self.render(message));
    }

    /// Prints a note on stderr unless `--quiet`.
    #[allow(dead_code)] // First used by `keys` and `doctor` (T10-5, T10-6).
    pub(crate) fn note(self, message: &Msg) {
        if !self.quiet {
            eprintln!("{}", self.render(message));
        }
    }

    /// Reports a failure on stderr in the selected format.
    pub(crate) fn fail(self, error: &CliError) {
        if self.json {
            let line = serde_json::json!({
                "error": error.code.as_deref().unwrap_or("cli_error"),
                "message": error.message,
                "exit_code": error.exit,
            });
            eprintln!("{line}");
        } else {
            eprintln!("error: {}", error.message);
            for cause in &error.causes {
                eprintln!("  caused by: {cause}");
            }
        }
    }
}

/// Makes untrusted text safe to print: C0/C1 controls (except tab and
/// newline), ESC, bidirectional overrides and isolates, and zero-width
/// characters become visible escapes such as `\x1b` and `\u{202e}`
/// (T10 §4.4 rule 7, F04 §6.2).
pub(crate) fn sanitize(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        let code = u32::from(character);
        let hidden = matches!(code, 0x00..=0x08 | 0x0b..=0x1f | 0x7f..=0x9f)
            || matches!(code, 0x202a..=0x202e | 0x2066..=0x2069 | 0x200e | 0x200f | 0x061c)
            || matches!(code, 0x200b..=0x200d | 0x2060 | 0xfeff | 0x00ad | 0x180e);
        if !hidden {
            out.push(character);
        } else if code <= 0xff {
            write!(out, "\\x{code:02x}").expect("writing to a String succeeds");
        } else {
            write!(out, "\\u{{{code:x}}}").expect("writing to a String succeeds");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_controls_become_visible() {
        assert_eq!(sanitize("plain text\twith tab\n"), "plain text\twith tab\n");
        assert_eq!(sanitize("\x1b[2Jcleared"), "\\x1b[2Jcleared");
        assert_eq!(sanitize("bell\x07"), "bell\\x07");
        assert_eq!(sanitize("csi\u{9b}31m"), "csi\\x9b31m");
        assert_eq!(sanitize("del\x7f"), "del\\x7f");
        assert_eq!(sanitize("cr\roverwrite"), "cr\\x0doverwrite");
    }

    #[test]
    fn bidi_and_zero_width_characters_become_visible() {
        assert_eq!(sanitize("git push \u{202e}niam"), "git push \\u{202e}niam");
        for (input, expected) in [
            ("\u{2066}x\u{2069}", "\\u{2066}x\\u{2069}"),
            ("a\u{200b}b", "a\\u{200b}b"),
            ("a\u{200d}b", "a\\u{200d}b"),
            ("\u{feff}bom", "\\u{feff}bom"),
            ("soft\u{ad}hyphen", "soft\\xadhyphen"),
        ] {
            assert_eq!(sanitize(input), expected, "{input:?}");
        }
        assert_eq!(sanitize("中文与 emoji 🙂"), "中文与 emoji 🙂");
    }
}
