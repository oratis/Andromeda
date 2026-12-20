//! Output rules (T10 §4.4).
//!
//! 1. stdout carries data only; banners, notes, warnings and errors go to
//!    stderr.
//! 2. `--json`: a command backed by one endpoint prints that endpoint's
//!    response body byte for byte ([`Output::raw`]).
//! 3. `--json` errors: stdout stays empty and the last stderr line is
//!    `{"error":…,"message":…,"exit_code":…}`, plus `"causes":[…]` when the
//!    error has a cause chain.
//! 4. Everything printed on stderr for a failure, and text that came from
//!    the daemon, the harness or a model, is passed through [`sanitize`] or
//!    [`sanitize_line`] before it reaches a terminal.
//!
//! Writing to a closed stdout (`andromeda whoami | head -0`) is a runtime
//! failure (exit 1), never a panic.

use std::fmt::Write as _;
use std::io::Write as _;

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

    /// Prints a JSON document the CLI composed itself on stdout, pretty.
    pub(crate) fn data(value: &impl Serialize) -> Result<(), CliError> {
        let mut text = serde_json::to_string_pretty(value)
            .map_err(|error| CliError::runtime(error.to_string()))?;
        text.push('\n');
        stdout(text.as_bytes())
    }

    /// Prints a response body on stdout exactly as the daemon sent it (rule
    /// 2), ending it with a newline if it has none.
    pub(crate) fn raw(body: &[u8]) -> Result<(), CliError> {
        let mut bytes = body.to_vec();
        if !bytes.ends_with(b"\n") {
            bytes.push(b'\n');
        }
        stdout(&bytes)
    }

    /// Prints one human-readable data line on stdout.
    pub(crate) fn line(self, message: &Msg) -> Result<(), CliError> {
        let mut text = self.render(message);
        text.push('\n');
        stdout(text.as_bytes())
    }

    /// Prints a note on stderr unless `--quiet`.
    pub(crate) fn note(self, message: &Msg) {
        if !self.quiet {
            let mut text = self.render(message);
            text.push('\n');
            // Not `eprintln!`: a closed stderr must not panic, least of all
            // on `exec`'s signal thread (#257 review).
            let _ = std::io::stderr().write_all(text.as_bytes());
        }
    }

    /// Prints a warning on stderr, `--quiet` or not: it says how something
    /// ended (an `exec` stopped by its time limit), not how it is going.
    pub(crate) fn warn(self, message: &Msg) {
        let mut text = self.render(message);
        text.push('\n');
        // Nothing sensible is left to do if stderr itself is gone.
        let _ = std::io::stderr().write_all(text.as_bytes());
    }

    /// Reports a failure on stderr in the selected format. The message and
    /// every cause are sanitized here, whatever produced them (the v2
    /// commands, `task --connect` relaying taskd, the removed commands' placeholders).
    pub(crate) fn fail(self, error: &CliError) {
        let message = sanitize_line(&error.message);
        let causes: Vec<String> = error
            .causes
            .iter()
            .map(|cause| sanitize_line(cause))
            .collect();
        let text = if self.json {
            let mut line = serde_json::json!({
                "error": error.code.as_deref().unwrap_or("cli_error"),
                "message": message,
                "exit_code": error.exit,
            });
            if !causes.is_empty() {
                line["causes"] = serde_json::json!(causes);
            }
            format!("{line}\n")
        } else {
            let mut text = format!("error: {message}\n");
            for cause in &causes {
                let _ = writeln!(text, "  caused by: {cause}");
            }
            text
        };
        // Nothing sensible is left to do if stderr itself is gone.
        let _ = std::io::stderr().write_all(text.as_bytes());
    }
}

fn stdout(bytes: &[u8]) -> Result<(), CliError> {
    let mut out = std::io::stdout().lock();
    out.write_all(bytes)
        .and_then(|()| out.flush())
        .map_err(|error| CliError::runtime(format!("could not write to stdout: {error}")))
}

/// `2026-12-03T15:02:11Z` as `2026-12-03 15:02 UTC` (rule 5).
pub(crate) fn when(value: &serde_json::Value) -> Option<String> {
    let at: chrono::DateTime<chrono::Utc> = value.as_str()?.parse().ok()?;
    Some(at.format("%Y-%m-%d %H:%M UTC").to_string())
}

/// Display width: East Asian wide characters take two columns.
pub(crate) fn width(text: &str) -> usize {
    text.chars()
        .map(|c| {
            let code = u32::from(c);
            let wide = matches!(code,
                0x1100..=0x115f | 0x2e80..=0xa4cf | 0xac00..=0xd7a3 | 0xf900..=0xfaff
                | 0xfe30..=0xfe4f | 0xff00..=0xff60 | 0xffe0..=0xffe6);
            if wide { 2 } else { 1 }
        })
        .sum()
}

/// Lines of `rows` with each column padded to its widest cell.
pub(crate) fn table(rows: &[Vec<String>]) -> Vec<String> {
    let columns = rows.iter().map(Vec::len).max().unwrap_or(0);
    let widths: Vec<usize> = (0..columns)
        .map(|column| {
            rows.iter()
                .filter_map(|row| row.get(column))
                .map(|cell| width(cell))
                .max()
                .unwrap_or(0)
        })
        .collect();
    rows.iter()
        .map(|row| {
            let mut line = String::new();
            for (column, cell) in row.iter().enumerate() {
                line.push_str(cell);
                if column + 1 < row.len() {
                    line.push_str(&" ".repeat(widths[column] - width(cell) + 3));
                }
            }
            line
        })
        .collect()
}

/// Characters that hide or reorder text: bidirectional controls, zero-width
/// and invisible formatting characters, tag characters, variation
/// selectors, Hangul fillers and line or paragraph separators.
fn is_invisible(code: u32) -> bool {
    matches!(code, 0x202a..=0x202e | 0x2066..=0x2069 | 0x200e | 0x200f | 0x061c)
        || matches!(
            code,
            0x200b..=0x200d | 0x2060..=0x2064 | 0xfeff | 0x00ad | 0x180e | 0x034f | 0x17b4 | 0x17b5
        )
        || matches!(code, 0x2028 | 0x2029)
        || matches!(code, 0xfe00..=0xfe0f | 0xe0100..=0xe01ef)
        || matches!(code, 0xe0000..=0xe007f)
        || matches!(code, 0x115f | 0x1160 | 0x3164 | 0xffa0)
}

fn escape(text: &str, keep: &[char]) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        let code = u32::from(character);
        let hidden = (character.is_control() && !keep.contains(&character)) || is_invisible(code);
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

/// Makes untrusted multi-line text safe to print: every C0 and C1 control
/// except newline and tab, and every invisible character of
/// [`is_invisible`], become visible escapes such as `\x1b` and `\u{202e}`
/// (T10 §4.4 rule 7, F04 §6.2).
pub(crate) fn sanitize(text: &str) -> String {
    escape(text, &['\n', '\t'])
}

/// `text` on one line with nothing hidden or reordered, for a line that is
/// stored and shown elsewhere (an approval's summary, a line for the
/// model): controls and [`is_invisible`] characters, bidirectional
/// overrides included, become spaces (#227 review: U+202E could make an
/// approval read as another command).
pub(crate) fn flatten(text: &str) -> String {
    text.chars()
        .map(|c| if shown_plainly(c) { c } else { ' ' })
        .collect()
}

/// Whether `c` is neither a control nor an invisible or reordering
/// character.
pub(crate) fn shown_plainly(c: char) -> bool {
    !c.is_control() && !is_invisible(u32::from(c))
}

/// [`sanitize`] for a single-line field (a principal, a listener, an error
/// message): newline and tab are escaped too, so the text cannot forge an
/// extra output line.
pub(crate) fn sanitize_line(text: &str) -> String {
    escape(text, &[])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lines stored and shown elsewhere lose what hides or reorders text.
    #[test]
    fn flattened_lines_hide_nothing() {
        assert_eq!(flatten("a\u{202e}b\u{2028}c\x1bd\u{feff}e"), "a b c d e");
        assert_eq!(flatten("plain: ünïcødé 中文"), "plain: ünïcødé 中文");
        assert!(shown_plainly('é') && !shown_plainly('\u{2067}') && !shown_plainly('\t'));
    }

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
    fn single_line_fields_cannot_forge_lines() {
        assert_eq!(
            sanitize_line("operator\nerror: forged\tline"),
            "operator\\x0aerror: forged\\x09line"
        );
        assert_eq!(sanitize("two\nlines"), "two\nlines");
    }

    #[test]
    fn other_invisible_characters_become_visible() {
        for (input, expected) in [
            ("tag\u{e0041}", "tag\\u{e0041}"),
            ("op\u{2062}", "op\\u{2062}"),
            ("ls\u{2028}ps\u{2029}", "ls\\u{2028}ps\\u{2029}"),
            ("vs\u{fe0f}", "vs\\u{fe0f}"),
            ("vs\u{e0100}", "vs\\u{e0100}"),
            (
                "hangul\u{3164}\u{115f}\u{ffa0}",
                "hangul\\u{3164}\\u{115f}\\u{ffa0}",
            ),
            ("cgj\u{34f}", "cgj\\u{34f}"),
        ] {
            assert_eq!(sanitize(input), expected, "{input:?}");
        }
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
