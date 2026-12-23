//! Characters that hide or reorder the text a person reads (T10 §4.4 rule
//! 7, F04 §6.2), shared by the CLI's `output::sanitize` and doctor's
//! `--probe` JSON, andromedad's refused-change paths (release item 53) and
//! stop reasons, the summaries of approvals and calls
//! ([`crate::describe`]), the MCP server's approval summaries, the
//! executor's audit command line, and the harness's diff headers and
//! package-check failure detail (release item 57). Each caller escapes
//! these in its own format; controls are left to the callers,
//! which treat newline and tab differently.

/// Whether `c` hides or reorders text when shown: the bidirectional
/// embeddings, overrides and isolates (U+202A–U+202E, U+2066–U+2069) and
/// marks (U+200E, U+200F, U+061C); the zero-width and invisible formatting
/// characters (U+200B–U+200D, U+2060–U+2064, U+FEFF, U+00AD, U+180E,
/// U+034F, U+17B4, U+17B5); the line and paragraph separators U+2028 and
/// U+2029; the variation selectors (U+FE00–U+FE0F, U+E0100–U+E01EF); the
/// tag characters (U+E0000–U+E007F); and the Hangul fillers (U+115F,
/// U+1160, U+3164, U+FFA0). Not the controls: see [`char::is_control`].
#[must_use]
pub fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{061c}'
            | '\u{200b}'..='\u{200d}'
            | '\u{2060}'..='\u{2064}'
            | '\u{feff}'
            | '\u{00ad}'
            | '\u{180e}'
            | '\u{034f}'
            | '\u{17b4}'
            | '\u{17b5}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{e0100}'..='\u{e01ef}'
            | '\u{e0000}'..='\u{e007f}'
            | '\u{115f}'
            | '\u{1160}'
            | '\u{3164}'
            | '\u{ffa0}'
    )
}

#[cfg(test)]
mod tests {
    use super::is_invisible;

    /// Every range at both ends, and every single character, is invisible.
    #[test]
    fn every_listed_character_is_invisible() {
        for c in [
            '\u{202a}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{200e}',
            '\u{200f}',
            '\u{061c}',
            '\u{200b}',
            '\u{200d}',
            '\u{2060}',
            '\u{2064}',
            '\u{feff}',
            '\u{00ad}',
            '\u{180e}',
            '\u{034f}',
            '\u{17b4}',
            '\u{17b5}',
            '\u{2028}',
            '\u{2029}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
            '\u{e0000}',
            '\u{e0041}',
            '\u{e007f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
        ] {
            assert!(is_invisible(c), "{:?}", c.escape_unicode().to_string());
        }
    }

    /// The neighbours of each range, controls and ordinary text are not:
    /// the set is no wider than it says.
    #[test]
    fn neighbours_controls_and_ordinary_text_are_not() {
        for c in [
            '\u{2027}',
            '\u{202f}',
            '\u{2065}',
            '\u{206a}',
            '\u{200a}',
            '\u{2010}',
            '\u{061b}',
            '\u{061d}',
            '\u{205f}',
            '\u{fefe}',
            '\u{00ac}',
            '\u{00ae}',
            '\u{180d}',
            '\u{034e}',
            '\u{17b3}',
            '\u{17b6}',
            '\u{fdff}',
            '\u{fe10}',
            '\u{e00ff}',
            '\u{e0080}',
            '\u{e01f0}',
            '\u{115e}',
            '\u{1161}',
            '\u{3163}',
            '\u{ffa1}',
            '\n',
            '\t',
            '\u{1b}',
            '\u{9b}',
            'a',
            ' ',
            '\u{a0}',
            'é',
            '中',
            '😀',
            '/',
            '\\',
        ] {
            assert!(!is_invisible(c), "{:?}", c.escape_unicode().to_string());
        }
    }
}
