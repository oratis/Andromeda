//! V7's own half (T08 §4.7): private-key headers and the prefixes common
//! API keys and tokens carry. The other half, a verbatim match against the
//! stored secret values, is T05's `SecretStore::scan` behind
//! [`super::SecretValues`]. Only what was found is named, never the bytes.

/// A key shape: a fixed prefix, then at least `min` bytes of `tail`.
struct Shape {
    prefix: &'static [u8],
    min: usize,
    tail: fn(u8) -> bool,
    what: &'static str,
}

fn alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

fn word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn upper(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}

fn alnum_underscore(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn hex(b: u8) -> bool {
    b.is_ascii_hexdigit()
}

/// Longer prefixes first, so the more specific name is the one reported.
const SHAPES: &[Shape] = &[
    Shape {
        prefix: b"AGE-SECRET-KEY-1",
        min: 50,
        tail: upper,
        what: "an age secret key",
    },
    Shape {
        prefix: b"github_pat_",
        min: 40,
        tail: alnum_underscore,
        what: "a GitHub token",
    },
    Shape {
        prefix: b"sk-svcacct-",
        min: 32,
        tail: word,
        what: "an OpenAI API key",
    },
    Shape {
        prefix: b"sk-proj-",
        min: 32,
        tail: word,
        what: "an OpenAI API key",
    },
    Shape {
        prefix: b"sk-ant-",
        min: 32,
        tail: word,
        what: "an Anthropic API key",
    },
    Shape {
        prefix: b"sk_live_",
        min: 20,
        tail: alnum,
        what: "a Stripe secret key",
    },
    Shape {
        prefix: b"rk_live_",
        min: 20,
        tail: alnum,
        what: "a Stripe restricted key",
    },
    Shape {
        prefix: b"dop_v1_",
        min: 64,
        tail: hex,
        what: "a DigitalOcean token",
    },
    Shape {
        prefix: b"glpat-",
        min: 20,
        tail: word,
        what: "a GitLab token",
    },
    Shape {
        prefix: b"pypi-",
        min: 50,
        tail: word,
        what: "a PyPI token",
    },
    Shape {
        prefix: b"xapp-",
        min: 20,
        tail: word,
        what: "a Slack token",
    },
    Shape {
        prefix: b"ghp_",
        min: 36,
        tail: alnum,
        what: "a GitHub token",
    },
    Shape {
        prefix: b"gho_",
        min: 36,
        tail: alnum,
        what: "a GitHub token",
    },
    Shape {
        prefix: b"ghu_",
        min: 36,
        tail: alnum,
        what: "a GitHub token",
    },
    Shape {
        prefix: b"ghs_",
        min: 36,
        tail: alnum,
        what: "a GitHub token",
    },
    Shape {
        prefix: b"ghr_",
        min: 36,
        tail: alnum,
        what: "a GitHub token",
    },
    Shape {
        prefix: b"AKIA",
        min: 16,
        tail: upper,
        what: "an AWS access key",
    },
    Shape {
        prefix: b"ASIA",
        min: 16,
        tail: upper,
        what: "an AWS access key",
    },
    Shape {
        prefix: b"AIza",
        min: 35,
        tail: word,
        what: "a Google API key",
    },
    Shape {
        prefix: b"npm_",
        min: 36,
        tail: alnum,
        what: "an npm token",
    },
    Shape {
        prefix: b"gsk_",
        min: 40,
        tail: alnum,
        what: "a Groq API key",
    },
    Shape {
        prefix: b"xai-",
        min: 40,
        tail: alnum,
        what: "an xAI API key",
    },
    Shape {
        prefix: b"hf_",
        min: 30,
        tail: alnum,
        what: "a Hugging Face token",
    },
    Shape {
        prefix: b"sk-",
        min: 32,
        tail: word,
        what: "an API key",
    },
];

/// Slack's `xox?-` tokens (`b`, `p`, `a`, `r`, `s`), then at least
/// [`SLACK_MIN`] `word` bytes. The shared `xox`, the type letters and the
/// `-` are kept apart and checked in code: as `Shape` prefixes they ran
/// together in the binary into an `xox[abposr]-…` sequence, which the
/// image's secret scan (`image_checks.py`, `slack-token`) reports (#347).
const SLACK: &[u8] = b"xox";
const SLACK_TYPES: &[u8] = b"bpars";
const SLACK_MIN: usize = 20;

fn slack(at: &[u8]) -> bool {
    match at.strip_prefix(SLACK) {
        Some([kind, b'-', tail @ ..]) => {
            SLACK_TYPES.contains(kind) && tail.iter().take_while(|b| word(**b)).count() >= SLACK_MIN
        }
        _ => false,
    }
}

/// What `bytes` holds that looks like a credential: the first private-key
/// header or key prefix found, described without its value.
pub(crate) fn embedded(bytes: &[u8]) -> Option<&'static str> {
    private_key(bytes).or_else(|| key_prefix(bytes))
}

/// How far before `PRIVATE KEY` its header's `BEGIN` may start:
/// `-----BEGIN OPENSSH PRIVATE KEY-----`, `-----BEGIN PGP PRIVATE KEY
/// BLOCK-----` and `---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----` all fit.
const HEADER_LOOKBACK: usize = 64;

/// `-----BEGIN … PRIVATE KEY-----` (PEM, OpenSSH, PKCS#8, PGP's
/// `PRIVATE KEY BLOCK`), `---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----`, or a
/// `PuTTY` key file.
fn private_key(bytes: &[u8]) -> Option<&'static str> {
    if find(bytes, b"PuTTY-User-Key-File-", 0).is_some() {
        return Some("a private key");
    }
    let mut from = 0;
    while let Some(at) = find(bytes, b"PRIVATE KEY", from) {
        // The header's `-----BEGIN` is within a few dozen bytes on the same
        // line: looking back no further keeps a file of nothing but
        // "PRIVATE KEY" linear (#248 review).
        let window = at.saturating_sub(HEADER_LOOKBACK);
        let line_start = bytes[window..at]
            .iter()
            .rposition(|b| *b == b'\n')
            .map_or(window, |i| window + i + 1);
        let before = &bytes[line_start..at];
        if let Some(begin) = find(before, b"BEGIN", 0)
            && find(&before[..begin], b"----", 0).is_some()
        {
            return Some("a private key");
        }
        from = at + 1;
    }
    None
}

fn key_prefix(bytes: &[u8]) -> Option<&'static str> {
    for (i, b) in bytes.iter().enumerate() {
        // A key starts a word: `task-…` holds no `sk-` key.
        if i > 0 && word(bytes[i - 1]) {
            continue;
        }
        for shape in SHAPES.iter().filter(|s| s.prefix[0] == *b) {
            let Some(rest) = bytes[i..].strip_prefix(shape.prefix) else {
                continue;
            };
            let tail = rest.iter().take_while(|b| (shape.tail)(**b)).count();
            if tail >= shape.min {
                return Some(shape.what);
            }
        }
        if slack(&bytes[i..]) {
            return Some("a Slack token");
        }
    }
    None
}

/// The first `needle` in `hay` at or after `from`.
fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    (from..=hay.len() - needle.len()).find(|&i| hay[i..].starts_with(needle))
}

#[cfg(test)]
mod tests {

    /// #248 review, minor 5: 2 MiB of "PRIVATE KEY" without a line break
    /// is scanned in linear time, and a real header is still found.
    #[test]
    fn a_file_of_private_key_words_is_scanned_quickly() {
        let flood = b"PRIVATE KEY".repeat((2 << 20) / 11);
        let started = std::time::Instant::now();
        assert_eq!(embedded(&flood), None);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        let mut planted = flood.clone();
        planted.extend_from_slice(b"\n-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n");
        assert_eq!(embedded(&planted), Some("a private key"));
    }

    use super::embedded;

    #[test]
    fn headers_and_prefixes_are_found_and_lookalikes_are_not() {
        for found in [
            "-----BEGIN RSA PRIVATE KEY-----\nMIIE",
            "x\n-----BEGIN OPENSSH PRIVATE KEY-----\n",
            "-----BEGIN PRIVATE KEY-----",
            "-----BEGIN ENCRYPTED PRIVATE KEY-----",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----",
            "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----",
            "PuTTY-User-Key-File-3: ssh-ed25519",
            "key = \"sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"",
            "OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz0123456789",
            "token: ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            "AKIAIOSFODNN7EXAMPLE",
            "AIzaSyA-abcdefghijklmnopqrstuvwxyz012345",
            "xoxb-1234567890-abcdefghijkl",
            "xoxp-1234567890-abcdefghijkl",
            "xoxa-1234567890-abcdefghijkl",
            "xoxr-1234567890-abcdefghijkl",
            "token = xoxs-1234567890-abcdefghijkl",
            "github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz",
        ] {
            assert!(embedded(found.as_bytes()).is_some(), "{found}");
        }
        for clean in [
            "-----BEGIN PUBLIC KEY-----",
            "-----BEGIN CERTIFICATE-----",
            "Keep the PRIVATE KEY out of git.",
            "pip install scikit-learn sk-learn",
            "task-abcdefghijklmnopqrstuvwxyz0123456789abcdef",
            "ghp_short",
            "AKIA is the prefix of an AWS key",
            "the sk- prefix",
            "risk-abcdefghijklmnopqrstuvwxyz0123456789abcdef",
            "xoxb1234567890-abcdefghijkl",
            "xoxz-1234567890-abcdefghijkl",
            "xoxb-short",
            "abxoxb-1234567890-abcdefghijkl",
        ] {
            assert_eq!(embedded(clean.as_bytes()), None, "{clean}");
        }
    }
}
