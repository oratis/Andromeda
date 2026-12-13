//! `rescue reset-routes` with andromedad running (T10 §4.8, F07 §3.1;
//! coordinator, 2026-12-13, form A): the operator's equivalent change,
//! submitted and applied through `/v2/changes`.
//!
//! - **What changes**: `models/providers.toml` and `models/routes.toml`,
//!   each made byte-equal to the factory's (`defaults/harness/models/`): a
//!   `put` of the factory file where the current generation's differs or is
//!   missing, a `delete` where the factory has no such file. A file already
//!   equal is left out; with both equal, nothing is submitted. Secrets are
//!   not touched.
//! - **How**: `[y/N]` (or `--yes`), `POST /v2/changes` as the operator,
//!   then, T02 allowing it, `POST /v2/changes/{id}/apply`; andromedad
//!   verifies the generation as for any activation (`model.route`
//!   included, F07-A7). Where T02 asks, the approval is T10 §4.6.3's, which
//!   this CLI does not give a change (it cannot check a change's digest):
//!   the change is left awaiting approval, named, and nothing is applied.
//! - **Outcomes** (ADR 0007): applied (exit 0); applied but unverified and
//!   not rolled back (exit 8, "needs a person"); rolled back after a failed
//!   verification (exit 8); superseded by another generation (exit 6);
//!   refused (deny 5, else 6); no answer (exit 1, the change named).
//! - **Unlike the offline form**: T08's `reset_routes` drops the two
//!   overlay entries; a change can only put or delete, so the entries stay,
//!   equal to today's factory content. A later image update that changes
//!   these files then keeps this content (the overlay wins, T08-14), so the
//!   output says so and names the offline form, which removes the pin. A
//!   `revert` operation that drops the entries online is a post-v0.2.0
//!   follow-up (T08, T10).

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};

use super::{exit, failed};
use crate::client::{Client, ClientError, Method};
use crate::failure::CliError;
use crate::messages::{Msg, RescueMsg};
use crate::output::{Output, sanitize_line};

/// The two files reset together (T08 V5 compiles them as a pair).
pub(super) const FILES: [&str; 2] = ["models/providers.toml", "models/routes.toml"];

/// How long the apply may take: activation, reloads and verification.
const APPLY_DEADLINE: Duration = Duration::from_secs(15 * 60);

/// One file's part of the change.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Reset {
    /// The factory file, with its mode as a change states it.
    Put {
        path: &'static str,
        mode: &'static str,
        content: Vec<u8>,
    },
    /// The factory has no such file.
    Delete { path: &'static str },
}

impl Reset {
    fn path(&self) -> &'static str {
        match self {
            Self::Put { path, .. } | Self::Delete { path } => path,
        }
    }

    fn operation(&self) -> Value {
        match self {
            Self::Put {
                path,
                mode,
                content,
            } => json!({
                "op": "put", "domain": "andromeda", "path": path, "mode": mode,
                "content_b64": base64(content),
            }),
            Self::Delete { path } => json!({"op": "delete", "domain": "andromeda", "path": path}),
        }
    }
}

/// Standard base64 with padding (RFC 4648 §4), for `content_b64`: the CLI
/// has no base64 crate, and andromeda-core deliberately keeps none.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> shift) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The most of one model file read: far above any routes file, and a
/// bound on what root reads from the kernel account's directory.
const MOST: u64 = 1024 * 1024;

/// One file as a change states it: its bytes and mode.
type File = (Vec<u8>, &'static str);

/// `0755` when any execute bit is set, else `0644`, as `rollback_to`
/// normalizes modes.
fn mode_of(mode: u32) -> &'static str {
    if mode & 0o111 == 0 { "0644" } else { "0755" }
}

/// A factory file (the image's, root's), or `None` when there is none.
fn factory_file(path: &Path) -> Result<Option<File>, String> {
    match std::fs::read(path) {
        Ok(content) => {
            let mode = std::fs::metadata(path)
                .map_err(|e| format!("{}: {e}", path.display()))?
                .permissions()
                .mode();
            Ok(Some((content, mode_of(mode))))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// The name of generation `current`'s view in `views` (`harness.d`): the
/// `harness` link's target, which must be directly in `views` and named
/// `{:06}` (or `{:06}.k`, materialized again) after `current`. `Err` with
/// the generation the link names instead, if any: one being activated
/// meanwhile.
fn view_name(link: &Path, views: &Path, current: u64) -> Result<String, Option<u64>> {
    let target = std::fs::read_link(link).map_err(|_| None)?;
    let resolved = match link.parent() {
        Some(parent) if target.is_relative() => parent.join(&target),
        _ => target,
    };
    if resolved.parent() != Some(views) {
        return Err(None);
    }
    let name = resolved.file_name().and_then(|n| n.to_str()).ok_or(None)?;
    let generation = name.split('.').next().and_then(|n| n.parse::<u64>().ok());
    if generation != Some(current) {
        return Err(generation);
    }
    Ok(name.to_owned())
}

/// [`FILES`] in view `name` of `views`, by descriptor: `views`, the view
/// and `models/` opened without following links, each file only if it is
/// a regular file (`O_NONBLOCK`, so a FIFO planted there cannot hang root)
/// and at most [`MOST`] bytes. The view is the kernel account's directory:
/// root reads nothing through a link there. Views are not changed once
/// made, so both files come from one view.
fn view_files(views: &Path, name: &str) -> Result<[Option<File>; 2], String> {
    use rustix::fs::{FileType, Mode, OFlags, fstat, openat};
    let dir = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let at = |what: &str, error: &dyn std::fmt::Display| {
        format!("{}: {error}", views.join(what).display())
    };
    let errno = |what: &str, e: rustix::io::Errno| at(what, &std::io::Error::from(e));
    let views_fd = rustix::fs::open(views, dir, Mode::empty()).map_err(|e| errno("", e))?;
    let view = openat(&views_fd, name, dir, Mode::empty()).map_err(|e| errno(name, e))?;
    let models = match openat(&view, "models", dir, Mode::empty()) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok([None, None]),
        Err(e) => return Err(errno(&format!("{name}/models"), e)),
    };
    let mut out = [None, None];
    for (slot, path) in out.iter_mut().zip(FILES) {
        let shown = format!("{name}/{path}");
        let leaf = path.strip_prefix("models/").unwrap_or(path);
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let fd = match openat(&models, leaf, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => continue,
            Err(e) => return Err(errno(&shown, e)),
        };
        let stat = fstat(&fd).map_err(|e| errno(&shown, e))?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(at(&shown, &"not a regular file"));
        }
        let mut content = Vec::new();
        std::io::Read::read_to_end(
            &mut std::io::Read::take(std::fs::File::from(fd), MOST + 1),
            &mut content,
        )
        .map_err(|e| at(&shown, &e))?;
        if content.len() as u64 > MOST {
            return Err(at(&shown, &"larger than 1 MiB"));
        }
        // `st_mode` is u16 on macOS, u32 on Linux.
        #[allow(clippy::useless_conversion, reason = "the width differs by platform")]
        let mode = u32::from(stat.st_mode);
        *slot = Some((content, mode_of(mode)));
    }
    Ok(out)
}

/// What makes [`FILES`] (`current`, as [`view_files`] read them) equal to
/// the factory layer's (`factory`).
///
/// # Errors
/// A factory file that exists but cannot be read.
fn resets(current: [Option<File>; 2], factory: &Path) -> Result<Vec<Reset>, String> {
    let mut out = Vec::new();
    for (path, current) in FILES.into_iter().zip(current) {
        match factory_file(&factory.join(path))? {
            Some(wanted) if current.as_ref() != Some(&wanted) => out.push(Reset::Put {
                path,
                mode: wanted.1,
                content: wanted.0,
            }),
            None if current.is_some() => out.push(Reset::Delete { path }),
            _ => {}
        }
    }
    Ok(out)
}

/// How long the apply waits for an approval to reach its change: the
/// decision is synced into the change at andromedad's next sync, at most
/// its 30 s maintenance period (release item 34 syncs at once).
const SYNC_WAIT: Duration = Duration::from_secs(40);

/// The operator's change, submitted and applied (module doc).
pub(super) fn online(context: &super::Context) -> Result<(), CliError> {
    let output = context.output;
    let volume = super::volume(output)?;
    let client = context.client();
    let listed = client
        .send(Method::Get, "/v2/generations?limit=1", None)
        .map_err(|e| not_served(output, &client, &e))?;
    let Some(current) = listed["current"].as_u64() else {
        return Err(unclear(output, "current", None));
    };
    // The files of the generation the change is based on: a generation
    // activated after this read fails the apply's compare-and-swap
    // (`generation_conflict`) rather than being reset from other content.
    let views = volume.paths.harness_views_dir();
    let name = view_name(&volume.paths.harness_view(), &views, current).map_err(|view| {
        failed(
            output,
            exit::CONFLICT,
            RescueMsg::RoutesOnlineMoved { view, current },
        )
    })?;
    let files = view_files(&views, &name).map_err(CliError::runtime)?;
    let resets = resets(files, &volume.paths.defaults_harness()).map_err(CliError::runtime)?;
    if resets.is_empty() {
        return output.line(&Msg::Rescue(RescueMsg::RoutesAlready));
    }
    let listed = resets
        .iter()
        .map(Reset::path)
        .collect::<Vec<_>>()
        .join(", ");
    let prompt = RescueMsg::RoutesOnlinePrompt {
        current: Some(current),
        files: listed.clone(),
    };
    if !super::reset::confirmed(output, prompt, "y", context.yes)? {
        return Err(failed(output, exit::RUNTIME, RescueMsg::PermsCancelled));
    }
    let body = json!({
        "base_generation": current,
        "title": format!("rescue reset-routes: the factory's {listed}"),
        "rationale": "The operator reset the model routes to the factory's (rescue reset-routes).",
        "operations": resets.iter().map(Reset::operation).collect::<Vec<_>>(),
    });
    let proposed = client
        .send(Method::Post, "/v2/changes", Some(&body))
        .map_err(|e| not_served(output, &client, &e))?;
    let change = &proposed["change"];
    let id = text(&change["id"]).ok_or_else(|| unclear(output, "change.id", None))?;
    let change_digest =
        text(&change["digest"]).ok_or_else(|| unclear(output, "change.digest", Some(&id)))?;
    // What T02 decided is the change's state (changes.rs `submit`).
    match change["state"].as_str() {
        Some("approved") => {}
        // T02 asks (degraded principal separation, or what loosens): the
        // approval is T10 §4.6.3's (coordinator, 2026-12-13), and that flow
        // does not approve a change from this CLI, which cannot check a
        // change's digest (`approvals approve`'s `CannotVerify`): the
        // change waits, named, for the console. `--yes` approves nothing.
        Some("awaiting_approval") => {
            let reasons = change["decision"]["reasons"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|r| r["code"].as_str())
                .map(sanitize_line)
                .collect::<Vec<_>>()
                .join(", ");
            return Err(failed(
                output,
                exit::CONFLICT,
                RescueMsg::RoutesOnlineNeedsApproval {
                    change: id,
                    reasons,
                },
            ));
        }
        Some("rejected") => return Err(refused(output, change, &id)),
        other => {
            return Err(unknown(
                output,
                &id,
                &format!(
                    "andromedad answered state {}",
                    sanitize_line(other.unwrap_or("(none)"))
                ),
            ));
        }
    }
    let applied = apply(output, &client, &id, &change_digest)?;
    let outcome = outcome(output, &id, &applied["change"]);
    if output.json {
        let all = json!({"proposed": proposed, "applied": applied});
        Output::raw(format!("{all}\n").as_bytes())?;
        return outcome.map(|_| ());
    }
    let generation = outcome?;
    output.line(&Msg::Rescue(RescueMsg::RoutesOnlineApplied {
        generation,
        change: id,
    }))?;
    output.line(&Msg::Rescue(RescueMsg::RoutesPinned))
}

/// A string field, sanitized, when it is one and not empty.
fn text(value: &Value) -> Option<String> {
    value.as_str().filter(|v| !v.is_empty()).map(sanitize_line)
}

/// A 404 from `GET /v2/generations` or `POST /v2/changes` is a daemon
/// without the route: neither names a resource that could be missing.
fn not_served(output: Output, client: &Client, error: &ClientError) -> CliError {
    if error.status() == Some(404) {
        failed(output, exit::NOT_FOUND, RescueMsg::ChangesNotServed)
    } else {
        CliError::from_client(error, client, output)
    }
}

fn unclear(output: Output, field: &str, change: Option<&str>) -> CliError {
    failed(
        output,
        exit::RUNTIME,
        RescueMsg::RoutesOnlineUnclear {
            field: field.to_owned(),
            change: change.map(str::to_owned),
        },
    )
}

/// Submitted, but what became of the change is not known: said, with the
/// change named (ADR 0007), never "the routes are unchanged".
fn unknown(output: Output, change: &str, why: &str) -> CliError {
    failed(
        output,
        exit::RUNTIME,
        RescueMsg::RoutesOnlineUnknown {
            change: change.to_owned(),
            why: sanitize_line(why),
        },
    )
}

/// Rejected at submission (state `rejected`): T02's deny is exit 5, as
/// any policy refusal (failure.rs); a validation or a broker refusal
/// (`decision` null, or `ask` without an approval) is exit 6. The reasons
/// are T02's codes, else the result's code.
fn refused(output: Output, change: &Value, id: &str) -> CliError {
    let mut reasons: Vec<String> = change["decision"]["reasons"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| r["code"].as_str())
        .map(sanitize_line)
        .collect();
    if reasons.is_empty()
        && let Some(code) = text(&change["result"]["code"])
    {
        reasons.push(code);
    }
    let exit = if change["decision"]["effect"] == "deny" {
        exit::POLICY
    } else {
        exit::CONFLICT
    };
    failed(
        output,
        exit,
        RescueMsg::RoutesOnlineRefused {
            change: id.to_owned(),
            reasons: reasons.join(", "),
        },
    )
}

/// `POST /v2/changes/{id}/apply`. An approval not yet in the change (422
/// `approval_required`: the decision reaches it at the next sync) is
/// waited for, at most [`SYNC_WAIT`], and the apply sent once more.
fn apply(output: Output, client: &Client, id: &str, digest: &str) -> Result<Value, CliError> {
    let path = format!("/v2/changes/{id}/apply");
    let body = json!({"expected_digest": digest});
    let send = || client.send_within(Method::Post, &path, Some(&body), APPLY_DEADLINE);
    let answer = match send() {
        Err(e) if e.status() == Some(422) && e.code() == Some("approval_required") => {
            let deadline = std::time::Instant::now() + SYNC_WAIT;
            loop {
                let state = client
                    .send(Method::Get, &format!("/v2/changes/{id}"), None)
                    .ok()
                    .and_then(|c| c["change"]["state"].as_str().map(str::to_owned));
                if state.as_deref() != Some("awaiting_approval")
                    || std::time::Instant::now() >= deadline
                {
                    break;
                }
                std::thread::sleep(Duration::from_secs(1));
            }
            send()
        }
        answer => answer,
    };
    answer.map_err(|e| apply_failed(output, client, id, &e))
}

/// What andromedad answered when the apply did not succeed (changes.rs
/// `ChangeError::wire`): a verification that failed is rolled back (422
/// `invalid_change`, `details.reason: verification_failed`); another
/// generation activated meanwhile supersedes the change (409
/// `generation_conflict`); andromedad's other refusals are its own words;
/// no answer at all leaves the outcome unknown, the change named.
fn apply_failed(output: Output, client: &Client, id: &str, error: &ClientError) -> CliError {
    let ClientError::Http(failure) = error else {
        return unknown(output, id, &error.to_string());
    };
    let reason = failure.details.as_ref().map(|d| &d["reason"]);
    match (failure.status, failure.code.as_deref()) {
        (422, Some("invalid_change")) if reason.is_some_and(|r| r == "verification_failed") => {
            failed(
                output,
                exit::CHECK_FAILED,
                RescueMsg::RoutesOnlineRolledBack {
                    change: id.to_owned(),
                    reason: sanitize_line(failure.message.as_deref().unwrap_or("")),
                },
            )
        }
        (409, Some("generation_conflict")) => failed(
            output,
            exit::CONFLICT,
            RescueMsg::RoutesOnlineSuperseded {
                change: id.to_owned(),
            },
        ),
        _ => CliError::from_client(error, client, output),
    }
}

/// The applied change's outcome: the generation it made current, or why
/// that is not a success. `applied` with `result.verified: false` is a
/// generation that failed its verification and could not be rolled back
/// (`verification_unrecovered`): it needs a person (coordinator,
/// 2026-12-13). Any other state is not known to be anything.
fn outcome(output: Output, id: &str, after: &Value) -> Result<Option<u64>, CliError> {
    let generation = after["result"]["generation"].as_u64();
    match after["state"].as_str() {
        Some("applied") if after["result"]["verified"] == false => Err(failed(
            output,
            exit::CHECK_FAILED,
            RescueMsg::RoutesOnlineUnverified {
                generation,
                change: id.to_owned(),
                code: text(&after["result"]["code"]).unwrap_or_default(),
            },
        )),
        Some("applied") => Ok(generation),
        other => Err(unknown(
            output,
            id,
            &format!("andromedad answered state {}", other.unwrap_or("none")),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A view named `v` under a fresh `harness.d`: `files` as
    /// `(path, content, mode)`.
    fn tree(files: &[(&str, &str, u32)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("v/models")).unwrap();
        for (path, content, mode) in files {
            let file = dir.path().join("v").join(path);
            std::fs::write(&file, content).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(*mode)).unwrap();
        }
        dir
    }

    fn resets_between(view: &tempfile::TempDir, factory: &tempfile::TempDir) -> Vec<Reset> {
        resets(
            view_files(view.path(), "v").unwrap(),
            &factory.path().join("v"),
        )
        .unwrap()
    }

    /// The link's target must be `current`'s view, directly in `harness.d`
    /// and under either name; a link to another generation's view, to
    /// anything elsewhere, or no link, is refused.
    #[test]
    fn view_name_is_the_current_generations() {
        let dir = tempfile::tempdir().unwrap();
        let views = dir.path().join("harness.d");
        let link = dir.path().join("harness");
        let relink = |target: &Path| {
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(target, &link).unwrap();
        };
        assert_eq!(view_name(&link, &views, 3), Err(None), "no link");
        relink(Path::new("harness.d/000003"));
        assert_eq!(view_name(&link, &views, 3), Ok("000003".to_owned()));
        assert_eq!(view_name(&link, &views, 4), Err(Some(3)));
        relink(&views.join("000004.2"));
        assert_eq!(view_name(&link, &views, 4), Ok("000004.2".to_owned()));
        assert_eq!(view_name(&link, &views, 40), Err(Some(4)));
        relink(Path::new("harness.d/legacy"));
        assert_eq!(view_name(&link, &views, 4), Err(None));
        relink(Path::new("/etc/000004"));
        assert_eq!(view_name(&link, &views, 4), Err(None), "elsewhere");
        relink(Path::new("harness.d/../000004"));
        assert_eq!(view_name(&link, &views, 4), Err(None), "not directly in it");
    }

    /// RFC 4648 §10's test vectors.
    #[test]
    fn base64_is_rfc_4648() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(plain.as_bytes()), encoded, "{plain}");
        }
    }

    /// Each file becomes the factory's: a put where it differs (content or
    /// mode) or is missing, a delete where the factory has none; nothing
    /// where it is already equal.
    #[test]
    fn resets_make_the_files_the_factorys() {
        let factory = tree(&[
            ("models/providers.toml", "schema = 1\n", 0o644),
            ("models/routes.toml", "schema = 1\n[routes]\n", 0o644),
        ]);
        let same = tree(&[
            ("models/providers.toml", "schema = 1\n", 0o444),
            ("models/routes.toml", "schema = 1\n[routes]\n", 0o444),
        ]);
        assert_eq!(
            resets_between(&same, &factory),
            Vec::new(),
            "read-only views"
        );

        let changed = tree(&[(
            "models/routes.toml",
            "schema = 1\n[routes]\nchat = 7\n",
            0o644,
        )]);
        assert_eq!(
            resets_between(&changed, &factory),
            vec![
                Reset::Put {
                    path: "models/providers.toml",
                    mode: "0644",
                    content: b"schema = 1\n".to_vec(),
                },
                Reset::Put {
                    path: "models/routes.toml",
                    mode: "0644",
                    content: b"schema = 1\n[routes]\n".to_vec(),
                },
            ]
        );

        let only_providers = tree(&[("models/providers.toml", "schema = 1\n", 0o644)]);
        let extra = tree(&[
            ("models/providers.toml", "schema = 1\n", 0o755),
            ("models/routes.toml", "schema = 1\n", 0o644),
        ]);
        assert_eq!(
            resets_between(&extra, &only_providers),
            vec![
                Reset::Put {
                    path: "models/providers.toml",
                    mode: "0644",
                    content: b"schema = 1\n".to_vec(),
                },
                Reset::Delete {
                    path: "models/routes.toml"
                },
            ]
        );

        let bare = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(bare.path().join("v")).unwrap();
        assert_eq!(
            view_files(bare.path(), "v").unwrap(),
            [None, None],
            "no models/"
        );
    }

    /// The view is the kernel account's: a link (to a file, or as `models/`
    /// or the view itself), a FIFO, a directory or an oversized file where
    /// a model file should be is refused, never read through, and a FIFO
    /// never blocks.
    #[test]
    fn view_files_trust_nothing_they_meet() {
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), "not the view's\n").unwrap();
        std::fs::create_dir_all(outside.path().join("models")).unwrap();

        let linked = tree(&[("models/providers.toml", "schema = 1\n", 0o644)]);
        std::os::unix::fs::symlink(
            outside.path().join("secret"),
            linked.path().join("v/models/routes.toml"),
        )
        .unwrap();
        assert!(view_files(linked.path(), "v").is_err(), "a linked file");

        let models = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(models.path().join("v")).unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("models"),
            models.path().join("v/models"),
        )
        .unwrap();
        assert!(view_files(models.path(), "v").is_err(), "a linked models/");

        let view = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), view.path().join("v")).unwrap();
        assert!(view_files(view.path(), "v").is_err(), "a linked view");

        let fifo = tree(&[]);
        let made = std::process::Command::new("mkfifo")
            .arg(fifo.path().join("v/models/routes.toml"))
            .status()
            .unwrap();
        assert!(made.success());
        assert!(
            view_files(fifo.path(), "v").is_err(),
            "a FIFO, without blocking"
        );

        let directory = tree(&[]);
        std::fs::create_dir(directory.path().join("v/models/routes.toml")).unwrap();
        assert!(view_files(directory.path(), "v").is_err(), "a directory");

        let big = tree(&[]);
        let file = std::fs::File::create(big.path().join("v/models/routes.toml")).unwrap();
        file.set_len(MOST + 1).unwrap();
        assert!(view_files(big.path(), "v").is_err(), "over 1 MiB");
    }
}
