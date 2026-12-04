//! Component-aware comparison of policy paths.

use std::path::Path;

/// Component-wise prefix check used for denied-root matching.
///
/// On Windows and macOS the comparison is ASCII case-insensitive, matching
/// those platforms' default case-insensitive filesystem semantics so
/// `C:\WINDOWS` cannot dodge a `C:\Windows` deny root and `/system/Library`
/// cannot dodge a `/System` deny root on case-insensitive APFS. On other
/// Unix targets the comparison is case-sensitive.
///
/// The comparison remains purely lexical; executors must still re-validate
/// with `realpath`/`openat` semantics before touching the filesystem.
#[cfg(not(any(windows, target_os = "macos")))]
pub(crate) fn path_starts_with(candidate: &Path, root: &Path) -> bool {
    candidate.starts_with(root)
}

#[cfg(any(windows, target_os = "macos"))]
pub(crate) fn path_starts_with(candidate: &Path, root: &Path) -> bool {
    let mut candidate_components = candidate.components();
    root.components().all(|root_component| {
        candidate_components.next().is_some_and(|component| {
            component
                .as_os_str()
                .eq_ignore_ascii_case(root_component.as_os_str())
        })
    })
}
