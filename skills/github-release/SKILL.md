---
name: github-release
description: Cut, dry-run, verify, or recover an Andromeda release (final or pre-release such as -rc/-beta) on GitHub. Use when asked to release or tag a version, publish CLI binaries or container images, verify release signatures, fix a failed release run, or explain how the release pipeline works.
---

# GitHub release

Releases are built and published only by
[.github/workflows/release.yml](../../.github/workflows/release.yml)
(design and current state: T17 §4.8.5 and §4.10 in
`docs/v0.2/dev/T17-tests-ci-release.md`). One tag produces one set of
artifacts; nothing is published outside that workflow.

## Invariants

1. **Tag format is `v<version>` or `v<version>-<pre-release>`** (`v0.2.0`,
   `v0.2.0-rc.1`, `v0.2.0-beta.2`), where `<version>` is andromeda-cli's version
   (`[workspace.package].version` in `Cargo.toml`). The `precheck` job fails any
   other tag. A tag with `-` is published as a GitHub pre-release.
2. **Only the `release` job writes or signs.** Build jobs are read-only and hand
   their outputs over as workflow artifacts. Signing is Sigstore keyless
   (cosign with GitHub's OIDC token); there is no signing key to look after.
3. **Never move or re-push a tag.** Consumers may already have verified its
   artifacts; a new fix is a new tag.

## Before tagging

- The version: `[workspace.package].version` and the internal path dependencies
  in `Cargo.toml`, the path dependencies that
  `git grep -n '{ version = "<old>"' -- '*Cargo.toml'` lists, `Cargo.lock` and
  the two `crates/*/fuzz/Cargo.lock`.
- `docs/releases/v<version>.md`: what changed and what an upgrade needs, for
  users. It opens the release notes; without it `tests/ci` fails.
- The `release` environment exists and allows only `v*` tags, and the ghcr
  packages are public (repository owner's settings, T17 §5).
- Dry run on the commit to be tagged: `gh workflow run release.yml --ref main`
  (manual runs build and check everything, then skip `release`).

## Cut a release

```bash
git checkout main && git pull --ff-only
git tag v0.2.0-rc.1        # matches the workspace version
git push origin v0.2.0-rc.1
```

The run: `precheck` (tag, pins, cargo deny/audit, tests) → `cli` (three
targets) and `images` (amd64, arm64) → `release`: push images by digest,
sign, attach SBOM attestations, sign `SHA256SUMS`, attest provenance, run the
release notes' verification commands, then tag the images
(`ghcr.io/oratis/andromeda:<version>-cli`) and create the GitHub release.

## After a release

In one pull request, with the index digest from the notes:

- `RELEASED` in `tests/images/test-upgrade.sh`, so that the next image is
  tested against this release;
- the digest, version and limitations in `README.md`, `README.zh-CN.md`,
  `SECURITY.md` and `docs/development/install-and-first-use.md`.

## Verify a release

The release notes carry the exact commands (cosign 3+ and `gh`); the
certificate identity regexp and issuer they pin are in
`tests/ci/release_notes.py` and T17 §4.10. Do not loosen them.

## A failed run

- **A build job or `precheck` failed**: fix on `main`, then cut a new tag.
- **`release` failed**: re-run only the failed job from the same run
  (`gh run rerun <run-id> --failed`), so it reuses that run's builds and the
  image digests stay the same. Pushing by digest, signing and tagging are
  repeatable; an existing release gets its files re-uploaded with `--clobber`.
  The handed-over artifacts are kept 7 days.

## Not built yet

`gui` image, GPL source artifact, VM images, DMG, FreeBSD, APK: see the table
in T17 §4.8.5 for the task that adds each.
