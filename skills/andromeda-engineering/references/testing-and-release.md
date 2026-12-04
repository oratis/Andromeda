# Testing and release

Use the [T17 registry](../../../docs/v0.2/dev/T17-tests-ci-release.md) for gate ownership, measurement definitions and workflow design. Check the workflows present at the current revision. Footprint thresholds and calibration runs belong in `tests/footprint/budgets.toml`. Keep architecture, cgroup limits, units and raw observations with each calibration.

Run Rust formatting, locked workspace Clippy with warnings denied, locked workspace tests, and `python3 tests/docs/check_links.py`. For migration of existing surfaces compare the before/after test inventories and exercise the old entry point.

Use `scripts/check_merge_gates.py PR` for the CI results on a PR revision. Image and acceptance workflows enter the gate when they exist on the PR head and relevant paths change. Release evidence includes the revision, run, artifact digests and gates passed per target.
