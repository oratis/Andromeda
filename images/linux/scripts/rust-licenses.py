#!/usr/bin/env python3
"""Write the licence notice for the third-party crates of the given binaries (T12 §4.13).

    rust-licenses.py --config about.toml --output rust.html <binary>...

Run from the workspace root after `cargo auditable build`, with cargo-about
installed. Each binary's package is found through `cargo metadata`, and
`cargo about generate --format json` lists, for the host target, the licences
of that package's normal dependencies. The lists are merged into one HTML page:
per licence text, the crates that use it. Crates of this repository (path
dependencies) are covered by the Andromeda LICENSE and left out. With
`cargo about --fail`, a crate whose licence is not accepted fails the build.

The page is checked against what cargo auditable embedded in the binaries,
which is what the SBOM lists. cargo auditable copies the `cargo metadata`
resolve, which also follows optional dependencies of features no package
enables; cargo-about resolves features and leaves those crates out, and they
are not compiled in. They get a section of their own, so every crate of the
SBOM is accounted for. That section is limited to the crates reviewed in
rust-unlinked.txt: any other crate the binaries record and cargo-about leaves
out fails the build, since it may be linked in with its licence missing (#183
review). cargo-about also lists proc-macros, which the binaries record as
build-only; a crate that cargo-about lists and no binary records at all is an
error: the two views of the build disagree.

Each crate is marked data-crate="<name>@<version>", and each crate of that
extra section data-crate-unlinked="<name>@<version>"; tests/images reads both.
"""

import argparse
import html
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import auditable  # noqa: E402


def run(*argv):
    return subprocess.run(argv, check=True, capture_output=True, text=True).stdout


def packages_of(binaries, metadata):
    """{binary name: manifest path of the package that builds it}."""
    owners = {target["name"]: package["manifest_path"]
              for package in metadata["packages"] for target in package["targets"]
              if "bin" in target["kind"]}
    missing = sorted(set(binaries) - set(owners))
    if missing:
        raise ValueError("no workspace package builds " + ", ".join(missing))
    return {name: owners[name] for name in binaries}


def merge(reports):
    """One list of {id, name, text, crates} from several `cargo about --format json` reports.

    Licences are the same when their identifier and text are; a crate is listed
    once per licence text, path dependencies not at all.
    """
    merged = {}
    for report in reports:
        for licence in report["licenses"]:
            entry = merged.setdefault((licence["id"], licence["text"]),
                                      {"id": licence["id"], "name": licence["name"],
                                       "text": licence["text"], "crates": {}})
            for use in licence["used_by"]:
                crate = use["crate"]
                if crate.get("source") is None:
                    continue
                entry["crates"][(crate["name"], crate["version"])] = crate.get("repository") or ""
    result = [entry for entry in merged.values() if entry["crates"]]
    return sorted(result, key=lambda entry: (entry["id"], sorted(entry["crates"])[0], entry["text"]))


def reconcile(licences, runtime, recorded, reviewed):
    """The runtime crates the binaries record but cargo-about leaves out.

    runtime: the crates cargo auditable records as linked; recorded: those plus
    the build-only ones (proc-macros, which cargo-about counts as normal
    dependencies and the notice keeps); reviewed: rust-unlinked.txt. A crate only
    cargo-about knows is an error, and so is one left out but not reviewed.
    """
    noticed = {crate for licence in licences for crate in licence["crates"]}
    unknown = sorted(noticed - recorded)
    if unknown:
        raise ValueError("cargo-about lists crates no binary records: "
                         + ", ".join(f"{name} {version}" for name, version in unknown))
    unlinked = sorted(runtime - noticed)
    unreviewed = [crate for crate in unlinked if not auditable.is_reviewed(*crate, reviewed)]
    if unreviewed:
        raise ValueError("the binaries record crates cargo-about leaves out and rust-unlinked.txt does not "
                         "list; they may be linked in without their licence: "
                         + ", ".join(f"{name} {version}" for name, version in unreviewed))
    return unlinked


def render(licences, binaries, unlinked=()):
    e = html.escape
    crates = {crate for licence in licences for crate in licence["crates"]}
    counts = {}
    for licence in licences:
        counts.setdefault(licence["id"], set()).update(licence["crates"])
    out = ['<!DOCTYPE html>', '<html lang="en">', '<head><meta charset="utf-8">',
           '<title>Third-party Rust crates in Andromeda</title></head>', '<body>',
           '<h1>Third-party Rust crates</h1>',
           f'<p>The {len(crates)} crates {e(", ".join(binaries))} are built from (linked in, or proc-macros '
           'run while compiling), with their licences. '
           'The crates of the Andromeda repository itself are under the Andromeda LICENSE. '
           'Generated with cargo-about (T12 §4.13).</p>', '<h2>Overview</h2>', '<ul>']
    out += [f'<li>{e(licence)}: {len(used)} crates</li>' for licence, used in sorted(counts.items())]
    out.append('</ul>')
    for number, licence in enumerate(licences, 1):
        out += [f'<h2 id="licence-{number}">{e(licence["name"])} ({e(licence["id"])})</h2>', '<ul>']
        for (name, version), repository in sorted(licence["crates"].items()):
            label = f"{e(name)} {e(version)}"
            if repository.startswith(("https://", "http://")):
                label = f'<a href="{e(repository)}">{label}</a>'
            out.append(f'<li data-crate="{e(name)}@{e(version)}">{label}</li>')
        out += ['</ul>', f'<pre>{e(licence["text"])}</pre>']
    if unlinked:
        out += ['<h2 id="not-compiled">Listed in the SBOM, not compiled in</h2>',
                '<p>The SBOM takes the crates from the list cargo auditable embeds in each binary. That list '
                'follows the cargo metadata resolve, which includes optional dependencies of features that no '
                'package enables. These crates are such dependencies, each reviewed: they are not built into '
                'the binaries, so no licence of theirs applies here.</p>', '<ul>']
        out += [f'<li data-crate-unlinked="{e(name)}@{e(version)}">{e(name)} {e(version)}</li>'
                for name, version in unlinked]
        out.append('</ul>')
    out += ['</body>', '</html>', '']
    return "\n".join(out)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--config", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("binaries", nargs="+", help="binaries built with cargo auditable")
    args = parser.parse_args()
    paths = sorted({Path(binary) for binary in args.binaries}, key=lambda path: path.name)
    binaries = [path.name for path in paths]
    try:
        runtime, recorded = set(), set()
        for path in paths:
            data = path.read_bytes()
            if auditable.packages(data) is None:
                raise ValueError(f"{path} has no cargo auditable data (.dep-v0)")
            runtime |= auditable.third_party(data)
            recorded |= auditable.third_party(data, build=True)
        target = next(line.split(":", 1)[1].strip() for line in run("rustc", "-vV").splitlines()
                      if line.startswith("host:"))
        metadata = json.loads(run("cargo", "metadata", "--format-version", "1", "--no-deps", "--locked"))
        manifests = sorted(set(packages_of(binaries, metadata).values()))
        # cargo metadata, which cargo about runs offline, resolves every target's
        # crates, so all of Cargo.lock must be in the registry, not only this target's.
        run("cargo", "fetch", "--locked")
        reports = [json.loads(run("cargo", "about", "generate", "--frozen", "--fail", "--format", "json",
                                  "--config", args.config, "--target", target, "--manifest-path", manifest))
                   for manifest in manifests]
        licences = merge(reports)
        reviewed = auditable.unlinked_reviewed(auditable.UNLINKED.read_text())
        unlinked = reconcile(licences, runtime, recorded, reviewed)
    except subprocess.CalledProcessError as error:
        sys.exit(f"rust-licenses: {' '.join(error.cmd)} failed:\n{error.stderr}")
    except (OSError, ValueError, StopIteration) as error:
        sys.exit(f"rust-licenses: {error}")
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(render(licences, binaries, unlinked))
    noticed = {crate for licence in licences for crate in licence["crates"]}
    print(f"rust-licenses: {output}: {len(noticed)} crates under {len(licences)} licence texts for"
          f" {', '.join(binaries)} ({target}); {len(unlinked)} recorded crates not compiled in:"
          f" {', '.join(f'{n} {v}' for n, v in unlinked) or 'none'}")


if __name__ == "__main__":
    main()
