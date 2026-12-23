"""T17-14: release.yml and its helpers (T17 §4.8.5, §4.10; decision Q9).

The workflow tests read the real files and assert the security properties the
release depends on: only the publishing job can write (and only it can sign),
it runs only for a pushed v* tag, every action is pinned to a commit, every
job has a bounded timeout, the signing tools are installed at pinned versions
and checked against pinned checksums, and the verification commands the
release notes print pin the certificate identity and issuer of decision Q9.
"""

import contextlib
import fnmatch
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

import oci_archive
import release_notes
import release_tag
from gates import load as load_gates
from gates import parts
from workflow_yaml import YamlSubsetError, load

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github/workflows"
RELEASE = WORKFLOWS / "release.yml"
ACCEPTANCE = WORKFLOWS / "acceptance.yml"
ACTION = ROOT / ".github/actions/image-checks/action.yml"
INSTALLER = ROOT / "tests/ci/install-release-tools.sh"

# Decision Q9 (dev README §7), written out here on purpose: the code's
# constants are checked against these literals, not against themselves.
IDENTITY_REGEXP = r"^https://github\.com/oratis/Andromeda/\.github/workflows/release\.yml@refs/tags/v"
ISSUER = "https://token.actions.githubusercontent.com"
SIGNING = {"id-token", "attestations", "packages"}
PUBLISH_PERMISSIONS = {"contents": "write", "packages": "write", "id-token": "write", "attestations": "write"}
# Commands that push, sign or release: only the publishing job may run them.
PUBLISHING = re.compile(r"\b(cosign|oras)\b|\bgh release\b|\bdocker (login|push)\b|push-digest:|imagetools create")
RENOVATE = re.compile(r'#\s*renovate:\s*datasource=(?P<datasource>\S+)\s+depName=(?P<depName>\S+)\s*\n'
                      r'[^\n]*?[:=]\s*"?v?(?P<currentValue>\d+\.\d+\.\d+)"?')


def workflow(path=RELEASE):
    return load(path.read_text())


def steps(job):
    return job.get("steps") or []


def runs(job):
    return "\n".join(step.get("run", "") for step in steps(job))


class WorkflowYamlTests(unittest.TestCase):
    def test_every_workflow_and_the_composite_action_load(self):
        for path in [*sorted(WORKFLOWS.glob("*.y*ml")), ACTION]:
            with self.subTest(path=path.name):
                self.assertIsInstance(load(path.read_text()), dict)

    def test_the_subset(self):
        text = (
            "on:\n  push:\n    tags: [\"v*\"]   # comment\n"
            "x: { a: 'it''s', b: [1, true, null] }\n"
            "list:\n- a\n- b: c\n  d: e\n"
            "lit: |\n  one\n\n  two\nfold: >-\n  one\n  two\n\n  three\n"
            "url: https://example.com/#fragment\n"
        )
        self.assertEqual(load(text), {
            "on": {"push": {"tags": ["v*"]}},
            "x": {"a": "it's", "b": [1, True, None]},
            "list": ["a", {"b": "c", "d": "e"}],
            "lit": "one\n\ntwo\n",
            "fold": "one two\nthree",
            "url": "https://example.com/#fragment",
        })

    def test_unsupported_yaml_is_refused_not_misread(self):
        for text in ["a: &x 1\nb: *x\n", "a: [1,\n  2]\n", "a: b\n  c\n", "a: 1\na: 2\n", "a: !!str 1\n",
                     "---\na: 1\n"]:
            with self.subTest(text=text):
                with self.assertRaises(YamlSubsetError):
                    load(text)


class ReleaseWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.doc = workflow()
        self.jobs = self.doc["jobs"]

    def test_triggers(self):
        on = self.doc["on"]
        self.assertEqual(on["push"], {"tags": ["v*"]})
        self.assertIn("workflow_dispatch", on)
        self.assertLessEqual(set(on), {"push", "workflow_dispatch", "pull_request"})
        # A pull request that changes the pipeline or a helper it runs gets a dry run.
        for path in [".github/workflows/release.yml", ".github/actions/image-checks/**", "tests/ci/release_tag.py",
                     "tests/ci/release_notes.py", "tests/ci/oci_archive.py", "tests/ci/install-release-tools.sh"]:
            self.assertIn(path, on["pull_request"]["paths"])

    def test_workflow_level_permissions_grant_nothing(self):
        self.assertIn(self.doc.get("permissions"), ({}, {"contents": "read"}))

    def test_only_the_release_job_can_write(self):
        for name, job in self.jobs.items():
            with self.subTest(job=name):
                permissions = job.get("permissions")
                self.assertIsInstance(permissions, dict, "every job states its permissions")
                if name == "release":
                    self.assertEqual(permissions, PUBLISH_PERMISSIONS)
                else:
                    self.assertFalse({k: v for k, v in permissions.items() if v not in ("read", "none")},
                                     "a build job is read-only")
                    self.assertFalse(SIGNING & set(permissions))

    def test_no_other_workflow_can_sign(self):
        # Q9: id-token and attestations write belong to release.yml's release job alone.
        for path in sorted(WORKFLOWS.glob("*.y*ml")):
            doc = workflow(path)
            for name, job in [("<workflow>", {"permissions": doc.get("permissions")}), *doc["jobs"].items()]:
                if path == RELEASE and name == "release":
                    continue
                permissions = job.get("permissions")
                with self.subTest(workflow=path.name, job=name):
                    self.assertNotIn(permissions, ("write-all",))
                    if isinstance(permissions, dict):
                        self.assertNotEqual(permissions.get("id-token"), "write")
                        self.assertNotEqual(permissions.get("attestations"), "write")

    def test_the_release_job_runs_only_for_a_pushed_v_tag(self):
        release = self.jobs["release"]
        self.assertEqual(
            release["if"],
            "github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v') && github.repository == 'oratis/Andromeda'",
        )
        self.assertEqual(set(release["needs"]), set(self.jobs) - {"release"})
        guard = steps(release)[0]["run"]
        self.assertIn("$GITHUB_EVENT_NAME != push", guard)
        self.assertIn("$GITHUB_REF != refs/tags/v*", guard)
        self.assertIn("exit 1", guard)
        for name, job in self.jobs.items():
            if name != "release":
                with self.subTest(job=name):
                    self.assertNotIn("if", job, "build jobs run in dry runs too")

    def test_only_the_release_job_publishes(self):
        for name, job in self.jobs.items():
            text = runs(job) + "\n".join(step.get("uses", "") for step in steps(job))
            with self.subTest(job=name):
                if name == "release":
                    self.assertRegex(text, PUBLISHING)
                    self.assertIn("actions/attest-build-provenance@", text)
                else:
                    self.assertNotRegex(text, PUBLISHING)
                    self.assertNotIn("attest", text)
        self.assertNotRegex(ACTION.read_text().split("runs:", 1)[1], PUBLISHING)

    def test_the_release_job_signs_before_it_tags_or_releases(self):
        text = runs(self.jobs["release"])
        order = [
            'oras cp --from-oci-layout "$base.oci.tar@$digest" "$REPOSITORY"',
            "cosign sign --yes --recursive",
            "cosign attest --yes --type spdxjson",
            "cosign sign-blob --yes --bundle SHA256SUMS.sigstore.json SHA256SUMS",
            "release_notes.py render",
            "release_notes.py script",
            'oras tag "$REPOSITORY@$(jq -r .digest "$RUNNER_TEMP/sources.json")" "$VERSION-sources"',
            'oras tag "$REPOSITORY@$(jq -r --arg p "$profile" \'.[$p].index\' out/images.json)"',
            'gh release create "$TAG"',
        ]
        positions = [text.index(command) for command in order]
        self.assertEqual(positions, sorted(positions))
        provenance = [s for s in steps(self.jobs["release"]) if s.get("uses", "").startswith("actions/attest-build-provenance@")]
        self.assertEqual(len(provenance), 1)
        self.assertEqual(provenance[0]["with"], {"subject-checksums": "assets/SHA256SUMS"})

    def test_every_tag_builds_its_gpl_sources(self):
        """T12 §4.13: a read-only job fetches the sources of the images it was handed."""
        self.assertFalse([s for s in steps(self.jobs["precheck"]) if "sources" in s.get("name", "").lower()],
                         "since T12-14 the workflow builds the sources; precheck refuses no tag for them")
        job = self.jobs["sources"]
        self.assertEqual(job["permissions"], {"contents": "read"})
        self.assertEqual(job["needs"], "images")
        text = runs(job)
        self.assertIn('images/linux/scripts/sources.py collect "${args[@]}" --revision "$GITHUB_SHA"', text)
        self.assertNotIn("--base", text)
        self.assertFalse([s for s in steps(job) if s.get("uses", "").startswith("actions/cache")],
                         "a release builds on nothing a mutable cache holds")
        images = runs(self.jobs["images"])
        self.assertIn('docker cp "$container:/var/lib/dpkg/status" -', images)
        self.assertIn('cp "out/image/andromeda-$PROFILE-$ARCH.digest" "out/dpkg/$PROFILE-$ARCH.digest"', images)
        self.assertIn("images/linux/scripts/sources.py", self.doc["on"]["pull_request"]["paths"])

    def test_sources_first_signed_and_checked_before_any_tag(self):
        """T12 §4.13, #260 and #267 reviews: the sources are checked against
        the images and this commit before anything is pushed, pushed by digest
        before any image, signed, verified, and tagged before the images."""
        release = steps(self.jobs["release"])
        text = runs(self.jobs["release"])
        names = [s.get("name", "") for s in release]
        check = release[names.index("Check what the build jobs handed over")]["run"]
        self.assertIn('expect+=(--image "$profile/$arch=$(cat "images/andromeda-$profile-$arch.digest")")', check)
        self.assertIn('sources.py annotations sources/manifest.json "${expect[@]}"', check)
        self.assertIn('--revision "$GITHUB_SHA"', check)
        order = [
            'sources.py annotations sources/manifest.json "${expect[@]}"',
            'oras cp --from-oci-layout "$layout@$digest" "$REPOSITORY"',
            '| tee "$RUNNER_TEMP/sources.json"',
            'oras manifest fetch "$REPOSITORY@$(jq -r .digest "$RUNNER_TEMP/sources.json")"',
            'oras cp --from-oci-layout "$base.oci.tar@$digest" "$REPOSITORY"',
            'cosign sign --yes "$REPOSITORY@$(jq -r .digest "$RUNNER_TEMP/sources.json")"',
            '--sources "$RUNNER_TEMP/sources.json"',
            "release_notes.py script",
            '"$VERSION-sources"',
            'oras tag "$REPOSITORY@$(jq -r --arg p "$profile"',
        ]
        positions = [text.index(command) for command in order]
        self.assertEqual(positions, sorted(positions))
        self.assertEqual(text.count("--artifact-type application/vnd.oratis.andromeda.sources.v1+tar"), 1)
        # The job's own record, never a file a commit could carry.
        self.assertNotIn("out/sources.json", text)
        downloads = [s.get("with", {}) for s in release if s.get("uses", "").startswith("actions/download-artifact@")]
        self.assertIn({"name": "sources", "path": "sources"}, downloads)

    def test_a_final_tag_is_refused_without_its_gpl_sources(self):
        """Coordinator, 2026-12-06: refused in the workflow, before any image
        of the release is pushed, signed or published (#260 review)."""
        release = steps(self.jobs["release"])
        gate = [i for i, s in enumerate(release) if s.get("if") == "env.PRERELEASE != 'true'"]
        self.assertEqual(len(gate), 1)
        run = release[gate[0]]["run"]
        self.assertIn("$RUNNER_TEMP/sources.json", run)
        self.assertIn("exit 1", run)
        self.assertIn('oras manifest fetch "$REPOSITORY@', run)
        names = [s.get("name", "") for s in release]
        # Only the sources themselves are pushed before it.
        sources_push = names.index("Push the GPL sources by digest")
        self.assertEqual(gate[0], sources_push + 1)
        later = [i for i, s in enumerate(release)
                 if i != sources_push and re.search(r"\boras (tag|push)\b|\bcosign\b|gh release create|release_notes\.py render|"
                              r"attest-build-provenance|oras cp --from-oci-layout \"\$base",
                              s.get("run", "") + s.get("uses", ""))]
        self.assertTrue(later and all(gate[0] < i for i in later))
        # T12-14 has landed: precheck no longer refuses final tags.
        self.assertFalse([s for s in steps(self.jobs["precheck"]) if "GPL" in s.get("name", "")])

    def test_the_tag_must_be_on_main(self):
        """#260 review: a v* tag on any commit would publish that commit's release.yml."""
        precheck = steps(self.jobs["precheck"])
        on_main = [s for s in precheck if "merge-base --is-ancestor" in s.get("run", "")]
        self.assertEqual(len(on_main), 1)
        self.assertEqual(on_main[0]["if"], "github.event_name == 'push'")
        self.assertIn('git merge-base --is-ancestor "$GITHUB_SHA" origin/main', on_main[0]["run"])
        self.assertIn("exit 1", on_main[0]["run"])
        checkout = [s for s in precheck if s.get("uses", "").startswith("actions/checkout@")]
        self.assertEqual(checkout[0]["with"]["fetch-depth"], 0)
        doc = (ROOT / "docs/v0.2/dev/T17-tests-ci-release.md").read_text()
        self.assertIn("| `v*` 标签的规则集 |", doc)

    def test_the_release_takes_only_the_files_it_expects(self):
        """#260 review (blocker): the build jobs' file names are checked by name
        before anything reads them, against the cli matrix and the profiles."""
        release = self.jobs["release"]
        matrix = [entry["target"] for entry in self.jobs["cli"]["strategy"]["matrix"]["include"]]
        self.assertEqual(release["env"]["TARGETS"].split(), matrix)
        check = [s for s in steps(release) if s.get("name") == "Check what the build jobs handed over"][0]["run"]
        assets = check.index('release_notes.py assets assets --tag "$TAG" --targets "$TARGETS" --images "${labels[*]}"')
        self.assertLess(assets, check.index("sha256sum --check"))
        names = [s.get("name", "") for s in steps(release)]
        reads = [i for i, s in enumerate(steps(release)) if re.search(r"\bassets\b", s.get("run", ""))]
        self.assertEqual(reads[0], names.index("Check what the build jobs handed over"))

    def test_every_action_is_pinned_to_a_commit(self):
        # acceptance.yml too: the release workflow calls it, so it runs in
        # the run whose release job signs (T17-15).
        for path in [RELEASE, ACTION, ACCEPTANCE]:
            for n, line in enumerate(path.read_text().splitlines(), 1):
                match = re.match(r"\s*(?:-\s+)?uses:\s*(\S+)(.*)$", line)
                if not match:
                    continue
                with self.subTest(file=path.name, line=n):
                    ref, rest = match.groups()
                    if ref.startswith("./"):
                        self.assertIn(ref, ("./.github/actions/image-checks", "./.github/workflows/acceptance.yml"))
                        continue
                    self.assertRegex(ref, r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")
                    self.assertRegex(rest, r"^\s+#\s+v?\d+(\.\d+)*$", "a version comment for Dependabot and readers")
        uses = [s["uses"] for job in self.jobs.values() for s in steps(job) if "uses" in s]
        self.assertTrue(uses)

    def test_a_fetch_by_digest_right_after_a_push_retries(self):
        # ghcr's eventual consistency (main's Images run 50608008580): a
        # fetch or tag by digest in a step that pushes goes through retry,
        # defined in that step, bounded (a last try fails the step).
        for path in [RELEASE, WORKFLOWS / "images.yml"]:
            doc = workflow(path)
            checked = 0
            for job in doc["jobs"].values():
                for step in steps(job):
                    run = step.get("run", "")
                    for line in run.splitlines():
                        line = line.strip()
                        if line.startswith(("oras manifest fetch", "retry oras manifest fetch")) or (
                                "images.yml" in str(path) and "oras tag" in line):
                            checked += 1
                            with self.subTest(file=path.name, line=line):
                                self.assertTrue(line.startswith("retry "), line)
                                self.assertIn('retry() { local n; for n in 1 2 3 4; do "$@" && return 0;', run)
                                self.assertIn('done; "$@"; }', run)
            self.assertGreater(checked, 0, path.name)

    def test_every_enforced_acceptance_part_runs_on_both_architectures_first(self):
        # G-P1 (T17-15): the release job waits for acceptance.yml, called for
        # amd64 and arm64, read-only and without secrets, its artifacts
        # under a prefix none of the release job's downloads match.
        job = self.jobs["acceptance"]
        self.assertEqual(job["uses"], "./.github/workflows/acceptance.yml")
        self.assertEqual(job["needs"], "precheck")
        self.assertEqual(job["permissions"], {"contents": "read"})
        self.assertNotIn("secrets", job)
        self.assertEqual(json.loads(job["with"]["arches"]), ["amd64", "arm64"])
        prefix = job["with"]["artifact_prefix"]
        self.assertTrue(prefix)
        self.assertIn("acceptance", self.jobs["release"]["needs"])
        downloads = [s.get("with", {}) for name, other in self.jobs.items()
                     for s in steps(other) if s.get("uses", "").startswith("actions/download-artifact@")]
        self.assertTrue(downloads)
        for wanted in downloads:
            pattern = wanted.get("pattern") or wanted.get("name")
            self.assertFalse(fnmatch.fnmatchcase(prefix + "image-cli-amd64", pattern), pattern)
            self.assertFalse(fnmatch.fnmatchcase(prefix + "report-G-S1_agent-arm64", pattern), pattern)
        called = workflow(ACCEPTANCE)
        self.assertIn("workflow_call", called["on"])
        # Called, github.* is the caller's: the group must tell a release's
        # acceptance from the standalone run's (#483 review), and from the
        # release's own (groups compare case-insensitively).
        group = called["concurrency"]["group"]
        self.assertIn("${{ github.workflow }}", group)
        self.assertFalse(group.lower().startswith(self.doc["concurrency"]["group"].split("$")[0].lower()))
        # Called, no build cache, as the release's own builds.
        self.assertIn("inputs.arches && 'none' || 'registry'", ACCEPTANCE.read_text())
        self.assertEqual(set(called["on"]["workflow_call"]["inputs"]), {"arches", "artifact_prefix"})
        # Every artifact name acceptance.yml uploads or downloads takes it.
        text = ACCEPTANCE.read_text()
        names = re.findall(r"^\s+name: (.*(?:image-cli|report).*)$", text, re.M)
        self.assertTrue(names)
        for name in names:
            self.assertTrue(name.startswith("${{ inputs.artifact_prefix }}"), name)

    def test_every_acceptance_job_runs_its_parts_on_each_architecture_listed(self):
        # G-P1 (T17-15): called with both architectures, every job that runs
        # parts runs each on both, on that architecture's runner and image;
        # the injection job included (G-S1/lisa, #500 review).
        called = workflow(ACCEPTANCE)
        jobs = [name for name, job in called["jobs"].items() if "tests/acceptance/run.sh" in runs(job)]
        self.assertEqual(sorted(jobs), ["footprint", "gates", "injection"])
        for name in jobs:
            job = called["jobs"][name]
            with self.subTest(job=name):
                self.assertEqual(job["strategy"]["matrix"].get("arch"), "${{ fromJSON(needs.plan.outputs.arches) }}")
                self.assertEqual(job["runs-on"],
                                 "${{ matrix.arch == 'arm64' && 'ubuntu-24.04-arm' || 'ubuntu-24.04' }}")
                self.assertEqual(job["env"]["ARCH"], "${{ matrix.arch }}")
                images = [s["with"]["name"] for s in steps(job)
                          if s.get("uses", "").startswith("actions/download-artifact@")]
                self.assertEqual(images, ["${{ inputs.artifact_prefix }}image-cli-${{ matrix.arch }}"])
                # The image it loads and the gate's own --arch follow it too.
                self.assertIn('zstd -dc "out/andromeda-cli-$ARCH.tar.zst" | docker load', runs(job))
                self.assertIn('--image "andromeda:cli-$ARCH" --arch "$ARCH"', runs(job))

    def test_every_job_has_a_timeout_of_at_most_120_minutes(self):
        for name, job in self.jobs.items():
            if "uses" in job:
                # A called workflow's jobs carry their own (GitHub refuses
                # timeout-minutes on a job that calls one).
                self.assertNotIn("timeout-minutes", job)
                continue
            with self.subTest(job=name):
                self.assertIsInstance(job.get("timeout-minutes"), int)
                self.assertTrue(0 < job["timeout-minutes"] <= 120)

    def test_tools_are_installed_at_pinned_versions_and_verified(self):
        text = "\n".join(runs(job) for job in self.jobs.values())
        # Every download goes through an installer that checks a pinned checksum.
        self.assertNotRegex(text, r"\b(curl|wget|pip3? install|npm (install|i)\b|go install|brew install|apt(-get)? install)")
        self.assertIn('tests/ci/install-release-tools.sh "$RUNNER_TEMP/tools"', runs(self.jobs["release"]))
        self.assertIn('tests/ci/install-syft.sh "$RUNNER_TEMP/syft"', runs(self.jobs["cli"]))
        self.assertIn('tests/ci/install-syft.sh "$RUNNER_TEMP/syft"', ACTION.read_text())
        for install in re.findall(r"cargo install[^\n]*", text):
            with self.subTest(install=install):
                self.assertRegex(install, r"^cargo install --locked [\w-]+@\d+\.\d+\.\d+$")
        for job in self.jobs.values():
            for step in steps(job):
                if step.get("uses", "").startswith("taiki-e/install-action@"):
                    for tool in step["with"]["tool"].split(","):
                        self.assertRegex(tool, r"^[\w-]+@\d+\.\d+\.\d+$")
        # No installer actions for the signing tools: the script pins and checks them.
        self.assertNotRegex(RELEASE.read_text(), r"cosign-installer|setup-oras|setup-cosign")

    def test_both_image_workflows_run_the_shared_checks(self):
        images = workflow(WORKFLOWS / "images.yml")["jobs"]["container"]
        for job in (images, self.jobs["images"]):
            self.assertEqual(sum(s.get("uses") == "./.github/actions/image-checks" for s in steps(job)), 1)
        action = load(ACTION.read_text())
        commands = "\n".join(s.get("run", "") for s in action["runs"]["steps"])
        for script in ["test-layer-budget.sh", "test-display-packages.sh", "test-setuid.sh", "test-secrets.sh",
                       "test-sbom.sh", "test-container-boot.sh", "test-upgrade.sh"]:
            self.assertIn(f"tests/images/{script}", commands)
            self.assertNotIn(f"tests/images/{script}", runs(images))

    def test_main_pushes_sources_before_it_tags_images(self):
        """T12 §4.13 "sources first", in images.yml: merge tags nothing until sources is done."""
        jobs = workflow(WORKFLOWS / "images.yml")["jobs"]
        self.assertEqual(jobs["sources"]["needs"], "container")
        self.assertNotIn("if", jobs["sources"], "every run fetches the sources; only main pushes them")
        self.assertEqual(set(jobs["merge"]["needs"]), {"container", "sources"})
        self.assertEqual(jobs["sources"]["env"]["PUSH_SOURCES"],
                         "${{ github.repository == 'oratis/Andromeda' && github.event_name == 'push' }}")
        for step in steps(jobs["sources"]):
            if re.search(r"\b(oras|docker login)\b", step.get("run", "")):
                with self.subTest(step=step.get("name")):
                    self.assertEqual(step.get("if"), "env.PUSH_SOURCES == 'true'")
        text = runs(jobs["sources"])
        order = ["sources.py collect", "sources.py annotations manifest.json", 'oras push "$REPOSITORY:$tag"',
                 'oras manifest fetch --descriptor "$REPOSITORY@$digest"', 'oras tag "$REPOSITORY@$digest" edge-sources']
        positions = [text.index(command) for command in order]
        self.assertEqual(positions, sorted(positions))
        self.assertIn('tag="sha-${GITHUB_SHA::7}-sources"', text)
        cache = [s for s in steps(jobs["sources"]) if s.get("uses", "").startswith("actions/cache@")]
        self.assertEqual(len(cache), 1)
        self.assertEqual(cache[0]["with"]["path"], "out/sources/files")
        # The manifest names exactly the digests merge tags (#267 review).
        merge_digests = [s for s in steps(jobs["sources"]) if s.get("with", {}).get("pattern") == "digest-*"]
        self.assertEqual(len(merge_digests), 1)
        self.assertEqual(merge_digests[0]["if"], "env.PUSH_SOURCES == 'true'")
        self.assertIn('expect+=(--image "${name%-*}/${name##*-}=$(cat "$file")")', text)
        self.assertIn('sources.py annotations manifest.json "${expect[@]}"', text)
        container = runs(jobs["container"])
        self.assertIn('docker cp "$container:/var/lib/dpkg/status" -', container)
        uploads = [s["with"]["name"] for s in steps(jobs["container"]) if s.get("uses", "").startswith("actions/upload-artifact")]
        self.assertIn("dpkg-${{ matrix.profile }}-${{ matrix.arch }}", uploads)

    def test_the_release_images_are_the_checked_images(self):
        text = runs(self.jobs["images"])
        order = ['--cache none --output "oci:$ARCHIVE"', "--cache none --output load", "oci_archive.py check"]
        for command in order:
            self.assertIn(command, text)
        positions = [text.index(c) for c in order]
        self.assertEqual(positions, sorted(positions))
        self.assertNotIn("--cache registry", text)


class InstallReleaseToolsTests(unittest.TestCase):
    FAKE_UNAME = '#!/bin/sh\ncase "$1" in -s) echo "$FAKE_SYSTEM" ;; -m) echo "$FAKE_MACHINE" ;; esac\n'
    FAKE_CURL = ("#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$FAKE_LOG\"\n"
                 "while [ $# -gt 0 ]; do\n    if [ \"$1\" = --output ]; then printf 'not the release asset' > \"$2\"; fi\n"
                 "    shift\ndone\n")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        fakes = self.tmp / "bin"
        fakes.mkdir()
        for name, body in [("uname", self.FAKE_UNAME), ("curl", self.FAKE_CURL)]:
            (fakes / name).write_text(body)
            (fakes / name).chmod(0o755)
        self.log = self.tmp / "curl.log"
        self.env = dict(os.environ, PATH=f"{fakes}{os.pathsep}{os.environ['PATH']}", FAKE_LOG=str(self.log))

    def install(self, system, machine, script=INSTALLER):
        return subprocess.run(["bash", str(script), str(self.tmp / "dest")], capture_output=True, text=True,
                              env=dict(self.env, FAKE_SYSTEM=system, FAKE_MACHINE=machine), timeout=60)

    def pins(self, text):
        values = dict(re.findall(r"(?m)^readonly (\w+)=(\S+)$", text))
        checksums = re.findall(r"(?m)^\s+(\w+)_sha256=([0-9a-f]+)", text)
        return values, checksums

    def test_versions_are_what_renovate_reads_and_every_platform_has_checksums(self):
        text = INSTALLER.read_text()
        found = [m.group("depName", "currentValue") for m in RENOVATE.finditer(text)]
        values, checksums = self.pins(text)
        self.assertEqual(found, [("sigstore/cosign", values["COSIGN_VERSION"]),
                                 ("oras-project/oras", values["ORAS_VERSION"])])
        self.assertEqual(values["COSIGN_CHECKSUMS_FOR"], values["COSIGN_VERSION"])
        self.assertEqual(values["ORAS_CHECKSUMS_FOR"], values["ORAS_VERSION"])
        self.assertEqual(len(checksums), 8)
        for tool, value in checksums:
            self.assertIn(tool, ("cosign", "oras"))
            self.assertRegex(value, r"^[0-9a-f]{64}$")
        self.assertEqual(len({value for _, value in checksums}), 8)

    def test_a_download_that_does_not_match_installs_nothing(self):
        values, _ = self.pins(INSTALLER.read_text())
        for system, machine, platform in [("Linux", "x86_64", "linux-amd64"), ("Linux", "aarch64", "linux-arm64"),
                                          ("Darwin", "arm64", "darwin-arm64"), ("Darwin", "x86_64", "darwin-amd64")]:
            with self.subTest(platform=platform):
                result = self.install(system, machine)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(f"checksum mismatch for cosign-{platform}", result.stderr)
                self.assertTrue(self.log.read_text().splitlines()[-1].endswith(
                    f"https://github.com/sigstore/cosign/releases/download/v{values['COSIGN_VERSION']}/cosign-{platform}"))
                self.assertFalse((self.tmp / "dest").exists())

    def test_a_version_bump_without_checksums_stops_before_downloading(self):
        for variable in ["COSIGN_VERSION", "ORAS_VERSION"]:
            with self.subTest(variable=variable):
                bumped = self.tmp / f"bumped-{variable}.sh"
                bumped.write_text(re.sub(rf"(?m)^readonly {variable}=.*$", f"readonly {variable}=9.9.9",
                                         INSTALLER.read_text()))
                result = self.install("Linux", "x86_64", bumped)
                self.assertEqual(result.returncode, 1)
                self.assertIn("checksums are for", result.stderr)
                self.assertFalse(self.log.exists())

    def test_unsupported_platforms_and_usage(self):
        for system, machine, message in [("FreeBSD", "amd64", "unsupported system"),
                                         ("Linux", "riscv64", "unsupported machine")]:
            with self.subTest(message=message):
                result = self.install(system, machine)
                self.assertEqual(result.returncode, 2)
                self.assertIn(message, result.stderr)
        result = subprocess.run(["bash", str(INSTALLER)], capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 2)


class ReleaseTagTests(unittest.TestCase):
    def test_tags(self):
        self.assertEqual(release_tag.describe("v0.2.0", "0.2.0"),
                         {"tag": "v0.2.0", "version": "0.2.0", "prerelease": "false", "minor": "0.2"})
        self.assertEqual(release_tag.describe("v0.2.0-rc.1", "0.2.0"),
                         {"tag": "v0.2.0-rc.1", "version": "0.2.0-rc.1", "prerelease": "true", "minor": ""})
        self.assertEqual(release_tag.describe("v1.0.0-beta.2", "1.0.0")["prerelease"], "true")
        for tag in ["v0.2.1", "v0.2", "0.2.0", "v0.2.0+build.1", "v0.2.0-", "v00.2.0", "v0.2.0-rc..1", "vx"]:
            with self.subTest(tag=tag):
                with self.assertRaises(ValueError):
                    release_tag.describe(tag, "0.2.0")

    def test_the_workspace_version_and_a_dry_run(self):
        version = release_tag.cli_version(ROOT)
        self.assertRegex(version, r"^\d+\.\d+\.\d+")
        out = subprocess.run([sys.executable, str(ROOT / "tests/ci/release_tag.py"), "--dry-run"],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn(f"tag=v{version}-dry-run\n", out)
        self.assertIn("prerelease=true\n", out)
        bad = subprocess.run([sys.executable, str(ROOT / "tests/ci/release_tag.py"), "--tag", "v999.0.0"],
                             capture_output=True, text=True)
        self.assertEqual(bad.returncode, 1)
        self.assertIn("does not match the workspace version", bad.stderr)


def blob(data):
    return {"digest": f"sha256:{hashlib.sha256(data).hexdigest()}", "size": len(data)}


def write_archive(path, arch="amd64", healthcheck=True, layers=(b"layer one", b"layer two"), extra=None, nested=False,
                  tamper=False):
    config = {"architecture": arch, "os": "linux",
              "config": {"Entrypoint": ["/usr/bin/andromeda-init"], "User": "0", "Env": ["PATH=/usr/bin"],
                         "Labels": {"io.andromeda.profile": "cli"}},
              "rootfs": {"type": "layers", "diff_ids": [f"sha256:{hashlib.sha256(b'diff' + l).hexdigest()}"
                                                       for l in layers]}}
    if healthcheck:
        config["config"]["Healthcheck"] = {"Test": ["CMD", "andromeda", "health"], "Interval": 30000000000}
    config_bytes = json.dumps(config).encode()
    manifest = {"schemaVersion": 2, "mediaType": oci_archive.OCI_MANIFEST,
                "config": {"mediaType": oci_archive.OCI_CONFIG, **blob(config_bytes)},
                "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", **blob(l)} for l in layers]}
    manifest_bytes = json.dumps(manifest).encode()
    descriptor = {"mediaType": oci_archive.OCI_INDEX if nested else oci_archive.OCI_MANIFEST, **blob(manifest_bytes)}
    index = {"schemaVersion": 2, "manifests": [descriptor] + ([extra] if extra else [])}
    files = {"oci-layout": b'{"imageLayoutVersion":"1.0.0"}', "index.json": json.dumps(index).encode()}
    for data in [config_bytes, manifest_bytes, *layers]:
        files[f"blobs/sha256/{hashlib.sha256(data).hexdigest()}"] = data
    if tamper:
        files[f"blobs/sha256/{hashlib.sha256(layers[0]).hexdigest()}"] = b"something else!"
    with tarfile.open(path, "w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return descriptor["digest"], config


def run_main(argv):
    """oci_archive.main without its output in the test log."""
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return oci_archive.main(argv)


def inspect_of(config):
    return [{"Architecture": config["architecture"], "Os": "linux", "RootFS": {"Layers": config["rootfs"]["diff_ids"]},
             "Config": {"Hostname": "", "Cmd": None, "WorkingDir": "", "Volumes": None, **config["config"]}}]


class OciArchiveTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def test_describe_check_and_index(self):
        amd64, config = write_archive(self.tmp / "amd64.tar")
        arm64, _ = write_archive(self.tmp / "arm64.tar", arch="arm64", layers=(b"other",))
        described = oci_archive.describe(self.tmp / "amd64.tar")
        self.assertEqual(described["digest"], amd64)
        self.assertEqual(oci_archive.compare(described, "amd64", inspect_of(config)), [])
        data, digest = oci_archive.index([described, oci_archive.describe(self.tmp / "arm64.tar")])
        self.assertEqual(digest, f"sha256:{hashlib.sha256(data).hexdigest()}")
        document = json.loads(data)
        self.assertEqual(document["mediaType"], oci_archive.OCI_INDEX)
        self.assertEqual([(m["digest"], m["platform"]["architecture"]) for m in document["manifests"]],
                         [(amd64, "amd64"), (arm64, "arm64")])
        out = self.tmp / "index.json"
        self.assertEqual(run_main(["index", str(self.tmp / "amd64.tar"), str(self.tmp / "arm64.tar"),
                                           "--output", str(out)]), 0)
        self.assertEqual(out.read_bytes(), data)

    def test_the_archive_must_be_the_checked_image(self):
        _, config = write_archive(self.tmp / "a.tar")
        described = oci_archive.describe(self.tmp / "a.tar")
        other_layers = inspect_of(config)
        other_layers[0]["RootFS"]["Layers"] = other_layers[0]["RootFS"]["Layers"][:1]
        no_healthcheck = inspect_of(config)
        del no_healthcheck[0]["Config"]["Healthcheck"]
        for name, inspect, arch, problem in [
            ("layers", other_layers, "amd64", "diff_ids"),
            ("healthcheck", no_healthcheck, "amd64", "Healthcheck"),
            ("platform", inspect_of(config), "arm64", "linux/arm64"),
        ]:
            with self.subTest(name=name):
                problems = oci_archive.compare(described, arch, inspect)
                self.assertTrue(any(problem in p for p in problems), problems)
        inspect_file = self.tmp / "inspect.json"
        inspect_file.write_text(json.dumps(no_healthcheck))
        digest_file = self.tmp / "digest"
        self.assertEqual(run_main(["check", str(self.tmp / "a.tar"), "--arch", "amd64", "--docker-inspect",
                                           str(inspect_file), "--digest-file", str(digest_file)]), 1)
        self.assertFalse(digest_file.exists())

    def test_damaged_or_unexpected_archives_are_refused(self):
        for name, kwargs, message in [
            ("tampered", {"tamper": True}, "does not match its digest"),
            ("nested index", {"nested": True}, "expected an OCI image manifest"),
            ("two manifests", {"extra": {"mediaType": oci_archive.OCI_MANIFEST, "digest": "sha256:" + "0" * 64,
                                         "size": 1}}, "expected one manifest"),
        ]:
            with self.subTest(name=name):
                write_archive(self.tmp / "bad.tar", **kwargs)
                with self.assertRaisesRegex(oci_archive.ArchiveError, message):
                    oci_archive.describe(self.tmp / "bad.tar")
        digest, _ = write_archive(self.tmp / "ok.tar")
        self.assertEqual(run_main(["describe", str(self.tmp / "ok.tar"), "--expect-digest",
                                           "sha256:" + "1" * 64]), 1)


SUMS = ("a" * 64 + "  andromeda-v0.2.0-x86_64-unknown-linux-musl.tar.gz\n"
        + "b" * 64 + "  andromeda-v0.2.0-image-cli-amd64.spdx.json\n")
SOURCES = {"ref": "ghcr.io/oratis/andromeda:0.2.0-sources", "digest": "sha256:" + "4" * 64}
IMAGES = {"cli": {"index": "sha256:" + "1" * 64, "tags": ["0.2.0-cli", "0.2-cli"],
                  "platforms": {"amd64": "sha256:" + "2" * 64, "arm64": "sha256:" + "3" * 64}}}


class AssetNameTests(unittest.TestCase):
    """#260 review (blocker): a file name a build job chose must not become a
    command in the release job's shell."""

    TARGETS = ["x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl", "aarch64-apple-darwin"]
    IMAGES = ["cli/amd64", "cli/arm64"]
    HOSTILE = ["x;eval${IFS}\"$(printf${IFS}'\\x69\\x64')\"", "$(id)", "a`id`", "x&&id", "-rf", "a/b", "..", ".hidden",
               "a b", "a\tb", "a'b", "a|b", "a\\b"]

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def fill(self, tag="v0.2.0-rc.1"):
        for name in release_notes.expected_assets(tag, self.TARGETS, self.IMAGES):
            (self.dir / name).write_text("x")
            (self.dir / f"{name}.sha256").write_text("y")

    def test_the_release_takes_only_the_files_it_expects(self):
        self.fill()
        release_notes.check_assets(self.dir, "v0.2.0-rc.1", self.TARGETS, self.IMAGES)
        self.assertEqual(len(list(self.dir.iterdir())), 2 * (2 * len(self.TARGETS) + len(self.IMAGES)))
        for extra in ["andromeda-v0.2.0-rc.1-extra.tar.gz", "x;id", "README"]:
            with self.subTest(extra=extra):
                (self.dir / extra).write_text("x")
                with self.assertRaisesRegex(ValueError, "unexpected"):
                    release_notes.check_assets(self.dir, "v0.2.0-rc.1", self.TARGETS, self.IMAGES)
                (self.dir / extra).unlink()
        (self.dir / "andromeda-v0.2.0-rc.1-aarch64-apple-darwin.spdx.json").unlink()
        with self.assertRaisesRegex(ValueError, "missing"):
            release_notes.check_assets(self.dir, "v0.2.0-rc.1", self.TARGETS, self.IMAGES)
        # A symbolic link or a directory under an expected name is refused too.
        (self.dir / "andromeda-v0.2.0-rc.1-aarch64-apple-darwin.spdx.json").symlink_to("/etc/passwd")
        with self.assertRaisesRegex(ValueError, "not a regular file"):
            release_notes.check_assets(self.dir, "v0.2.0-rc.1", self.TARGETS, self.IMAGES)
        result = subprocess.run([sys.executable, str(ROOT / "tests/ci/release_notes.py"), "assets", str(self.dir),
                                 "--tag", "v0.2.0-rc.1", "--targets", " ".join(self.TARGETS),
                                 "--images", " ".join(self.IMAGES)], capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 1)
        for bad in [(["x86_64;id"], self.IMAGES), (self.TARGETS, ["cli/amd64;id"])]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                release_notes.expected_assets("v0.2.0", *bad)

    def test_a_hostile_file_name_never_reaches_a_command(self):
        for name in self.HOSTILE:
            with self.subTest(name=name):
                sums = self.dir / "SHA256SUMS"
                sums.write_text("a" * 64 + "  " + name + "\n")
                with self.assertRaises(ValueError):
                    release_notes.read_sums(sums)
                with self.assertRaises(ValueError):
                    release_notes.render("v0.2.0", False, [(name, "a" * 64)], IMAGES, sources=SOURCES)
                with self.assertRaises(ValueError):
                    release_notes.verification_script("\n## Verify\n\n```sh\ntrue\n```\n", [(name, "a" * 64)])
        # And a name is quoted wherever it becomes a command.
        self.assertIn("gh attestation verify 'a b' --repo", release_notes.gh_attestation_command("a b"))
        good = "andromeda-v0.2.0-x86_64-unknown-linux-musl.tar.gz"
        self.assertIn(f"gh attestation verify {good} --repo", release_notes.gh_attestation_command(good))


class ReleaseNotesTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.sums = Path(tmp.name) / "SHA256SUMS"
        self.sums.write_text(SUMS)
        self.notes = release_notes.render("v0.2.1", False, release_notes.read_sums(self.sums), IMAGES,
                                          sources=SOURCES)

    def commands(self, text):
        """Each verification command, its continuation lines joined."""
        return [c for c in re.sub(r"\\\n\s*", " ", text).splitlines()
                if re.match(r"\s*(cosign verify|gh attestation verify)", c)]

    def test_the_pins_are_decision_q9(self):
        self.assertEqual(release_notes.CERTIFICATE_IDENTITY_REGEXP, IDENTITY_REGEXP)
        self.assertEqual(release_notes.CERTIFICATE_OIDC_ISSUER, ISSUER)
        pattern = re.compile(IDENTITY_REGEXP)
        self.assertTrue(pattern.match("https://github.com/oratis/Andromeda/.github/workflows/release.yml@refs/tags/v0.2.0"))
        for identity in [
            "https://github.com/oratis/Andromeda/.github/workflows/images.yml@refs/tags/v0.2.0",
            "https://github.com/oratis/Andromeda/.github/workflows/release.yml@refs/heads/main",
            "https://github.com/oratis/Andromeda/.github/workflows/release.yml@refs/tags/0.2.0",
            "https://github.com/fork/Andromeda/.github/workflows/release.yml@refs/tags/v0.2.0",
            "https://githubXcom/oratis/Andromeda/.github/workflows/release.yml@refs/tags/v0.2.0",
            "https://github.com/oratis/Andromeda/Xgithub/workflows/releaseXyml@refs/tags/v0.2.0",
            "https://evil.example/https://github.com/oratis/Andromeda/.github/workflows/release.yml@refs/tags/v1",
        ]:
            with self.subTest(identity=identity):
                self.assertIsNone(pattern.match(identity))

    def test_every_verification_command_pins_identity_and_issuer(self):
        commands = self.commands(self.notes)
        kinds = [c.split()[0:2] for c in commands]
        self.assertIn(["cosign", "verify"], kinds)
        self.assertIn(["cosign", "verify-attestation"], kinds)
        self.assertIn(["cosign", "verify-blob"], kinds)
        self.assertIn(["gh", "attestation"], kinds)
        for command in commands:
            with self.subTest(command=command):
                if command.startswith("cosign"):
                    self.assertIn(f" --certificate-identity-regexp '{IDENTITY_REGEXP}' ", command)
                    self.assertRegex(command, rf" --certificate-oidc-issuer {re.escape(ISSUER)}( |$)")
                    self.assertNotIn("--certificate-identity ", command)
                else:
                    self.assertIn(" --repo oratis/Andromeda ", command)
                    self.assertIn(f" --cert-identity-regex '{IDENTITY_REGEXP}' ", command)
                    self.assertRegex(command, rf" --cert-oidc-issuer {re.escape(ISSUER)}( |$)")
        self.assertIn("cosign verify ghcr.io/oratis/andromeda@sha256:" + "1" * 64, self.notes)
        self.assertIn("cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json", self.notes)
        self.assertNotIn("pre-release", self.notes)

    def test_the_release_job_runs_the_notes_commands_as_printed(self):
        script = release_notes.verification_script(self.notes, release_notes.read_sums(self.sums))
        verify = self.notes.split("\n## Verify\n", 1)[1].split("\n## ", 1)[0]
        for block in re.findall(r"```sh\n(.*?)```", verify, re.S):
            self.assertIn(block.rstrip("\n"), script)
        self.assertEqual(len([c for c in self.commands(script) if c.startswith("gh attestation verify")]), 3)
        self.assertTrue(script.startswith("set -euo pipefail\n"))

    def test_t17_documents_the_same_pins(self):
        doc = (ROOT / "docs/v0.2/dev/T17-tests-ci-release.md").read_text()
        section = doc.split("### 4.10 ", 1)[1].split("\n### ", 1)[0]
        commands = self.commands(section)
        self.assertGreaterEqual(len(commands), 3)
        for command in commands:
            with self.subTest(command=command):
                flag = "--certificate-identity-regexp" if command.startswith("cosign") else "--cert-identity-regex"
                self.assertIn(f" {flag} '{IDENTITY_REGEXP}' ", command)
                self.assertIn(ISSUER, command)

    def test_what_changed_comes_first(self):
        """v0.2.0's notes said what was downloaded and how to verify it, not what
        was in it. A release without that text must not get as far as signing."""
        text = (ROOT / "docs/releases/v0.2.1.md").read_text().strip()
        self.assertTrue(self.notes.startswith(f"Andromeda v0.2.1.\n\n{text}\n\n## Downloads\n"))
        self.assertEqual(release_notes.changes("v0.2.1-rc.1"), text)
        # The version that is released next has its text.
        self.assertTrue(release_notes.changes(f"v{release_tag.cli_version(ROOT)}"))
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "docs/releases").mkdir(parents=True)
            with self.assertRaisesRegex(ValueError, r"docs/releases/v9\.9\.9\.md is missing"):
                release_notes.changes("v9.9.9", tmp)
            for body, why in [("\n", "is empty"), ("## Fixed\n\n## Verify\n", "a section of the generated notes: Verify")]:
                (tmp / "docs/releases/v9.9.9.md").write_text(body)
                with self.subTest(body=body), self.assertRaisesRegex(ValueError, why):
                    release_notes.changes("v9.9.9", tmp)
            with self.assertRaisesRegex(ValueError, "not a release tag"):
                release_notes.changes("v../../x", tmp)

    def test_known_limitations_are_in_the_notes(self):
        """Release item 52: web_fetch is a known limitation, said once, after Verify and
        before what is not in the release yet, with what to use instead."""
        heading = "\n## Known limitations\n"
        self.assertEqual(self.notes.count(heading), 1)
        self.assertLess(self.notes.index("\n## Verify\n"), self.notes.index(heading))
        self.assertLess(self.notes.index(heading), self.notes.index("\n## Not in this release yet\n"))
        known = self.notes.split(heading, 1)[1].split("\n## ", 1)[0]
        for what, why in release_notes.KNOWN_LIMITATIONS:
            self.assertIn(f"- {what}: {why}\n", known)
        self.assertTrue(any("web_fetch" in what for what, _ in release_notes.KNOWN_LIMITATIONS))
        # Remote HTTP MCP is its own limitation (coordinator 2026-12-20).
        self.assertTrue(any("HTTP MCP" in what for what, _ in release_notes.KNOWN_LIMITATIONS))
        self.assertIn("stdio MCP server", known)
        self.assertIn("web_fetch", known)
        self.assertIn("curl", known)
        # Both name the upstream L13 issue they wait for (posted 2026-12-21).
        self.assertEqual(known.count("upstream L13 (https://github.com/oratis/LISA/issues/572)"), 2)
        # Approved network grants never widen LISA's own traffic (release item 56,
        # coordinator 2026-12-20), with the way to let LISA reach a host.
        self.assertTrue(any("LISA's own traffic" in what for what, _ in release_notes.KNOWN_LIMITATIONS))
        self.assertIn("andromeda change propose", known)

    def test_pending_artifacts_name_their_task(self):
        for what, task in release_notes.pending():
            self.assertIn(f"- {what}: {task}\n", self.notes)
        self.assertIn("This is a pre-release.",
                      release_notes.render("v0.2.1-rc.1", True, release_notes.read_sums(self.sums), IMAGES,
                                           sources=SOURCES))

    def test_pending_gates_are_the_registrys(self):
        """The list said "acceptance gates on both architectures (G-P1)" long
        after release.yml ran every enforced gate on both."""
        self.assertNotIn("acceptance gates on both architectures", self.notes)
        [line] = [x for x in self.notes.splitlines() if x.startswith("- acceptance gates")]
        listed = set(re.findall(r"G-[A-Z]\d(?:/[a-z0-9-]+)?", line))
        registry = parts(load_gates(ROOT))
        self.assertEqual(listed, {p["id"] for p in registry if p["milestone"] in ("M1", "M2") and not p["enforced"]})
        self.assertNotIn("G-D3", listed)
        # The gates of later milestones come with their artifact, listed above it.
        self.assertNotIn("G-P1", line)

    def test_no_line_once_every_gate_is_enforced(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = Path(tmp) / "tests/acceptance/gates.toml"
            registry.parent.mkdir(parents=True)
            text = (ROOT / "tests/acceptance/gates.toml").read_text()
            registry.write_text(text.replace("enforced = false", "enforced = true"))
            self.assertEqual(release_notes.pending(Path(tmp)), release_notes.PENDING)
            registry.write_text(re.sub(r'(id = "G-D3"\nmilestone = "M1"\nenforced = )true', r"\1false",
                                       registry.read_text()))
            self.assertEqual(release_notes.pending(Path(tmp))[-1][0].rsplit(": ", 1)[1], "G-D3")

    def test_a_final_release_carries_its_gpl_sources(self):
        """Coordinator, 2026-12-06: final releases wait for T12-14."""
        sums = release_notes.read_sums(self.sums)
        with self.assertRaisesRegex(ValueError, "T12-14"):
            release_notes.render("v0.2.1", False, sums, IMAGES)
        self.assertIn(f"oras pull ghcr.io/oratis/andromeda@{SOURCES['digest']}", self.notes)
        self.assertIn(f"`{SOURCES['ref']}`", self.notes)
        self.assertIn(f"cosign verify ghcr.io/oratis/andromeda@{SOURCES['digest']} \\", self.notes)
        script = release_notes.verification_script(self.notes, sums)
        self.assertIn(f"cosign verify ghcr.io/oratis/andromeda@{SOURCES['digest']}", script)
        for bad in [{"ref": SOURCES["ref"]}, {"ref": "", "digest": SOURCES["digest"]},
                    {"ref": SOURCES["ref"], "digest": "sha256:short"},
                    {"ref": "ghcr.io/evil/andromeda:0.2.0-sources", "digest": SOURCES["digest"]},
                    {"ref": "ghcr.io/oratis/andromeda:0.2.0-cli", "digest": SOURCES["digest"]}]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                release_notes.render("v0.2.1", False, sums, IMAGES, sources=bad)

    def test_every_tag_needs_its_sources(self):
        """Since T12-14 every tag, a pre-release too, carries its sources
        artifact; the snapshot-date text of earlier pre-releases is gone."""
        sums = release_notes.read_sums(self.sums)
        with self.assertRaisesRegex(ValueError, "T12-14"):
            release_notes.render("v0.2.1-rc.1", True, sums, IMAGES)
        notes = release_notes.render("v0.2.1-rc.1", True, sums, IMAGES, sources=SOURCES)
        self.assertIn(f"oras pull ghcr.io/oratis/andromeda@{SOURCES['digest']}", notes)
        self.assertNotIn("snapshot.debian.org", notes)
        self.assertFalse(hasattr(release_notes, "debian_snapshot"))


if __name__ == "__main__":
    unittest.main()
