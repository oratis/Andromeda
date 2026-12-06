"""Check tracked source and deployment configuration for compiled-in install paths."""

import os
import re
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
PREFIX = re.compile(r"/(?:var/(?:lib|db|run)|run|usr/(?:local/)?(?:lib|s?bin)|(?:usr/local/)?etc)/andromeda")
# These deploy the Linux defaults. The unit's token and state bindings are also
# checked against the Rust compatibility constants by the service-contract test.
EXEMPT = {
    Path("crates/andromeda-core/src/paths.rs"),
    Path("images/linux/Containerfile"),
    Path("images/linux/config/lisa.sh"),
    Path("images/linux/vm/rootfs/usr/lib/systemd/system/andromedad.service"),
}
# This Linux Ring 0 data records the protected install roots themselves.
# Only these three declarations can contain literal layout paths. A Rust
# regression checks them against Paths::for_layout(LinuxFhs).
RING0_FILE = Path("crates/andromeda-policy/builtin/builtin.toml")
RING0_ROOT = re.compile(
    r'^\s*\{\s*id\s*=\s*"([^"]+)"\s*,\s*roots\s*=\s*\[\s*"([^"]+)"\s*\]\s*,'
    r'\s*access\s*=\s*"([^"]+)"\s*\}\s*,?\s*$'
)
RING0_DECLARATIONS = {
    ("deploy_config", "/etc/andromeda", "any"),
    ("kernel_install", "/usr/lib/andromeda", "write"),
    ("runtime_dir", "/run/andromeda", "any"),
}
# Skip a Rust unit-test module, including nested blocks. Strings and comments
# are tokens so braces and #[cfg(test)] text inside them cannot start or end a module.
RUST_TOKENS = re.compile(
    r'(?P<comment>//[^\n]*|/\*.*?\*/)|(?P<raw>(?:br|r)(?P<hash>\#*)".*?"(?P=hash))'
    r'|(?P<string>"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\\n])\')'
    r'|(?P<test>(?:\#\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*'
    r'|\#\[(?:test|tokio::test)\]\s*(?:async\s+)?fn\s+\w+\s*\([^;{}]*?\)[^;{}]*?)\{)'
    r'|(?P<open>\{)|(?P<close>\})', re.DOTALL
)


def rust_production(text):
    pieces = []
    depth = 0
    last = 0
    for token in RUST_TOKENS.finditer(text):
        if token.lastgroup == "test":
            if depth == 0:
                pieces.append(text[last:token.start()])
                last = token.start()
            depth += 1
        elif depth and token.lastgroup == "open":
            depth += 1
        elif depth and token.lastgroup == "close":
            depth -= 1
            if depth == 0:
                pieces.append("\n" * text.count("\n", last, token.end()))
                last = token.end()
    return "".join(pieces) + text[last:]


def violations(path, text):
    if (path in EXEMPT or path.suffix == ".md" or "tests" in path.parts
            or path.is_relative_to("docs")
            or path.is_relative_to("integrations/lisa/conformance")):
        return []
    if not PREFIX.search(text):
        return []
    if path.suffix == ".rs":
        text = rust_production(text)
    failures = []
    for n, line in enumerate(text.splitlines(), 1):
        match = PREFIX.search(line)
        if not match:
            continue
        declaration = RING0_ROOT.fullmatch(line) if path == RING0_FILE else None
        if declaration and declaration.groups() in RING0_DECLARATIONS:
            continue
        failures.append(f"{path}:{n}: {match.group()}")
    return failures


def main():
    paths = subprocess.check_output(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"], cwd=ROOT
    ).split(b"\0")
    failures = []
    for name in filter(None, paths):
        path = Path(os.fsdecode(name))
        file = ROOT / path
        if not file.is_file() or file.is_symlink():
            continue
        data = file.read_bytes()
        if b"\x00" in data:
            continue
        failures.extend(violations(path, data.decode(errors="replace")))
    if failures:
        print("Resolve installation paths through andromeda_core::paths:", *failures,
              sep="\n", file=sys.stderr)
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main())
