#!/usr/bin/env python3
"""Check relative Markdown links in Git-tracked documentation, without a network."""

import os
import re
import subprocess
import sys
import unicodedata
from functools import lru_cache
from html import unescape
from pathlib import Path
from urllib.parse import unquote, urlsplit


FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
HEADING = re.compile(r"^ {0,3}#{1,6}\s+(.*?)\s*#*\s*$")
# Inline links/images and reference definitions carry their destination here.
LINK_START = re.compile(r"(?<!\\)\]\(\s*|^ {0,3}\[[^\]]+\]:[ \t]*")
CODE_SPAN = re.compile(r"(?<!`)(`+)(?!`).*?\1(?!`)")


@lru_cache(maxsize=None)
def lines(path):
    result = []
    fence = ""
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        match = FENCE.match(line)
        if fence:
            if match and match[1].startswith(fence) and not match[2].strip():
                fence = ""
            continue
        if match:
            fence = match[1]
            continue
        result.append((number, line))
    return result


@lru_cache(maxsize=None)
def anchors(path):
    used = set()
    for _, line in lines(path):
        match = HEADING.match(line)
        if not match:
            continue
        # GitHub retains Unicode letters and numbers, drops punctuation and
        # appends a numeric suffix to duplicate generated IDs.
        title = re.sub(r"<[^>]*>", "", unescape(match[1])).lower()
        base = "".join(
            char for char in title
            if char in " -_" or unicodedata.category(char)[0] in "LNM"
        ).replace(" ", "-")
        slug = base
        suffix = 0
        while slug in used:
            suffix += 1
            slug = f"{base}-{suffix}"
        used.add(slug)
    return used


def destinations(line):
    # Hide code spans without changing the offset into the original line.
    masked = CODE_SPAN.sub(lambda m: " " * len(m[0]), line)
    for match in LINK_START.finditer(masked):
        value = line[match.end():]
        if value.startswith("<"):
            end = value.find(">")
            if end >= 0:
                yield value[1:end]
            continue
        depth = 0
        for i, char in enumerate(value):
            if char.isspace() or (char == ")" and depth == 0):
                value = value[:i]
                break
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
        if value:
            yield value


def problem(source, raw):
    url = urlsplit(raw)
    if url.scheme or url.netloc or url.path.startswith("/"):
        return None
    target = source if not url.path else source.parent / unquote(url.path)
    if not target.exists():
        return "missing target"
    if target.is_dir():
        target /= "README.md"
    if url.fragment and target.suffix.lower() == ".md" and target.is_file():
        if unquote(url.fragment) not in anchors(target.resolve()):
            return "missing heading"
    return None


def main():
    root = Path(subprocess.check_output(
        ["git", "rev-parse", "--show-toplevel"], text=True
    ).strip())
    tracked = subprocess.check_output(["git", "ls-files", "-z", "--", "*.md"], cwd=root)
    paths = [Path(os.fsdecode(name)) for name in tracked.split(b"\0") if name]
    errors = 0
    for path in paths:
        source = root / path
        for number, line in lines(source):
            for link in destinations(line):
                error = problem(source, link)
                if error:
                    print(f"{path}:{number}: {error}: {link}", file=sys.stderr)
                    errors += 1
    print(f"Checked {len(paths)} Markdown files, found {errors} broken links.")
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())
