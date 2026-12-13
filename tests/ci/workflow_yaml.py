"""Load the YAML subset the workflows in .github/ use, with the standard library only.

CI runs these tests with the runner's system Python, which has no YAML module.
This loader covers what the workflows and the composite actions here are
written with: block mappings and sequences, plain and quoted scalars, block
scalars (`|`, `>` with chomping indicators), comments, and flow sequences and
mappings that open and close on one line. Anything else (anchors, aliases,
tags, multi-line flow collections, multi-line plain scalars, several
documents) raises YamlSubsetError instead of being read wrongly: a test must
never pass on a document it misread.

Plain scalars resolve as YAML 1.2's core schema does for the cases that occur
here: true/false, null/~/empty, and decimal integers. Keys stay strings, so
`on:` is the key "on" (as GitHub reads it), not a boolean.
"""

import re

__all__ = ["YamlSubsetError", "load"]


class YamlSubsetError(ValueError):
    pass


_KEY = re.compile(r"""(?P<key>"(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s"'#\[\]{},&*!|>%@`?-][^#]*?|-[^\s#][^#]*?)\s*:(?=\s|$)""")
_BLOCK_HEADER = re.compile(r"^([|>])([+-]?)([1-9]?)([+-]?)\s*(?:#.*)?$")


class _Line:
    __slots__ = ("number", "indent", "text", "problem")

    def __init__(self, number, indent, text, problem=None):
        self.number = number
        self.indent = indent
        self.text = text
        # Refused when the line is read as structure; inside a block scalar it is just text.
        self.problem = problem


def load(text):
    raw = text.splitlines()
    lines = []
    for number, line in enumerate(raw, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        problem = None
        if "\t" in line[: len(line) - len(line.lstrip(" \t"))]:
            problem = "tab in indentation"
        elif stripped in ("---", "...") or stripped.startswith("%"):
            problem = "directives and document markers are not supported"
        lines.append(_Line(number, len(line) - len(line.lstrip(" ")), line.strip(" "), problem))
    if not lines:
        return None
    parser = _Parser(raw, lines)
    value, index = parser.block(0, lines[0].indent)
    if index != len(lines):
        raise YamlSubsetError(f"line {lines[index].number}: {lines[index].problem or 'unexpected indentation'}")
    return value


class _Parser:
    def __init__(self, raw, lines):
        self.raw = raw
        self.lines = lines

    def check(self, index):
        line = self.lines[index]
        if line.problem:
            raise self.error(index, line.problem)
        return line

    def error(self, index, message):
        number = self.lines[index].number if index < len(self.lines) else len(self.raw)
        return YamlSubsetError(f"line {number}: {message}")

    def block(self, index, indent):
        line = self.check(index)
        if line.indent != indent:
            raise self.error(index, "unexpected indentation")
        if _is_item(line.text):
            return self.sequence(index, indent)
        return self.mapping(index, indent)

    def sequence(self, index, indent):
        items = []
        while index < len(self.lines) and self.lines[index].indent == indent and _is_item(self.lines[index].text):
            line = self.check(index)
            rest = line.text[1:]
            content = rest.lstrip(" ")
            if not content or content.startswith("#"):
                value, index = self.nested(index + 1, indent, allow_sibling_sequence=False)
                items.append(value)
                continue
            column = indent + 1 + (len(rest) - len(content))
            if _is_item(content) or _KEY.match(content):
                # "- key: value" or "- - x": the item is a block that starts on this line.
                self.lines[index] = _Line(line.number, column, content)
                value, index = self.block(index, column)
                items.append(value)
                continue
            value, index = self.value(index, content, indent)
            items.append(value)
        if index < len(self.lines) and self.lines[index].indent > indent:
            raise self.error(index, "unexpected indentation")
        return items, index

    def mapping(self, index, indent):
        result = {}
        while index < len(self.lines) and self.lines[index].indent == indent:
            line = self.check(index)
            if _is_item(line.text):
                raise self.error(index, "a sequence item where a mapping key was expected")
            match = _KEY.match(line.text)
            if not match:
                raise self.error(index, "expected `key: value`")
            key = match["key"]
            if key[0] in "\"'":
                key = _quoted(key, self.error(index, "bad quoted key"))
            if key in result:
                raise self.error(index, f"duplicate key {key!r}")
            content = line.text[match.end():].lstrip(" ")
            if not content or content.startswith("#"):
                value, index = self.nested(index + 1, indent, allow_sibling_sequence=True)
            else:
                value, index = self.value(index, content, indent)
            result[key] = value
        if index < len(self.lines) and self.lines[index].indent > indent:
            raise self.error(index, "unexpected indentation")
        return result, index

    def nested(self, index, indent, allow_sibling_sequence):
        """The value of a key or item whose content starts on the next line."""
        if index < len(self.lines):
            line = self.lines[index]
            if line.indent > indent:
                return self.block(index, line.indent)
            if allow_sibling_sequence and line.indent == indent and _is_item(line.text):
                return self.sequence(index, indent)
        return None, index

    def value(self, index, content, indent):
        """A value that starts on line `index` after a key or a dash."""
        if content[0] in "&*!":
            raise self.error(index, "anchors, aliases and tags are not supported")
        if content[0] in "|>":
            return self.block_scalar(index, content, indent)
        if content[0] in "[{":
            value, end = _Flow(content, lambda message: self.error(index, message)).parse()
            _only_comment(content[end:], lambda: self.error(index, "text after a flow collection"))
            return value, self.after_scalar(index + 1, indent)
        if content[0] in "\"'":
            end = _quoted_end(content)
            if end is None:
                raise self.error(index, "unterminated or multi-line quoted scalar")
            _only_comment(content[end:], lambda: self.error(index, "text after a quoted scalar"))
            return _quoted(content[:end], self.error(index, "bad quoted scalar")), self.after_scalar(index + 1, indent)
        plain = re.split(r"\s#", content, maxsplit=1)[0].rstrip()
        return _resolve(plain), self.after_scalar(index + 1, indent)

    def after_scalar(self, index, indent):
        if index < len(self.lines) and self.lines[index].indent > indent:
            raise self.error(index, "multi-line plain scalars and continuation lines are not supported")
        return index

    def block_scalar(self, index, content, indent):
        header = _BLOCK_HEADER.match(content)
        if not header:
            raise self.error(index, "bad block scalar header")
        style, chomp1, digit, chomp2 = header.groups()
        if chomp1 and chomp2:
            raise self.error(index, "bad block scalar header")
        chomp = chomp1 or chomp2
        number = self.lines[index].number  # 1-based; raw[number] is the next line
        body = []
        while number < len(self.raw):
            line = self.raw[number]
            if line.strip() and len(line) - len(line.lstrip(" ")) <= indent:
                break
            body.append(line)
            number += 1
        if digit:
            block_indent = indent + int(digit)
        else:
            first = next((line for line in body if line.strip()), None)
            block_indent = len(first) - len(first.lstrip(" ")) if first is not None else indent + 1
        lines = []
        for line in body:
            if not line.strip():
                lines.append("")
            elif len(line) - len(line.lstrip(" ")) < block_indent:
                raise self.error(index, "a block scalar line indented less than its first line")
            else:
                lines.append(line[block_indent:])
        # Skip the logical lines the block scalar consumed.
        next_index = index + 1
        while next_index < len(self.lines) and self.lines[next_index].number <= number:
            next_index += 1
        return _block_text(style, chomp, lines), next_index


def _is_item(text):
    return text == "-" or text.startswith("- ")


def _only_comment(rest, error):
    rest = rest.strip()
    if rest and not rest.startswith("#"):
        raise error()


def _quoted_end(text):
    quote = text[0]
    i = 1
    while i < len(text):
        c = text[i]
        if quote == '"' and c == "\\":
            i += 2
            continue
        if c == quote:
            if quote == "'" and i + 1 < len(text) and text[i + 1] == "'":
                i += 2
                continue
            return i + 1
        i += 1
    return None


_ESCAPES = {"n": "\n", "t": "\t", "\\": "\\", '"': '"', "/": "/", "0": "\0", " ": " ", "r": "\r"}


def _quoted(token, error):
    if token[0] == "'":
        return token[1:-1].replace("''", "'")
    out = []
    i = 1
    while i < len(token) - 1:
        c = token[i]
        if c == "\\":
            i += 1
            if token[i] not in _ESCAPES:
                raise error
            out.append(_ESCAPES[token[i]])
        else:
            out.append(c)
        i += 1
    return "".join(out)


def _resolve(plain):
    if plain in ("", "~", "null", "Null", "NULL"):
        return None
    if plain in ("true", "True", "TRUE"):
        return True
    if plain in ("false", "False", "FALSE"):
        return False
    if re.fullmatch(r"[-+]?[0-9]+", plain):
        return int(plain)
    return plain


def _block_text(style, chomp, lines):
    """Join a block scalar's lines (indentation removed) as YAML does."""
    end = len(lines)
    while end and not lines[end - 1]:
        end -= 1
    core, trailing = lines[:end], lines[end:]
    chunks = []
    i = 0
    breaks = []
    while i < len(core) and not core[i]:
        breaks.append("\n")
        i += 1
    while i < len(core):
        chunks.extend(breaks)
        line = core[i]
        i += 1
        leading_non_space = not line.startswith((" ", "\t"))
        chunks.append(line)
        breaks = []
        while i < len(core) and not core[i]:
            breaks.append("\n")
            i += 1
        if i < len(core):
            if style == ">" and leading_non_space and not core[i].startswith((" ", "\t")):
                if not breaks:
                    chunks.append(" ")
            else:
                chunks.append("\n")
    if core and chomp != "-":
        chunks.append("\n")
    if chomp == "+":
        chunks.extend("\n" for _ in trailing)
    return "".join(chunks)


class _Flow:
    """A flow collection that opens and closes on one line."""

    def __init__(self, text, error):
        self.text = text
        self.error = error
        self.pos = 0

    def parse(self):
        value = self.node()
        return value, self.pos

    def skip(self):
        while self.pos < len(self.text) and self.text[self.pos] == " ":
            self.pos += 1

    def node(self):
        self.skip()
        if self.pos >= len(self.text):
            raise self.error("unterminated flow collection (multi-line flow is not supported)")
        c = self.text[self.pos]
        if c == "[":
            return self.collection("]", self.node)
        if c == "{":
            return self.collection("}", self.pair)
        if c in "\"'":
            end = _quoted_end(self.text[self.pos:])
            if end is None:
                raise self.error("unterminated quoted scalar")
            token = self.text[self.pos:self.pos + end]
            self.pos += end
            return _quoted(token, self.error("bad quoted scalar"))
        if c in "&*!#":
            raise self.error("anchors, aliases, tags and comments inside flow collections are not supported")
        start = self.pos
        while self.pos < len(self.text) and self.text[self.pos] not in ",]}[{":
            if self.text[self.pos] == ":" and (self.pos + 1 == len(self.text) or self.text[self.pos + 1] in " ,]}"):
                break
            self.pos += 1
        if self.pos < len(self.text) and self.text[self.pos] in "[{":
            raise self.error("a bracket inside a plain flow scalar")
        return _resolve(self.text[start:self.pos].strip())

    def pair(self):
        key = self.node()
        if not isinstance(key, (str, int, bool)) and key is not None:
            raise self.error("complex flow mapping key")
        self.skip()
        if self.pos >= len(self.text) or self.text[self.pos] != ":":
            raise self.error("expected `:` in a flow mapping")
        self.pos += 1
        return str(key) if not isinstance(key, str) else key, self.node()

    def collection(self, close, element):
        self.pos += 1
        items = []
        self.skip()
        if self.pos < len(self.text) and self.text[self.pos] == close:
            self.pos += 1
            return {} if close == "}" else []
        while True:
            items.append(element())
            self.skip()
            if self.pos >= len(self.text):
                raise self.error("unterminated flow collection (multi-line flow is not supported)")
            c = self.text[self.pos]
            self.pos += 1
            if c == close:
                break
            if c != ",":
                raise self.error(f"expected `,` or `{close}`")
        if close == "}":
            result = {}
            for key, value in items:
                if key in result:
                    raise self.error(f"duplicate key {key!r}")
                result[key] = value
            return result
        return items
