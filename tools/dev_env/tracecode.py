# idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The items of a C file and the theorems of a Lean file: where each one is, its name, and the hash of its code.

An item is a function, a prototype, a macro, a data object or a type, as clang-format writes them. The hash is of the
tokens, so a comment or a space does not change it. tracematrix.py uses this.
"""
import collections
import hashlib
import re

Item = collections.namedtuple("Item", "first last kind name text")

COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'", re.S)
TOKEN = re.compile(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|\w+|[^\w\s]")
DEFINE = re.compile(r"^\s*#\s*define\s+(\w+)")
CALL = re.compile(r"(\w+)\s*\(")
OBJECT = re.compile(r"(\w+)\s*(?:\[[^\]]*\]\s*)*(?:=|;)")
# A marker of the compiler or of the linkage is no declaration.
MARKER = re.compile(r"^[A-Z][A-Z_0-9]*(?:\([^()]*\))?$")
TABLE = re.compile(r"\b(\w+Ns)\s+\w+[^={;]*=\s*\{(.*?)\};", re.S)
MEMBER = re.compile(r"\.(\w+)\s*=\s*(\w+)")
THEOREM = re.compile(r"(?:/--(?P<doc>.*?)-/\s*)?(?:@\[[^\]]*\]\s*)?^(?:theorem|lemma)\s+(?P<name>[\w.']+)(?P<body>.*?)(?=\n\s*\n|\Z)", re.S | re.M)


def bare(text):
    """The text with a space for each comment, and each line where it was."""
    return COMMENT.sub(lambda m: re.sub(r"[^\n]", "", m.group(0)) or " " if m.group(0)[0] == "/" else m.group(0), text)


def items(text):
    """Each item at the top level of a C file."""
    lines = bare(text).split("\n")
    out = []
    i = 0
    while i < len(lines):
        line = lines[i]
        first = i
        define = DEFINE.match(line)
        if define or line.lstrip().startswith("#"):
            while lines[i].rstrip().endswith("\\") and i + 1 < len(lines):
                i += 1
            if define:
                out.append(Item(first + 1, i + 1, "macro", define.group(1), "\n".join(lines[first : i + 1])))
            i += 1
            continue
        if not line.strip() or line[0].isspace() or MARKER.match(line.rstrip()):
            i += 1
            continue
        opened = False
        while i < len(lines):
            opened = opened or "{" in lines[i]
            if lines[i].startswith("}") or (not opened and lines[i].rstrip().endswith(";")):
                break
            # An initializer can end on the line that opens it. A function has such lines inside its body.
            if opened and lines[i].rstrip().endswith("};") and "=" in "\n".join(lines[first : i + 1]).split("{", 1)[0]:
                break
            i += 1
        whole = "\n".join(lines[first : i + 1])
        kind, name = classify(whole)
        out.append(Item(first + 1, min(i, len(lines) - 1) + 1, kind, name, whole))
        i += 1
    return out


def classify(whole):
    """(kind, name) of one declaration."""
    head = whole.split("{", 1)[0]
    if re.match(r"(?:typedef|struct|enum|union)\b", whole):
        return "type", ""
    if whole.startswith("EMBED_ENUM"):
        return "type", ""
    if whole.startswith("EMBED_STATIC_ASSERT"):
        return "assert", ""
    call = CALL.search(head)
    if "=" not in head and call:
        return ("function" if "{" in whole else "prototype"), call.group(1)
    found = OBJECT.search(re.sub(r"\bEMBED_UNUSED\b", "", head))
    return "data", found.group(1) if found else ""


def entries(text):
    """(namespace type, entry) of each namespace table, with the function that the entry has."""
    out = {}
    for table in TABLE.finditer(bare(text)):
        for entry, function in MEMBER.findall(table.group(2)):
            out[(table.group(1), entry)] = function
    return out


def theorems(text):
    """(line, comment, name, statement and proof) of each theorem of a Lean file."""
    for m in THEOREM.finditer(text):
        line = text.count("\n", 0, m.start("name")) + 1
        yield line, m.group("doc") or "", m.group("name"), m.group("name") + m.group("body")


def changed_name(text):
    """The text with one letter more in its first name, so a change of a signature alone."""
    return re.sub(r"\b([A-Za-z_]\w*)", r"\1x", text, count=1)


def digest(texts):
    joined = "\x00".join(" ".join(TOKEN.findall(t)) for t in texts)
    return hashlib.sha256(joined.encode()).hexdigest()[:12]


class Unit:
    """The functions, the macros and the data of one C file, by name."""

    def __init__(self, text):
        self.items = items(text)
        self.parts = collections.defaultdict(list)
        self.kinds = {}
        self.static = set()
        for item in self.items:
            if item.kind in ("function", "macro", "data") and item.name:
                self.parts[item.name].append(item.text)
                self.kinds[item.name] = item.kind
                if item.kind == "function" and re.match(r"static\b|EMBED_INLINE\b", item.text):
                    self.static.add(item.name)
        self.calls = {n: set(TOKEN.findall(" ".join(t))) & self.static for n, t in self.parts.items()}

    def helpers(self, name):
        """Each static function that @p name calls, and that those call."""
        whole, ahead = {name}, [name]
        while ahead:
            more = self.calls[ahead.pop()] - whole
            whole |= more
            ahead += more
        return whole - {name}

    def own_hash(self, name):
        """The hash of one item alone."""
        return digest(self.parts[name])

    def hash(self, name):
        """The hash of an item with its helpers."""
        return digest([t for n in [name] + sorted(self.helpers(name)) for t in self.parts[n]])

    def at(self, first, last):
        """The item that a comment on the lines @p first to @p last belongs to: the one around it, or the one below it."""
        for item in self.items:
            if item.first <= last and first <= item.last:
                return item
            if item.first > last:
                return item
        return None
