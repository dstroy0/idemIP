#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Entries of the units that no code of src/ calls, against the register of those that belong to the application.

A unit is a namespace whose entries take a borrow. An entry that nothing in src/ calls is one of two things: a call that
the application makes, or a part of the stack that never runs. The compiler, the suites and the coverage do not show the
difference, because a suite calls the entry itself. test/entries.txt has each entry of the application with its reason.

An entry is called where some file of src/ has `Unit.entry(`, or a call of the function that the table has for it. The
table, the prototype and the definition are not calls. Comments are not code.

    python test/unwired_entries.py

Exits nonzero for an entry that nothing calls and the register does not have, for a line of the register that is not
true any more, and for a tree in which it finds no unit.
"""
import os
import re
import sys

ROOT = os.getcwd()
REGISTER = "test/entries.txt"
COMMENT = re.compile(r"/\*.*?\*/|//[^\n]*", re.S)
TABLE = re.compile(r"EMBED_TABLE_STORAGE (\w+Ns) (\w+) EMBED_UNUSED = \{(.*?)\};", re.S)
MEMBER = re.compile(r"\(\*(?:const\s+)?(\w+)\)\s*\(\s*embed_u8 \*(?:restrict )?work\b")
SETS = re.compile(r"\.(\w+)\s*=\s*(\w+)")
CALL = re.compile(r"\b([A-Za-z]\w*)\s*\.\s*(\w+)\b(?!\s*=[^=])")
FUNCTION = re.compile(r"\b(idemip_\w+)\s*\(")
DEFINITION = re.compile(r"^[A-Za-z_][\w \t\*]*?\b(idemip_\w+)\s*\([^;{]*\)\s*(?:;|\{)", re.M)


def sources():
    """The code of each C file of src/, with no comment."""
    out = {}
    for folder, _, names in os.walk(os.path.join(ROOT, "src")):
        for name in sorted(names):
            if name.endswith((".c", ".h")):
                path = os.path.join(folder, name)
                with open(path, encoding="utf-8") as handle:
                    out[os.path.relpath(path, ROOT).replace(os.sep, "/")] = COMMENT.sub(" ", handle.read())
    return out


def struct_members(text):
    """The entries of each namespace struct that take a borrow."""
    out = {}
    for part in text.split("typedef struct")[1:]:
        end = re.search(r"\}\s*(\w+);", part)
        if end:
            out[end.group(1)] = MEMBER.findall(part[: end.start()])
    return out


def units(files):
    """(unit, entry) to the function of the table."""
    out = {}
    for path, text in files.items():
        if path.endswith(".h"):
            members = struct_members(text)
            for tag, unit, body in TABLE.findall(text):
                functions = dict(SETS.findall(body))
                for entry in members.get(tag, []):
                    out[(unit, entry)] = functions.get(entry, "")
    return out


def calls(files):
    """Each `Unit.entry(`, and each function that a file calls."""
    pairs, functions = set(), set()
    for text in files.values():
        pairs.update(CALL.findall(text))
        named = FUNCTION.findall(text)
        defined = DEFINITION.findall(text)
        functions.update(one for one in set(named) if named.count(one) > defined.count(one))
    return pairs, functions


def register():
    """The entries of the application, each one with its reason."""
    out, reason = {}, ""
    with open(os.path.join(ROOT, REGISTER), encoding="utf-8") as handle:
        for line in handle.read().splitlines():
            if line.startswith("[") and line.endswith("]"):
                reason = line[1:-1]
            elif line.strip() and not line.startswith("#"):
                unit, *entries = line.split()
                for entry in entries:
                    out[(unit, entry)] = reason
    return out


def main():
    files = sources()
    known = units(files)
    if not known:
        print("src/ has no unit that this tool can read")
        return 1
    pairs, functions = calls(files)
    idle = {pair for pair, function in known.items() if pair not in pairs and function not in functions}
    listed = register()
    bad = 0
    for unit, entry in sorted(idle - set(listed)):
        print("%s.%s: no code of src/ calls it, and %s does not have it" % (unit, entry, REGISTER))
        bad += 1
    for unit, entry in sorted(set(listed) - idle):
        why = "src/ calls it" if (unit, entry) in known else "there is no such entry"
        print("%s: %s.%s is there, and %s" % (REGISTER, unit, entry, why))
        bad += 1
    if bad:
        print("\n%d differences between src/ and %s" % (bad, REGISTER))
        return 1
    print("%d entries of units: src/ calls %d, and the application calls %d" % (len(known), len(known) - len(idle), len(idle)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
