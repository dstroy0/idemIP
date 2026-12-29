#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Each public entry whose one operand is the borrow of its unit, from the headers of src/, for test_refusals.

  refusals.py <src> <out>

It writes a header with a table: the entry, its name, the octets of its borrow, the place of its operand block, what reads its
status, and the entry that makes the borrow good. A row has the feature switches of the prototype around it, so each build has
the entries that it compiles. A new entry is in the table with no line from a person, so an entry with no check of its borrow
fails the suite.
"""
import os
import re
import sys

PROTOTYPE = re.compile(r"^void (idemip_\w+)\(embed_u8 \*(?:restrict )?work\);")
BLOCK = re.compile(r"^#define IDEMIP_(\w+)_IO\(")


def rows_of(text):
    """(the unit, [(the entry, the switches around it)]) of one header. The include guard is no switch."""
    unit, rows, ahead = "", [], []
    for line in text.splitlines():
        word = re.match(r"#(if|ifdef|ifndef|elif|else|endif)\b\s*(.*)", line)
        if word:
            what, test = word.group(1), re.sub(r"\s*//.*", "", word.group(2))
            if what == "endif":
                ahead.pop()
            elif what in ("else", "elif"):
                ahead[-1] = "!(%s)" % ahead[-1] + (" && (%s)" % test if what == "elif" else "")
            else:
                ahead.append({"if": test, "ifdef": "defined(%s)" % test, "ifndef": "!defined(%s)" % test}[what])
            continue
        block = BLOCK.match(line)
        if block and not unit:
            unit = block.group(1)
        entry = PROTOTYPE.match(line)
        if entry:
            rows.append((entry.group(1), [one for one in ahead if not re.fullmatch(r"!defined\(IDEMIP_\w+_H\)", one)]))
    return unit, rows


def starter(rows):
    """The entry that makes a borrow good: the clear or the reset of the unit, or its bind where it has none of them."""
    names = [entry for entry, _ in rows]
    for end in ("_clear", "_reset", "_bind"):
        found = [one for one in names if one.endswith(end)]
        if found:
            return min(found, key=len)
    return ""


def headers(source):
    """(the path under the tree, the text) of each header."""
    out = []
    for where, _, names in os.walk(source):
        for name in names:
            if name.endswith(".h"):
                with open(os.path.join(where, name), encoding="utf-8") as handle:
                    out.append((os.path.relpath(os.path.join(where, name), os.path.dirname(source)).replace(os.sep, "/"), handle.read()))
    return sorted(out)


def written(source):
    """The text of the header, and the entries of a unit with no operand block, which the table cannot have."""
    includes, readers, table, apart = [], [], [], []
    for path, text in headers(source):
        unit, rows = rows_of(text)
        if not rows:
            continue
        if not unit:
            apart += [entry for entry, _ in rows]
            continue
        includes.append('#include "%s"\n' % path)
        common = [one for one in rows[0][1] if all(one in switches for _, switches in rows)]
        gate = " && ".join("(%s)" % one for one in common) or "1"
        name = unit.lower()
        readers.append("#if %s\nstatic IdemIpStatus status_of_%s(embed_u8 *w)\n{\n    return IDEMIP_%s_IO(w)->status;\n}\n#endif\n" % (gate, name, unit))
        for entry, switches in rows:
            table.append("#if %s\n    {%s, \"%s\", status_of_%s, IDEMIP_%s_BORROW, IDEMIP_%s_OFF_IO,\n     EMBED_SIZEOF(*IDEMIP_%s_IO((embed_u8 *)0)), %s},\n#endif\n" % (
                " && ".join("(%s)" % one for one in switches) or "1", entry, entry, name, unit, unit, unit,
                starter(rows)))
    return "// Written by test/refusals.py.\n" + "".join(includes) + "\n" + "".join(readers) + "\nstatic const Refusal g_refusals[] = {\n" + "".join(table) + "};\n", apart


def main():
    source, out = sys.argv[1:]
    text, _ = written(os.path.abspath(source))
    with open(out, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
