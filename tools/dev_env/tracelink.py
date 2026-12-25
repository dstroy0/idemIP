#!/usr/bin/env python3
# idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Links of clauses to functions and to cases, from a table.

A table is a Python file with DOCUMENT, LINKS and DECISIONS. A link is (clause, quotation, functions, cases), and each
function or case is "file:name". The tool puts the quotation above each of them. A decision is (clause, reason, part), and
its part is "caller", "not-applicable" or "deviation". The clauses and their hashes come from tracematrix.py --open.

    python tools/dev_env/tracelink.py build/rfc9868.py
"""

import importlib.util
import re
import sys
import textwrap

WIDTH = 120
LEAD = "// RFC "


def noted(text, name, note):
    """The text with the note at the end of the comment above the definition of NAME."""
    lines = text.split("\n")
    at = None
    pattern = re.compile(r"^(?:[A-Za-z_][\w \*]*?[ \*])?%s\(" % re.escape(name))
    macro = re.compile(r"^#define %s\b" % re.escape(name))
    for i, line in enumerate(lines):
        if macro.match(line):
            at = i
            break
        if pattern.match(line) and not line.rstrip().endswith(";"):
            j = i
            while j + 1 < len(lines) and "{" not in lines[j] and not lines[j].rstrip().endswith(";"):
                j += 1
            if lines[j].rstrip().endswith(";") and "{" not in lines[j]:
                continue
            at = i
            break
    assert at is not None, name
    above = at - 1
    if macro.match(lines[at]) and lines[above].startswith("#ifndef"):
        at, above = above, above - 1
    if above >= 0 and lines[above].startswith("//"):
        first = above
        while first > 0 and lines[first - 1].startswith("//"):
            first -= 1
        old = " ".join(line[2:].strip() for line in lines[first:above + 1])
        if note.strip() in old:
            return text
        # The links are a paragraph of their own, with one line or more for each.
        wrapped = textwrap.wrap(note, WIDTH - 3, break_long_words=False, break_on_hyphens=False)
        links = "//" in lines[first:above + 1] and lines[above + 1 - lines[first:above + 1][::-1].index("//")].startswith(LEAD)
        lines[above + 1:above + 1] = ([] if links else ["//"]) + ["// " + part for part in wrapped]
    elif above >= 0 and lines[above].strip().endswith("*/"):
        wrapped = textwrap.wrap(note, WIDTH - 3, break_long_words=False, break_on_hyphens=False)
        if lines[above].strip() == "*/":
            lines[above:above] = [" *"] + [" * " + part for part in wrapped]
        else:
            lines[at:at] = ["// " + part for part in wrapped]
    else:
        wrapped = textwrap.wrap(note, WIDTH - 3, break_long_words=False, break_on_hyphens=False)
        lines[at:at] = ["// " + part for part in wrapped]
    return "\n".join(lines)


def main():
    spec = importlib.util.spec_from_file_location("table", sys.argv[1])
    table = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(table)
    texts = {}

    def put(where, note):
        name, item = where.split(":")
        if name not in texts:
            with open(name, encoding="utf-8", newline="") as handle:
                texts[name] = handle.read()
        texts[name] = noted(texts[name], item, note)

    for clause, quote, functions, cases in table.LINKS:
        section = clause.split("-")[0]
        note = "RFC %s sec %s: \"%s\"" % (table.DOCUMENT, section, quote)
        for where in functions + cases:
            put(where, note)
    hashes = {}
    register = "tools/dev_env/tracematrix.txt"
    with open(register, encoding="utf-8", newline="") as handle:
        text = handle.read()
    for row in text.split("\n"):
        part = row.split(" ")
        if len(part) == 2 and part[0].startswith("RFC%s-" % table.DOCUMENT):
            hashes[part[0]] = part[1]
    for part in ("caller", "not-applicable", "deviation"):
        rows = []
        for clause, reason, where in table.DECISIONS:
            whole = "RFC%s-%s" % (table.DOCUMENT, clause)
            if where == part and "\n%s " % whole not in text.split("\n[review]")[0].split("\n[section]")[-1]:
                assert whole in hashes, whole
                rows.append("%s %s %s" % (whole, hashes[whole], reason))
        head = text.index("\n[%s]\n" % part)
        end = text.index("\n[", head + 2)
        text = text[:head] + text[head:end].rstrip("\n") + "\n" + "".join(row + "\n" for row in rows) + text[end:]
    for name, new in texts.items():
        with open(name, "w", encoding="utf-8", newline="") as handle:
            handle.write(new)
    with open(register, "w", encoding="utf-8", newline="") as handle:
        handle.write(text)
    print("%d files, %d links, %d decisions" % (len(texts), len(table.LINKS), len(table.DECISIONS)))


if __name__ == "__main__":
    main()
