#!/usr/bin/env python3
# idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Bring docs/learn/RFC/README.md's table and count in line with the vendored rfc*.txt files.

Each title missing from the table is read out of its document: the first block of text after the
block that holds "Request for Comments".

    python tools/dev_env/rfclist.py docs/learn/RFC
"""
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])
readme_path = root / "README.md"
readme = readme_path.read_text(encoding="utf-8")
rows = {m.group(1): m.group(0) for m in re.finditer(r"^\| \[(\d+)\]\(rfc\d+\.txt\) \| .* \|$", readme, re.M)}


def blocks(lines):
    block = []
    for line in lines:
        text = line.strip().lstrip("\ufeff")
        if text:
            block.append(text)
        elif block:
            yield block
            block = []
    if block:
        yield block


files = sorted(root.glob("rfc*.txt"), key=lambda p: int(p.stem[3:]))
for path in files:
    num = path.stem[3:]
    if num in rows:
        continue
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    seen_header = False
    title = None
    for block in blocks(lines):
        if any("Request for Comments" in b for b in block):
            seen_header = True
            continue
        if seen_header:
            title = " ".join(block)
            break
    rows[num] = "| [%s](rfc%s.txt) | %s |" % (num, num, title)
    print(rows[num])

table = "\n".join(rows[k] for k in sorted(rows, key=int))
head, _, rest = readme.partition("| RFC | Title |\n| --- | --- |\n")
head = re.sub(r"^\d+ documents\.$", "%d documents." % len(files), head, flags=re.M)
readme_path.write_text(head + "| RFC | Title |\n| --- | --- |\n" + table + "\n", encoding="utf-8", newline="\n")
