#!/usr/bin/env python3
# idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Pad every pipe table in a Markdown file so each column is as wide as its widest cell.

    python tools/dev_env/mdtable.py README.md
"""

import sys


def pad(rows):
    cells = [[c.strip() for c in r.strip().strip("|").split("|")] for r in rows]
    widths = [0] * len(cells[0])
    for i, row in enumerate(cells):
        if i == 1:
            continue
        for j, c in enumerate(row):
            widths[j] = max(widths[j], len(c))
    out = []
    for i, row in enumerate(cells):
        if i == 1:
            out.append("| " + " | ".join("-" * w for w in widths) + " |\n")
        else:
            out.append("| " + " | ".join(c.ljust(w) for c, w in zip(row, widths)) + " |\n")
    return out


def main(path):
    with open(path, encoding="utf-8", newline="") as f:
        lines = f.readlines()
    result = []
    block = []
    for line in lines + [""]:
        if line.startswith("|"):
            block.append(line)
            continue
        if block:
            result.extend(pad(block))
            block = []
        result.append(line)
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.writelines(result)


if __name__ == "__main__":
    main(sys.argv[1])
