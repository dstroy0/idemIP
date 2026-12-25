#!/usr/bin/env python3
# idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The change of each function that `tracematrix.py --check` names, between a commit and the tree.

A person reads it before --review accepts a function that changed alone.

    python tools/dev_env/tracematrix.py --check > build/check.out
    python tools/dev_env/tracediff.py HEAD~1 build/check.out
"""

import difflib
import re
import subprocess
import sys

import tracecode

base = sys.argv[1]
with open(sys.argv[2], encoding="utf-8") as handle:
    named = re.findall(r"^(\S+):(\w+) changed, and its evidence", handle.read(), re.M)


def body(text, name):
    found = [item for item in tracecode.items(text) if item.name == name]
    lines = text.split("\n")
    return "\n".join("\n".join(lines[item.first - 1:item.last]) for item in found).split("\n") if found else []


for path, name in named:
    old = subprocess.run(["git", "show", "%s:%s" % (base, path)], capture_output=True, text=True, encoding="utf-8",
                         check=False).stdout
    with open(path, encoding="utf-8") as handle:
        new = handle.read()
    print("=== %s:%s" % (path, name))
    for line in list(difflib.unified_diff(body(old, name), body(new, name), lineterm="", n=2))[2:]:
        print(line)
