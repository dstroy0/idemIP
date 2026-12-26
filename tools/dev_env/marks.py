#!/usr/bin/env python3
# idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The marks that take code of src/ out of the coverage: each one has a reason, and hides something.

A line with GCOVR_EXCL is not in the count, so a coverage of 100 % is of the code with no mark. DO-178C sec 6.4.4.3 has
code that no test reaches explained, and so each mark needs a comment in its function, or above it, that says "not
measured" and why. With a report of gcovr this tool also finds each mark that hides nothing, and it prints how much the
marks hide.

    python tools/dev_env/marks.py
    python tools/dev_env/marks.py --report coverage.json --report conditions.json

A mark is idle where the suites take the whole line in each report. Two compilers can count one line in two ways, so one
report alone does not decide it. Exits nonzero for a mark with no reason, and for an idle one.
"""
import argparse
import collections
import json
import os
import re
import sys

ROOT = os.getcwd()
MARK = re.compile(r"GCOVR_EXCL_(?:BR_)?(?:LINE|START)")
STOP = re.compile(r"GCOVR_EXCL_(?:BR_)?STOP")
REASON = re.compile(r"\b(?:not|neither|none|nor|no|only one arm of it)\b[^.]{0,120}?\bmeasured|out\s+of\s+the\s+measurement", re.I)


def comments(lines, index):
    """The comments of the function around a line, from the ones above the function to the line."""
    first = index
    while first > 0 and lines[first] != "{":
        first -= 1
    top = first
    while top > 0 and (lines[top - 1].startswith(("//", "/*", " *")) or re.match(r"\w[^;]*$|\s+\S.*[,)]$", lines[top - 1])):
        top -= 1
    out = []
    for line in lines[top : index + 1]:
        at = line.find("//")
        text = line[at + 2 :] if at >= 0 else line.lstrip(" *") if line.startswith((" *", "/*")) else ""
        out.append(re.sub(r"GCOVR_EXCL\w*", "", text).strip())
    return " ".join(one for one in out if one)


def sources():
    for folder, _, names in os.walk(os.path.join(ROOT, "src")):
        for name in sorted(names):
            if name.endswith((".c", ".h")):
                path = os.path.join(folder, name)
                with open(path, encoding="utf-8") as handle:
                    yield os.path.relpath(path, ROOT).replace(os.sep, "/"), handle.read().split("\n")


def marks():
    """(file, line) of each mark, with whether a comment gives its reason."""
    out = {}
    for name, lines in sources():
        for index, line in enumerate(lines):
            if MARK.search(line) and not STOP.search(line):
                out[(name, index + 1)] = REASON.search(comments(lines, index)) is not None
    return out


def lines_of(report):
    """(file, line) to the counts of a line in a report: whether it has a run, and whether the suites take the whole line."""
    out = {}
    hidden = collections.Counter()
    for one in report["files"]:
        for line in one["lines"]:
            taken = [branch["count"] > 0 for branch in line.get("branches", [])]
            shown = [cond["covered"] == cond["count"] for cond in line.get("conditions", [])]
            key = (one["file"], line["line_number"])
            old = out.get(key, (False, True))
            out[key] = (old[0] or line["count"] > 0, old[1] and all(taken) and all(shown))
            gone = line.get("gcovr/excluded", False)
            hidden["lines"] += 1
            hidden["lines hidden"] += gone and line["count"] == 0
            hidden["branches"] += len(taken)
            hidden["branches hidden"] += sum(not one for one in taken) if gone else 0
            for branch in line.get("branches", []):
                hidden["branches hidden"] += not gone and branch.get("gcovr/excluded", False) and branch["count"] == 0
    return out, hidden


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--report", action="append", default=[], help="a report of gcovr --json")
    args = parser.parse_args()
    known = marks()
    if not known:
        print("src/ has no mark that this tool can read")
        return 1
    bad = ["%s:%d: a mark with no reason" % place for place, reason in sorted(known.items()) if not reason]
    reports = []
    for name in args.report:
        with open(name, encoding="utf-8") as handle:
            reports.append(lines_of(json.load(handle)))
    if reports:
        seen = [one for one, _ in reports]
        bad += ["%s:%d: a mark that hides nothing" % place for place in sorted(known)
                if all(one.get(place, (False, False)) == (True, True) for one in seen)]
        for name, (_, hidden) in zip(args.report, reports):
            print("%s: the marks hide %d of %d lines and %d of %d branches" % (
                name, hidden["lines hidden"], hidden["lines"], hidden["branches hidden"], hidden["branches"]))
    print("\n".join(bad + ["%d marks in src/, %d failures" % (len(known), len(bad))]))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
