#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Each behavior of the library in docs/behavior/, from the cases that show it.

A case has one behavior, and its name is the sentence of it. The comment above the case says more, and the clauses come from
the traceability matrix. What the library does not do comes from tools/dev_env/tracematrix.txt, with the case and the positive
control of each claim. Each line of src/ has a case, so a behavior that runs has its sentence here.

The pages have no text of their own, so they cannot say what no case shows. --check fails where a page and the cases differ.

    python tools/dev_env/behavior.py --write     write the pages
    python tools/dev_env/behavior.py --check     the gate
"""
import argparse
import collections
import os
import re
import sys

import rfc
import tracematrix

ROOT = os.getcwd()
PLACE = os.path.join("docs", "behavior")
CASE = re.compile(r"((?:^//[^\n]*\n)*)^void (test_\w+)\(void\)", re.M)
FILE = re.compile(r"test/(?:unit/(\w+)|(integration))/(test_\w+)/\3\.c$")
# A quotation ends at the mark that has the end of the comment or a new sentence behind it, so words in marks inside it stay
# in it.
QUOTED = re.compile(r'(?:RFC|FIPS|SP) ?[\w-]+(?: (?:sec|section|step|Appendix|Algorithm)[^":]{0,60})?: ".*?"\.?(?=\s*$|\s+[A-Z])')
MADE = "The cases of `test/` make this page, and `tools/dev_env/behavior.py --write` writes it."

Case = collections.namedtuple("Case", "suite name about clauses")


def sentence(name):
    """test_a_router_is_asked becomes "A router is asked."."""
    words = name[len("test_") :].replace("_", " ")
    return words[:1].upper() + words[1:] + "."


def about(comment):
    """The comment of a case with no quotation of a document. The clause has the words of the document."""
    text = " ".join(line[2:].strip() for line in comment.splitlines())
    text = QUOTED.sub("", text)
    return re.sub(r"\s+", " ", text).strip()


def cell(text):
    return text.replace("|", "\\|").replace("<", "&lt;")


def read_cases(files, clauses):
    """Each area with its cases, in the order of the files."""
    areas = collections.OrderedDict()
    for path, text in files:
        m = FILE.search(path.replace(os.sep, "/"))
        if m:
            for comment, name in CASE.findall(text):
                areas.setdefault(m.group(1) or m.group(2), []).append(
                    Case(m.group(3), name, about(comment), clauses.get("%s.%s" % (m.group(3), name), []))
                )
    return areas


def page(area, cases):
    lines = ["# What `%s` does" % area, "", MADE, ""]
    suite = None
    for one in cases:
        if one.suite != suite:
            suite = one.suite
            lines += ["## `%s`" % suite, "", "| Behavior | More | Rule |", "| --- | --- | --- |"]
        lines.append("| %s | %s | %s |" % (cell(sentence(one.name)), cell(one.about), " ".join(one.clauses)))
        if one is cases[-1] or cases[cases.index(one) + 1].suite != suite:
            lines.append("")
    return "\n".join(lines).rstrip("\n") + "\n"


def claims_page(register):
    """What the library does not do, each claim with what shows it."""
    entries = collections.OrderedDict()
    for part in ("document", "section", "not-applicable", "deviation"):
        for ident, reason in register.reasons[part].items():
            entries.setdefault(reason, []).append(ident if part != "document" else "RFC %s" % ident)
    lines = ["# What the library does not do", "", MADE.replace("cases of `test/` make", "decisions of `tools/dev_env/tracematrix.txt` make"), ""]
    parts = (
        ("Shown by a case", [r for r in entries if r in register.proof]),
        ("Not shown by a case yet", [r for r in entries if r in register.unproven]),
        ("Shown by the words of the rule", [r for r in entries if r in register.text]),
    )
    for title, reasons in parts:
        shown = title == "Shown by a case"
        lines += ["## %s: %d" % (title, len(reasons)), ""]
        lines += ["| Claim | Case | Positive control | Rules |", "| --- | --- | --- | --- |"] if shown else ["| Claim | Rules |", "| --- | --- |"]
        for reason in reasons:
            row = [cell(reason[:1].upper() + reason[1:]) + "."]
            row += ["`%s`" % cell(one) for one in register.proof[reason]] if shown else []
            named = entries[reason]
            row.append(" ".join(named[:4]) + (" and %d more" % (len(named) - 4) if len(named) > 4 else ""))
            lines.append("| %s |" % " | ".join(row))
        lines.append("")
    return "\n".join(lines).rstrip("\n") + "\n"


def front(areas, register):
    lines = ["# The behavior of the library", "", MADE, "", "| Page | Behaviors |", "| --- | --- |"]
    lines += ["| [%s](%s.md) | %d |" % (area, area, len(cases)) for area, cases in areas.items()]
    lines += ["| [What the library does not do](not.md) | %d |" % len(register.proof), ""]
    return "\n".join(lines).rstrip("\n") + "\n"


def pages(files, clauses, register):
    areas = read_cases(files, clauses)
    out = {"README.md": front(areas, register), "not.md": claims_page(register)}
    out.update({area + ".md": page(area, cases) for area, cases in areas.items()})
    return out


def differences(want, place):
    have = {name: rfc.read(os.path.join(place, name)) for name in os.listdir(place)} if os.path.isdir(place) else {}
    out = ["%s has no page for what its cases show" % name for name in sorted(set(want) - set(have))]
    out += ["%s is a page with no cases" % name for name in sorted(set(have) - set(want))]
    for name in sorted(set(want) & set(have)):
        if want[name] != have[name]:
            pair = zip(want[name].split("\n") + [""], have[name].split("\n") + [""])
            first = next((n for n, (a, b) in enumerate(pair, 1) if a != b), 0)
            out.append("%s differs from the cases at line %d" % (name, first))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--write", action="store_true", help="write the pages")
    ap.add_argument("--check", action="store_true", help="exit nonzero when a page and the cases differ")
    args = ap.parse_args()
    register = tracematrix.read_register(rfc.read(tracematrix.REGISTER))
    files = tracematrix.read_tree()
    matrix = tracematrix.Matrix(tracematrix.read_corpus(), files, register)
    clauses = collections.defaultdict(list)
    for ident, row in matrix.rows.items():
        for case in row.evidence:
            clauses[case].append(ident)
    want = pages(sorted(files), clauses, register)
    place = os.path.join(ROOT, PLACE)
    if args.write:
        os.makedirs(place, exist_ok=True)
        for name in os.listdir(place):
            if name not in want:
                os.remove(os.path.join(place, name))
        for name, text in want.items():
            with open(os.path.join(place, name), "w", encoding="utf-8", newline="\n") as out:
                out.write(text)
        print("%d pages" % len(want))
        return 0
    found = differences(want, place)
    for line in found:
        print(line)
    print("%d differences between docs/behavior/ and the cases" % len(found))
    return 1 if found and args.check else 0


if __name__ == "__main__":
    sys.exit(main())
