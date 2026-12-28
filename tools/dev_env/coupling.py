#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Whether a test shows each value that goes from one unit to another (DO-178C Table A-7 objective 8, data coupling).

  coupling.py plant              put a fault that a run can choose on each such value, in src/ of this tree, which must be a copy
  coupling.py measure <build>... run the suites of the builds of that copy with each fault, and compare with the register
      --write                    put each value that no test shows into the register, as open
      --file PATH                the places of this one file
      --part K/N                 the places of one part of N, for N runs at the same time
      --jobs N                   the programs that run at the same time

A unit is one file of src/, with its header. Two kinds of values go from one unit to another: a unit gives a member of a type
that the header of another unit defines, and a unit reads such a member. Each one is a place. A place gets three faults in turn: a
zero, its lowest bit turned over, and each of its bits turned over. At least one suite must fail for one of them. A pointer gets
the zero, and a null one gets the address of octets that nobody gave. A value that a pointer reaches in memory, and the
parameters of a plain function, are not places.

tools/dev_env/coupling.txt has each place that no suite shows, with the reason, or with the word open where it needs a case. A
place that is not there fails, and so does a line of the register for a place that a suite shows, and a line with no reason.
"""
import argparse
import collections
import concurrent.futures
import json
import os
import re
import subprocess
import sys
import tempfile
import time

import wcet_code

ROOT = os.getcwd()
REGISTER = "tools/dev_env/coupling.txt"
TURNS = 3  # a run with a fault has this many times the values of the run with none, and then it ends
OVER_LIMIT = 97  # the exit code of such a run
SLOW = 0.1  # the seconds of a suite that runs as its cases
# A case that takes many seconds for each fault. It shows nothing here, so a value that it alone shows needs another case.
LONG = ("test_a_slow_reader",)
ORDER = os.path.join("build", "coupling.tsv")
HOOK = '#include "test/coupling/coupling_fault.h"\n'

TYPE_END = re.compile(r"\}\s*(\w+)\s*;")
IO_MACRO = re.compile(r"#\s*define\s+(IDEMIP_\w+_IO)\(\w+\)\s*\\?\s*\(\((\w+)\s*\*\)")
LITERAL = re.compile(r"\(\s*(?:const\s+)?(\w+)\s*\)\s*\{")
SIZE = re.compile(r"\bEMBED_(?:SIZEOF|ALIGNOF)\s*\(")
DIRECTIVE = re.compile(r"^[ \t]*#(?:[^\n]*\\\n)*[^\n]*", re.M)
ASSIGN = re.compile(r"\s*=(?!=)")
CHANGE = re.compile(r"\s*(?:\+\+|--|(?:[-+*/%|&^]|<<|>>)=(?!=))")

Place = collections.namedtuple("Place", "path function kind text ordinal begin end line")


def stem(path):
    return os.path.splitext(path)[0]


class Units:
    """The types that each header of src/ defines, and the operand block of each unit."""

    def __init__(self, files):
        self.home = {}
        self.block = {}
        for path, text in files.items():
            if path.endswith(".h"):
                for name in TYPE_END.findall(text):
                    self.home[name] = stem(path)
                for macro, kind in IO_MACRO.findall(text):
                    self.block[macro] = kind

    def foreign(self, kind, path):
        """True where @p kind is a type of a unit that is not the one of @p path."""
        return kind in self.home and self.home[kind] != stem(path)


def split(text, begin, end):
    """The places of each part between commas, from @p begin to @p end."""
    out, depth, start = [], 0, begin
    for i in range(begin, end):
        letter = text[i]
        depth += (letter in "([{") - (letter in ")]}")
        if letter == "," and depth == 0:
            out.append((start, i))
            start = i + 1
    out.append((start, end))
    return out


def given(text, begin, end):
    """The value of each member that a literal gives, whose braces are at @p begin and @p end."""
    for first, last in split(text, begin + 1, end):
        found = re.compile(r"\s*\.\s*\w+(?:\s*\.\s*\w+)*\s*=(?!=)\s*").match(text, first, last)
        if not found:
            continue
        if text[found.end()] == "{":
            yield from given(text, found.end(), wcet_code.closing(text, found.end(), "{", "}"))
        else:
            yield found.end(), last


def statement(text, at):
    """The text of the statement in front of @p at."""
    begin = max(text.rfind(letter, 0, at) for letter in ";{}")
    return text[begin + 1 : at]


def whole(text, at):
    """The end of the member that starts at @p at, behind its name, with each member of a member and each index."""
    member = re.compile(r"\s*(?:->|\.)\s*\w+")
    end = at
    while True:
        found = member.match(text, end)
        if found:
            end = found.end()
            continue
        index = re.compile(r"\s*\[").match(text, end)
        if not index:
            return end
        end = wcet_code.closing(text, index.end() - 1, "[", "]") + 1


def places_of(function, units):
    """(kind, begin, end) of each place of one function."""
    text, path = function.text, function.path
    out = []
    for found in LITERAL.finditer(text, function.begin, function.end):
        if not units.foreign(found.group(1), path) or re.search(r"\bstatic\b", statement(text, found.start())):
            continue
        brace = found.end() - 1
        for begin, end in given(text, brace, wcet_code.closing(text, brace, "{", "}")):
            out.append(("gives", begin, end))
    names = {}
    head = text.rfind("\n\n", 0, function.begin)
    declared = re.compile(r"\b(\w+)\s*(?:\*\s*(?:const\s+)?|\s)(\w+)\s*(?=[=;,)])")
    for found in declared.finditer(text, max(head, 0), function.end):
        if units.foreign(found.group(1), path):
            names[found.group(2)] = found.group(1)
    sized = [(m.end(), wcet_code.closing(text, m.end() - 1)) for m in SIZE.finditer(text, function.begin, function.end)]
    starts = [(m.start(), m.end()) for m in re.finditer(r"(?<![\w.>])(?:%s)\b(?=\s*(?:->|\.)\s*\w)" % "|".join(map(re.escape, names)),
                                                       text[: function.end])] if names else []
    for found in re.finditer(r"\b(IDEMIP_\w+_IO)\(", text[: function.end]):
        if units.foreign(units.block.get(found.group(1), ""), path):
            starts.append((found.start(), wcet_code.closing(text, found.end() - 1) + 1))
    for begin, behind in starts:
        # The size of a member reads no value.
        if any(first <= begin < last for first, last in sized):
            continue
        if begin < function.begin or not re.compile(r"\s*(?:->|\.)\s*\w").match(text, behind):
            continue
        end = whole(text, behind)
        before = text[:begin].rstrip()
        if re.compile(r"\s*\(").match(text, end) or CHANGE.match(text, end):
            continue
        if before.endswith("&") and not before.endswith("&&"):
            continue
        write = ASSIGN.match(text, end)
        if not write:
            out.append(("reads", begin, end))
            continue
        first = re.compile(r"\s*").match(text, write.end()).end()
        out.append(("gives", first, text.index(";", first)))
    return out


def places(files):
    """Each place of src/, in the order of the numbers."""
    units, out = Units(files), []
    for path, text in sorted(files.items()):
        if not path.endswith(".c"):
            continue
        # Each arm of a choice of the preprocessor has places, and the line that chooses has none.
        for function in wcet_code.functions(path, DIRECTIVE.sub(wcet_code.blank, text)):
            count = collections.Counter()
            for kind, begin, end in sorted(set(places_of(function, units)), key=lambda one: (one[1], -one[2], one[0])):
                while text[end - 1].isspace():
                    end -= 1
                said = " ".join(text[begin:end].split())
                # A literal in a statement expression ends with it, so a pointer to one would go to nothing. Its members are places.
                if LITERAL.search(said) or said.startswith("{"):
                    continue
                count[(kind, said)] += 1
                out.append(Place(path, function.name, kind, said, count[(kind, said)], begin, end, text.count("\n", 0, begin) + 1))
    return out


def plant():
    files = wcet_code.sources(ROOT)
    order = places(files)
    if not order:
        print("src/ has no value that goes from one unit to another")
        return 1
    for path in sorted({one.path for one in order}):
        with open(os.path.join(ROOT, path), encoding="utf-8", newline="") as handle:
            raw = handle.read().replace("\r\n", "\n")
        if HOOK in raw:
            print("the faults are in this tree already")
            return 1
        puts = []
        for number, one in enumerate(order):
            if one.path == path:
                puts += [(one.begin, 1, one.end - one.begin, "COUPLING(%du, " % number), (one.end, 0, one.end - one.begin, ")")]
        # Two places can have one end. The outer one opens first and closes last.
        for at, opens, size, new in sorted(puts, key=lambda put: (put[0], put[1], -put[2] if put[1] else put[2]), reverse=True):
            raw = raw[:at] + new + raw[at:]
        with open(os.path.join(ROOT, path), "w", encoding="utf-8", newline="\n") as handle:
            handle.write(HOOK + raw)
    os.makedirs(os.path.join(ROOT, "build"), exist_ok=True)
    with open(os.path.join(ROOT, ORDER), "w", encoding="utf-8", newline="\n") as handle:
        for one in order:
            handle.write("\t".join((one.path, one.function, one.kind, str(one.ordinal), one.text, str(one.line))) + "\n")
    print("%d values go from one unit to another" % len(order))
    return 0


class Suite:
    """One program of a build, or one case of it, and the places that its values go through."""

    def __init__(self, name, program, folder, case=""):
        self.name, self.program, self.folder, self.case = name, program, folder, case
        seen = os.path.join(folder, name + case + ".seen")
        begin = time.monotonic()
        self.code = self.run({"IDEMIP_COUPLING_SEEN": seen}, 300)
        self.seconds = time.monotonic() - begin
        self.seen, self.values = set(), 0
        # The unit of the faults is in a program that uses a unit with a place, and only such a program writes the file.
        if os.path.isfile(seen):
            with open(seen, encoding="utf-8") as handle:
                self.values, *seen = [int(line) for line in handle]
                self.seen = set(seen)

    def run(self, more, limit):
        if self.case:
            more = dict(more, IDEMIP_CASE=self.case)
        try:
            # With a pipe, the wait ends at the end of the program. With none, Python looks for the end every 50 ms.
            return subprocess.run([self.program], cwd=self.folder, env=dict(os.environ, **more), stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=limit, check=False).returncode
        except subprocess.TimeoutExpired:
            return None

    def shows(self, number):
        """True where a fault at the place makes this suite fail. A run that ends at the limit of its values shows
        nothing, and neither does one that the clock ends: a run with no end looks the same as a long one."""
        more = {"IDEMIP_FIRST_FAULT": "1", "IDEMIP_COUPLING_LIMIT": str(TURNS * self.values + 20000)}
        return any(self.run(dict(more, IDEMIP_COUPLING_FAULT="%s%d" % (kind, number)), 10 + 20 * self.seconds) not in (0, OVER_LIMIT, None)
                   for kind in "zfi")


def suites_of(build):
    done = subprocess.run(["ctest", "--test-dir", build, "--show-only=json-v1"], stdout=subprocess.PIPE, check=True)
    found = {one["name"]: one["command"][0] for one in json.loads(done.stdout.decode())["tests"] if one.get("command")}
    return sorted((name, program) for name, program in found.items() if name.startswith("test_") and not name.endswith("_engine"))


def cases_of(name):
    """The cases that the runner of a suite names."""
    for where, _, names in os.walk(os.path.join(ROOT, "test")):
        if os.path.basename(where) == name and "unity_runner.c" in names:
            with open(os.path.join(where, "unity_runner.c"), encoding="utf-8") as handle:
                return re.findall(r'run_test\(\w+, "(\w+)"', handle.read())
    return []


def in_cases(pool, suites):
    """The suites, with each slow one as its cases. A place then runs the cases that have it, and not the others."""
    slow = [one for one in suites if one.seconds > SLOW and one.seen]
    work = [pool.submit(Suite, one.name, one.program, one.folder, case) for one in slow for case in cases_of(one.name) if case not in LONG]
    return [one for one in suites if one not in slow] + [one.result() for one in work]


def key_of(row):
    return " | ".join(row[:5])


def read_register(text):
    """The reason of each line. A line is `path | function | kind | ordinal | text | reason`."""
    out = {}
    for line in text.splitlines():
        if line.strip() and not line.startswith("#"):
            key, _, reason = line.rpartition(" | ")
            out[key.strip()] = reason.strip()
    return out


def compare(order, shown, entered, reasons, some=None):
    """Each fault of the comparison between the measurement and the register, for the places of @p some, or for each one."""
    out = []
    for number, row in enumerate(order):
        if some is not None and number not in some:
            continue
        key = key_of(row)
        place = "%s:%s %s: it %s %s" % (row[0], row[5], row[1], row[2], row[4])
        if number in shown:
            if key in reasons:
                out.append("%s: a suite shows it, and the register has it" % place)
        elif key not in reasons:
            out.append("%s: %s" % (place, "no suite shows a fault of the value" if number in entered else "no suite takes the value there"))
        elif not reasons[key]:
            out.append("%s: the register has no reason" % place)
    known = {key_of(row) for row in order}
    return out + ["%s: src/ has no such value" % key for key in reasons if key not in known]


def measure(builds, jobs, write, only="", part="1/1"):
    with open(os.path.join(ROOT, ORDER), encoding="utf-8") as handle:
        order = [line.rstrip("\n").split("\t") for line in handle]
    turn, parts = [int(one) for one in part.split("/")]
    some = [number for number, row in enumerate(order) if only in ("", row[0]) and number % parts == turn - 1]
    if not some:
        print("no value is in this part")
        return 1
    with tempfile.TemporaryDirectory(dir=os.path.join(ROOT, "build")) as folder, concurrent.futures.ThreadPoolExecutor(jobs) as pool:
        work = []
        for at, build in enumerate(builds):
            own = os.path.join(folder, str(at))
            os.makedirs(own)
            work += [pool.submit(Suite, name, program, own) for name, program in suites_of(os.path.abspath(build))]
        suites = [one.result() for one in work]
        wrong = [one.name for one in suites if one.code != 0]
        if wrong or not suites:
            print("a suite fails with no fault: %s" % " ".join(wrong) if wrong else "the builds have no suite")
            return 1
        suites = in_cases(pool, suites)
        # The fastest suite that has the place goes first, because most faults stop at the first one.
        suites.sort(key=lambda one: one.seconds)
        entered = set().union(*[one.seen for one in suites])

        def first(number):
            return next((one.name for one in suites if number in one.seen and one.shows(number)), None)

        shown = {number for number, name in zip(some, pool.map(first, some)) if name}
    path = os.path.join(ROOT, REGISTER)
    text = ""
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
    reasons = read_register(text)
    if write:
        head = "".join(line + "\n" for line in text.splitlines() if line.startswith("#"))
        rows = ["%s | %s\n" % (key_of(row), reasons.get(key_of(row)) or "open") for number, row in enumerate(order) if number not in shown]
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(head + "".join(rows))
        reasons = read_register(head + "".join(rows))
    bad = compare(order, shown, entered, reasons, set(some))
    print("\n".join(bad + ["%d values, %d that a suite shows, %d in the register, %d of them open, %d faults of the comparison" %
                           (len(some), len(shown), len(reasons), sum(one == "open" for one in reasons.values()), len(bad))]))
    return 1 if bad else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parts = parser.add_subparsers(dest="what", required=True)
    parts.add_parser("plant")
    one = parts.add_parser("measure")
    one.add_argument("build", nargs="+")
    one.add_argument("--write", action="store_true")
    one.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) // 2))
    one.add_argument("--file", default="")
    one.add_argument("--part", default="1/1")
    a = parser.parse_args()
    if a.what == "measure" and a.write and (a.file or a.part != "1/1"):
        parser.error("--write needs each place")
    return plant() if a.what == "plant" else measure(a.build, a.jobs, a.write, a.file, a.part)


if __name__ == "__main__":
    sys.exit(main())
