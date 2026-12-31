#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Whether each defect of the register has a case that fails for it (NIST IR 8397 sec 2.8, regression tests).

  regress.py                      read the register: each text is in its file one time, and each case is in its suite
  regress.py measure <build>...   put each defect into its file, and run its case, which must fail
      --only NAME                 the defect with this name alone
      --find SUITE...             name the cases of these suites that fail for each defect

tools/dev_env/regress.txt has one part for each defect of src/ that a repair took out. The part has the code of the
repair and the code of the defect, so the tool can put the defect back. It compiles that one file again, links the suite
with it, and runs the case alone. The case must pass with no defect and must fail with it.

The build needs IDEMIP_CASE_SELECT=ON, and IDEMIP_LTO=OFF so that an object file can take the place of its member in the
library. A defect in code that one build does not have takes a second build, and one build that shows it is enough. A read
past the end of an object can change no result, so it takes a build with the sanitizers. That build needs the suites of
such defects alone, and a case whose suite is not there does not run.

The tool judges the defects of the register alone. A repair with no part there does not show.
"""
import argparse
import collections
import concurrent.futures
import os
import re
import shutil
import subprocess
import sys

import rfc
import tracecover
import tracemutate

REGISTER = "tools/dev_env/regress.txt"
FAILED = re.compile(r":(test_\w+):FAIL")
LIMIT_S = 60  # a defect can make a loop endless

Defect = collections.namedtuple("Defect", "name path case good bad")


def parts(text):
    """The defects of a register. A line that has no place in a part stops the tool."""
    out, name, plain, good, bad = [], None, [], [], []

    def close():
        if name is None:
            return
        if len(plain) != 2 or not good:
            raise SystemExit("%s: [%s] needs a file, a case and the code of the repair" % (REGISTER, name))
        out.append(Defect(name, plain[0], plain[1], "".join(good), "".join(bad)))

    for line in text.split("\n"):
        head = re.fullmatch(r"\[(.+)\]", line)
        if head:
            close()
            name, plain, good, bad = head.group(1), [], [], []
        elif not line or line.startswith("#"):
            continue
        elif name is None:
            raise SystemExit("%s: a line ahead of the first name: %s" % (REGISTER, line))
        elif line[0] == "-" and not bad:
            good.append(line[1:] + "\n")
        elif line[0] == "+" and good:
            bad.append(line[1:] + "\n")
        elif good:
            raise SystemExit("%s: [%s] has a line that is no code: %s" % (REGISTER, name, line))
        else:
            plain.append(line)
    close()
    return out


def planted(text, one):
    """The text of the file with the defect, or None where the code of the repair is not there one time."""
    at = ("\n" + text).find("\n" + one.good)
    if at < 0 or ("\n" + text).find("\n" + one.good, at + 1) >= 0:
        return None
    return text[:at] + one.bad + text[at + len(one.good):]


def suites():
    """The source of each suite, by its name."""
    out = {}
    for base, _, names in os.walk("test"):
        name = os.path.basename(base)
        if name.startswith("test_") and name + ".c" in names:
            out[name] = rfc.read(os.path.join(base, name + ".c"))
    return out


def faults(defects):
    """What the register has wrong, with no build."""
    out = []
    texts = suites()
    for name, count in collections.Counter(one.name for one in defects).items():
        if count > 1:
            out.append("[%s] is there %d times" % (name, count))
    for one in defects:
        if one.good == one.bad:
            out.append("[%s] has a defect that is the same as the repair" % one.name)
        if not one.path.startswith("src/") or not os.path.isfile(one.path):
            out.append("[%s] names a file that is not in src/: %s" % (one.name, one.path))
        elif planted(rfc.read(one.path), one) is None:
            out.append("[%s] has a repair that is not in %s one time" % (one.name, one.path))
        suite, _, case = one.case.partition(".")
        if not re.search(r"^void %s\(void\)" % re.escape(case or "?"), texts.get(suite, ""), re.M):
            out.append("[%s] names a case that is not in its suite: %s" % (one.name, one.case))
    return out


def whole(program):
    """The cases that fail in a run of each case of a suite."""
    try:
        done = subprocess.run([program], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=LIMIT_S)
    except subprocess.TimeoutExpired:
        return ["(no end)"]
    found = FAILED.findall(done.stdout.decode("utf-8", "replace"))
    return found or (["(it stops with %d)" % done.returncode] if done.returncode else [])


def with_defect(build, one, number, look):
    """@p look over the program of each suite that it asks for, linked with the defect. None where nothing compiles."""
    work = os.path.join(build.dir, "mutants", "regress.%d" % number)
    shutil.rmtree(work, ignore_errors=True)
    try:
        made = build.objects(one.path, planted(rfc.read(one.path), one), work)
        return None if made is None else look(lambda suite: build.suite(suite, one.path, made, work), work)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def shown(build, one, number):
    """How the case of the defect ends: failed, passed, not run, or no compile."""
    if tracecover.run_case(build.dir, one.case)[0] != "passed":
        return "not run"

    def look(link, work):
        return tracecover.run_case(work, one.case)[0] if link(one.case.split(".")[0]) else "no compile"

    return with_defect(build, one, number, look) or "no compile"


def finders(build, one, number, names):
    """The cases of the suites in @p names that fail for the defect."""

    def look(link, _):
        out = []
        for suite in names:
            program = link(suite)
            out += ["%s.%s" % (suite, case) for case in (whole(program) if program else ["(no compile)"])]
        return out

    found = with_defect(build, one, number, look)
    return ["(no compile)"] if found is None else found


def controls(builds, defects):
    """Each file of the register goes through the same work with no defect, and each case must pass there."""
    for build in builds:
        of_file = collections.defaultdict(set)
        for one in defects:
            if tracecover.run_case(build.dir, one.case)[0] == "passed":
                of_file[one.path].add(one.case)
        with concurrent.futures.ThreadPoolExecutor(os.cpu_count() or 4) as pool:
            list(pool.map(lambda pair: tracemutate.control(build, *pair), of_file.items()))


def measure(builds, defects):
    """What each defect shows, over the builds. The first build where its case fails ends the search."""
    ends = {one.name: "not run" for one in defects}
    for build in builds:
        for suite in sorted({one.case.split(".")[0] for one in defects}):
            build.link_of(suite)
        left = [(number, one) for number, one in enumerate(defects) if ends[one.name] != "failed"]
        with concurrent.futures.ThreadPoolExecutor(os.cpu_count() or 4) as pool:
            for (_, one), how in zip(left, pool.map(lambda pair: shown(build, pair[1], pair[0]), left)):
                ends[one.name] = how if how != "not run" else ends[one.name]
    return ends


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("what", nargs="?", choices=("measure",))
    ap.add_argument("build", metavar="DIR", nargs="*", help="a build with IDEMIP_CASE_SELECT=ON and IDEMIP_LTO=OFF")
    ap.add_argument("--only", metavar="NAME", help="the defect with this name alone")
    ap.add_argument("--find", metavar="SUITE", nargs="+", help="name the cases of these suites that fail for each defect")
    args = ap.parse_args()
    defects = parts(rfc.read(REGISTER))
    wrong = [] if args.find else faults(defects)
    if args.only:
        defects = [one for one in defects if one.name == args.only]
    if not defects:
        raise SystemExit("%s has no defect to look at" % REGISTER)
    for line in wrong:
        print(line)
    if wrong or not args.what:
        print("%d defects, %d faults in the register" % (len(defects), len(wrong)))
        return 1 if wrong else 0
    if not args.build:
        ap.error("measure needs a build")
    builds = [tracemutate.Build(one) for one in args.build]
    if args.find:
        for suite in args.find:
            builds[0].link_of(suite)
        with concurrent.futures.ThreadPoolExecutor(os.cpu_count() or 4) as pool:
            for one, found in zip(defects, pool.map(lambda pair: finders(builds[0], pair[1], pair[0], args.find), enumerate(defects))):
                print("[%s]\n    %s" % (one.name, "\n    ".join(found) or "no case"))
        return 0
    controls(builds, defects)
    ends = measure(builds, defects)
    for name, how in ends.items():
        if how != "failed":
            print("[%s] does not show: its case has the state '%s'" % (name, how))
    missed = sum(how != "failed" for how in ends.values())
    print("%d defects, %d with a case that fails" % (len(ends), len(ends) - missed))
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main())
