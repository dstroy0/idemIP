#!/usr/bin/env python3
# idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Whether the evidence of each clause finds a fault: each linked function goes empty, and a linked case must fail.

A case that enters a function can still test nothing of it. So this tool makes each linked function return at once: with
no value, or with zero, and then with one. It compiles that one file again, links the suites of the linked cases with
it, and runs each of those cases alone. A clause is sensitive when at least one of its cases fails on at least one of
these faults. Before the faults, each file goes through the same work with no fault in it, and each case must then pass.

tracematrix.txt lists the clauses that are not sensitive in [insensitive], and --check compares the list with the
measurement in both directions. The build in DIR needs IDEMIP_CASE_SELECT=ON, and IDEMIP_LTO=OFF so that an object
file can take the place of its member in the library.

    cmake -S . -B build/mutate -G Ninja -DCMAKE_BUILD_TYPE=Debug -DIDEMIP_CASE_SELECT=ON -DIDEMIP_LTO=OFF -DIDEMIP_ACVP=ON
    cmake --build build/mutate
    python tools/dev_env/tracemutate.py build/mutate --check
    python tools/dev_env/tracemutate.py build/mutate --write
    python tools/dev_env/tracemutate.py build/mutate --only RFC9293-3.1-MUST-7

It takes more than one build, because a feature can take the code of an older method out of the build.
"""
import argparse
import collections
import concurrent.futures
import json
import os
import re
import shlex
import shutil
import subprocess
import sys

import rfc
import tracecover
import tracematrix


def faults(text, name):
    """The text of a file with the function @p name empty, one text for each value that it can return.

    An option can choose between two definitions of a function. A text of a file does not say which one the build takes,
    so each of them goes empty.
    """
    definition = re.compile(r"^(?P<head>[A-Za-z_][^\n;={}]*?)\b%s\s*\([^;{}]*\)\s*\n\{\n" % re.escape(name), re.M)
    m = definition.search(text)
    if not m:
        return []
    kind = re.sub(r"\b(?:static|inline|EMBED_[A-Z]+)\b", "", m.group("head")).strip()
    if kind == "void":
        values = [""]
    elif kind.endswith("*"):
        values = ["0"]
    else:
        # A structure has no value one, and the compiler then refuses that fault.
        values = ["(%s){0}" % kind, "(%s)1" % kind]
    return [definition.sub(lambda one: one.group(0) + "    return %s;\n" % v, text) for v in values]


class Build:
    """The commands of a build of Ninja, to make one suite with one file that has a fault."""

    def __init__(self, directory):
        self.dir = os.path.abspath(directory)
        self.root = os.getcwd()
        with open(os.path.join(self.dir, "compile_commands.json"), encoding="utf-8") as handle:
            self.compile = {}
            self.own = {}
            for one in json.load(handle):
                words = shlex.split(one["command"]) if "command" in one else one["arguments"]
                path = os.path.relpath(os.path.join(one["directory"], one["file"]), self.root).replace(os.sep, "/")
                # A suite can compile a file of src/ itself, with its own options. It then has no use of the one in the library.
                target = words[words.index("-o") + 1]
                if path.startswith("src/") and "/idemip.dir/" not in "/" + target:
                    self.own.setdefault(target.partition(".dir/")[0].rpartition("/")[2], {})[path] = (words, one["directory"])
                    continue
                self.compile.setdefault(path, []).append((words, one["directory"]))
        self.link = {}

    def link_of(self, suite):
        """The words of the command that links a suite."""
        if suite not in self.link:
            text = subprocess.run(["ninja", "-C", self.dir, "-t", "commands", "-s", "test/" + suite], stdout=subprocess.PIPE, check=True).stdout.decode()
            line = [one for one in text.splitlines() if " -o test/%s" % suite in one][-1]
            self.link[suite] = shlex.split(line.split("&&")[1] if "&&" in line else line)
        return self.link[suite]

    def compiled(self, command, where, source, target, work):
        """Compile @p source by one command of the build, with the text that has the fault in front of the tree."""
        words = [w for w in command if w != "-Werror"]
        words[words.index("-o") + 1] = target
        words = words[:1] + ["-w", "-I", os.path.join(work, "tree")] + words[1:-1] + [source]
        return subprocess.run(words, cwd=where, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0

    def objects(self, path, text, work):
        """Compile what @p path is a part of, with @p text in its place. None where the compiler refuses the text."""
        shadow = os.path.join(work, "tree", path)
        os.makedirs(os.path.dirname(shadow), exist_ok=True)
        with open(shadow, "w", encoding="utf-8", newline="\n") as out:
            out.write(text)
        # A function of a header is in each file of the library that includes it.
        files = [path] if path.endswith(".c") else sorted(p for p in self.compile if p.startswith("src/"))
        made = {}
        for one in files:
            command, where = self.compile[one][0]
            target = os.path.join(work, one.replace("/", "_") + ".o")
            source = shadow if one == path else os.path.join(self.root, one)
            if not self.compiled(command, where, source, target, work):
                return None
            made[one] = target
        return made

    def suite(self, suite, path, made, work):
        """Link a suite with the objects in @p made in front of the library."""
        words = list(self.link_of(suite))
        at = words.index("-o")
        program = os.path.join(work, "test", suite)
        os.makedirs(os.path.dirname(program), exist_ok=True)
        words[at + 1] = program
        if path.endswith(".h"):
            # The suite can include the header too, so its own file is compiled again.
            for one in [p for p in self.compile if p.startswith("test/") and p.endswith("/%s.c" % suite)]:
                command, where = self.compile[one][0]
                target = os.path.join(work, suite + ".o")
                if not self.compiled(command, where, os.path.join(self.root, one), target, work):
                    return None
                words = [target if w.endswith("/%s.c.o" % suite) else w for w in words]
        own = self.own.get(suite, {})
        for one in sorted(set(own) & set(made)):
            target = os.path.join(work, suite + "." + one.replace("/", "_") + ".o")
            source = os.path.join(work, "tree", path) if one == path else os.path.join(self.root, one)
            if not self.compiled(*own[one], source, target, work):
                return None
            words = [target if w.endswith("%s.dir/__/%s.o" % (suite, one)) else w for w in words]
        words = words[: at + 2] + [made[one] for one in made if one not in own] + words[at + 2 :]
        done = subprocess.run(words, cwd=self.dir, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if done.returncode != 0:
            raise SystemExit("%s with a fault in %s does not link:\n%s" % (suite, path, done.stdout.decode()[-600:]))
        return program


def killers(build, item, cases):
    """The cases that fail when @p item is empty."""
    path, _, name = item.rpartition(":")
    work = os.path.join(build.dir, "mutants", item.replace("/", "_").replace(":", "."))
    shutil.rmtree(work, ignore_errors=True)
    out = set()
    try:
        texts = faults(rfc.read(os.path.join(build.root, path)), name)
        if not texts:
            raise SystemExit("%s: tracemutate.py does not find the function" % item)
        for text in texts:
            left = sorted(cases - out)
            made = build.objects(path, text, work) if left else None
            if made is None:
                continue
            suites = {}
            for case in left:
                suite = case.split(".")[0]
                if suite not in suites:
                    suites[suite] = build.suite(suite, path, made, work)
                if suites[suite] and tracecover.run_case(work, case)[0] == "failed":
                    out.add(case)
        return out
    finally:
        shutil.rmtree(work, ignore_errors=True)


def control(build, path, cases):
    """Build each suite with @p path in the same way and with no fault. Each case must pass, or a failure proves nothing."""
    work = os.path.join(build.dir, "mutants", "control." + path.replace("/", "_"))
    shutil.rmtree(work, ignore_errors=True)
    try:
        made = build.objects(path, rfc.read(os.path.join(build.root, path)), work)
        if made is None:
            raise SystemExit("%s does not compile with no fault in it" % path)
        for suite in sorted({case.split(".")[0] for case in cases}):
            if build.suite(suite, path, made, work) is None:
                raise SystemExit("%s does not compile with no fault in %s" % (suite, path))
        for case in sorted(cases):
            how, text = tracecover.run_case(work, case)
            if how != "passed":
                raise SystemExit("%s: %s with no fault in %s:\n%s" % (case, how, path, text[-400:]))
    finally:
        shutil.rmtree(work, ignore_errors=True)


def measure(matrix, directories, only=None):
    """(the traced clauses whose cases find no fault in a build, count of the functions, count of the clauses)"""
    left, functions, clauses = None, 0, 0
    for directory in directories:
        # A clause that one build proves needs no fault in the next one.
        ahead = set(left) if left is not None else only
        if left == []:
            break
        left, more, count = measure_one(matrix, directory, ahead)
        functions, clauses = functions + more, max(clauses, count)
    return left, functions, clauses


def measure_one(matrix, directory, only):
    build = Build(directory)
    os.environ.setdefault("IDEMIP_ACVP_CACHE", os.path.join(build.dir, "acvp"))
    functions = matrix.tree.functions()
    pairs = collections.defaultdict(set)
    rows = {}
    for ident, row in matrix.rows.items():
        cases = {e for e in row.evidence if not e.startswith("lean:")}
        if matrix.decision(row) != "traced" or not cases or (only is not None and ident not in only):
            continue
        # The linked functions alone. A macro has no body to empty, so its clause takes the functions that use it.
        code = {i for i in row.code if i in functions} or matrix.tree.executes(row.code)
        rows[ident] = (code, cases)
        for item in code:
            pairs[item] |= cases
    whole = tracecover.slow_first(set().union(*pairs.values()) if pairs else set())
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count() or 4) as pool:
        runs = set()
        for name, (how, text) in zip(whole, pool.map(lambda n: tracecover.run_case(build.dir, n), whole)):
            if how == "failed":
                raise SystemExit("%s does not pass before a fault goes in:\n%s" % (name, text[-400:]))
            if how == "passed":
                runs.add(name)
        # A case that this build does not run proves nothing in it.
        first = tracecover.slow_first(runs)
        pairs = {item: cases & runs for item, cases in pairs.items() if cases & runs}
        pairs = dict(sorted(pairs.items(), key=lambda pair: min(first.index(name) for name in pair[1])))
        for suite in {n.split(".")[0] for n in runs}:
            build.link_of(suite)
        of_file = collections.defaultdict(set)
        for item, cases in pairs.items():
            of_file[item.rpartition(":")[0]] |= cases
        list(pool.map(lambda path: control(build, path, of_file[path]), of_file))
        found = dict(zip(pairs, pool.map(lambda i: killers(build, i, pairs[i]), pairs)))
    return [ident for ident, (code, cases) in rows.items() if not any(cases & found.get(item, set()) for item in code)], len(pairs), len(rows)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("build", metavar="DIR", nargs="+", help="a build with IDEMIP_CASE_SELECT=ON and IDEMIP_LTO=OFF")
    ap.add_argument("--check", action="store_true", help="exit nonzero when [insensitive] and the measurement differ")
    ap.add_argument("--write", action="store_true", help="write [insensitive] again")
    ap.add_argument("--only", metavar="CLAUSE", action="append", help="measure these clauses alone")
    args = ap.parse_args()
    register = tracematrix.read_register(rfc.read(tracematrix.REGISTER))
    matrix = tracematrix.Matrix(tracematrix.read_corpus(), tracematrix.read_tree(), register)
    now, functions, clauses = measure(matrix, args.build, set(args.only) if args.only else None)
    print("%d clauses, %d functions with a fault, %d clauses whose cases find none" % (clauses, functions, len(now)))
    if args.write:
        register.insensitive = now
        with open(tracematrix.REGISTER, "w", encoding="utf-8", newline="\n") as out:
            out.write(tracematrix.register_text(register))
        return 0
    listed = [i for i in register.insensitive if not args.only or i in args.only]
    new = [i for i in now if i not in listed]
    old = [i for i in listed if i not in now]
    for ident in new:
        print("%s: no linked case fails when %s is empty" % (ident, " or ".join(matrix.rows[ident].code)))
    for ident in old:
        print("%s finds a fault or is not traced, and its [insensitive] entry must go" % ident)
    return 1 if args.check and (new or old) else 0


if __name__ == "__main__":
    sys.exit(main())
