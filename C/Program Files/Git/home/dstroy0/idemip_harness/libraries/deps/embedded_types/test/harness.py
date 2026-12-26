#!/usr/bin/env python3
# embedded_types - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception OR LicenseRef-Commercial OR LicenseRef-Educational
#
# Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
# negotiated commercial licensing contract or an educator's license issued to you personally.
"""embedded_types test harness: suite discovery and Unity runner generation.

  harness.py build [--tree T]                 configure if needed, then build
  harness.py test [--tree T] [--filter RE]    build, then run the suites
  harness.py coverage [--gaps]                build-cov, its suites, and what of include/ they reached
  harness.py suites [--strict]                every suite, its cases, and what will never run
  harness.py cases <dir>...                   what Unity will register, and what it will walk past
  harness.py runners gen <dir>... --unity <rb>   write <dir>/unity_runner.c
  harness.py ste [--show [DOC ...]] [--lower]  every technical document checked against ASD-STE100 with the ratchet
  harness.py prove [--name N] [--arm A] [--model M]   each proof harness and thread client under test/prove, the match of the C with Lean, the PTX litmus tests, and the mutants
  harness.py site [--serve]                   the site built into build/site, as the docs workflow builds it

There are five build trees. Each carries its own flags here, and a run of one takes no remembered
shell invocation:

  build          the library, as it ships
  build-werror   the same, with EMBEDDED_TYPES_WERROR on
  build-tsan     the same, under the thread sanitizer, with GCC or Clang
  build-asan     the same, under the address and undefined behavior sanitizers, with GCC or Clang
  build-cov      the same, instrumented for gcov, with GCC, which `coverage` builds and reports on

The second one matters because this library is headers that a consumer compiles inside its own
translation unit. A warning from the headers appears in the build of the consumer, against the file
of the consumer. A diagnostic that only scrolls past here is one that somebody else has to read.

Two environment variables, because a first build has nothing to infer them from:

  EMBEDDED_TYPES_BUILD_ROOT   where the trees are made, ROOT by default. Windows caps a full object
                              path at 250 characters. A checkout far enough down cannot build in
                              place at all. The cap is the compiler's, and a shorter prefix is the
                              only fix.
  EMBEDDED_TYPES_CMAKE_ARGS   extra configure arguments, split like a shell would. The generator and
                              the compiler are otherwise read off a tree that already built, and a
                              fresh clone whose first build is this one has no such tree.

A case that the generator of Unity does not collect is not an error to the generator. The generator
never registers it, and the suite passes while the case never ran. `cases` and `runners gen` both
break that silence, because they name the near misses.

The same silence has a second shape. The generator reads case names out of the source text and does
not see a preprocessor conditional. The runner declares and calls a case inside an `#if` on each arm
of the conditional. On the arm with no definition the suite fails to LINK. `suites` reports every
case inside one.

The mechanisms here are generic. The paths and the two build trees are this project's.
"""

import argparse
import glob
import json
import os
import re
import shlex
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Where the build trees live. ROOT by default, because a tree beside the source is what anyone
# expects to find. EMBEDDED_TYPES_BUILD_ROOT moves them, and it is not a convenience. Windows caps
# a full object path at 250 characters. A checkout deep enough cannot build in place, and a git
# worktree under a temporary directory is the usual way to get that deep. The cap is the compiler's,
# and the only fix is a shorter prefix.
BUILD_ROOT = os.path.abspath(os.environ.get("EMBEDDED_TYPES_BUILD_ROOT", ROOT))

# Extra configure arguments, split as a shell splits them. borrowed_toolchain() reads the generator
# and the compiler off a tree that already built. A fresh clone whose first build is this one has no
# such tree. The default generator of cmake does not work on every machine. A first build with
# nothing to borrow from reads them from here.
CMAKE_ARGS = os.environ.get("EMBEDDED_TYPES_CMAKE_ARGS", "")


def tree_path(tree):
    """Absolute path of build tree @p tree."""
    return os.path.join(BUILD_ROOT, tree)


# A two-way split. A suite is a directory with exactly one .c of cases, and its generated runner sits
# beside it.
#
#   unit/test_<header>/        one per header in include/, which asserts what that header alone states
#   integration/test_<name>/   more than one header together
#
# discover() skips a group that is not there. The name integration/ exists so that the first suite
# that crosses two headers has somewhere to go that is not unit/. In unit/ it reports a failure
# against a header that it only borrows.
UNIT = os.path.join(ROOT, "test", "unit")
INTEGRATION = os.path.join(ROOT, "test", "integration")
GENERATED_RUNNER = "unity_runner.c"

# What the generate_test_runner.rb of Unity collects, and the shape that a case must have for that.
UNITY_CASE = re.compile(r"^[ \t]*void[ \t]+(test_\w+)[ \t]*\([ \t]*(?:void)?[ \t]*\)", re.M)
NEAR_MISS = re.compile(r"^[ \t]*void[ \t]+(\w+)[ \t]*\([ \t]*(?:void)?[ \t]*\)[ \t]*\r?\n[ \t]*\{", re.M)
NOT_A_CASE = ("setUp", "tearDown", "main", "suiteSetUp", "suiteTearDown")

# A conditional, and the two directives that end or invert one. ANY_IF matches the #if prefix, which
# covers #ifdef and #ifndef, and the depth count sees every directive that opens a conditional.
ANY_IF = re.compile(r"^[ \t]*#[ \t]*if")
ANY_ELSE = re.compile(r"^[ \t]*#[ \t]*el(se|if)")
ANY_ENDIF = re.compile(r"^[ \t]*#[ \t]*endif")


def runner_cases(path):
    """The cases Unity's generator will register in @p path, and the ones it will walk past."""
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    found = UNITY_CASE.findall(text)
    missed = [n for n in NEAR_MISS.findall(text) if n not in found and n not in NOT_A_CASE]
    return found, missed


def conditional_cases(path):
    """Every registered case in @p path whose definition sits inside a preprocessor conditional.

    Unity's generator reads case names out of the source text. The runner still declares and calls
    such a case. Where the conditional went the other way, the definition is absent, and the suite
    fails to LINK. A failed link is a build that somebody has to read, and it is louder than a case
    that quietly never ran.

    A case whose body must vary by target puts the #if inside the case. There every arm still
    compiles into one definition that the runner can reach.
    """
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    out = []
    depth = 0
    for line in lines:
        if ANY_ENDIF.match(line):
            depth = max(depth - 1, 0)
            continue
        if ANY_ELSE.match(line):
            continue
        if ANY_IF.match(line):
            depth += 1
            continue
        match = UNITY_CASE.match(line)
        if match and depth > 0:
            out.append(match.group(1))
    return out


def suite_source(suite_dir):
    """The one .c in a suite that holds its cases, or None."""
    if not os.path.isdir(suite_dir):
        return None
    for name in sorted(os.listdir(suite_dir)):
        path = os.path.join(suite_dir, name)
        if name.endswith(".c") and name != GENERATED_RUNNER and runner_cases(path)[0]:
            return path
    return None


def discover():
    """Every suite directory, which is any dir with a .c that has a case the generator collects."""
    out = []
    for base in (UNIT, INTEGRATION):
        if not os.path.isdir(base):
            continue
        for dirpath, _dirnames, filenames in os.walk(base):
            if any(f.endswith(".c") and f != GENERATED_RUNNER for f in filenames):
                if suite_source(dirpath):
                    out.append(dirpath)
    return sorted(out)


def find_ruby():
    """Ruby runs the generator of Unity. An absent ruby is an error, never a silent skip."""
    return shutil.which("ruby")


def generate_runner(suite_dir, unity_rb):
    """Emit suite_dir/unity_runner.c from the one source that holds the cases."""
    candidates = [f for f in sorted(os.listdir(suite_dir)) if f.endswith(".c") and f != GENERATED_RUNNER]
    sources = [f for f in candidates if runner_cases(os.path.join(suite_dir, f))[0]]
    if not sources:
        for name in candidates:
            _, missed = runner_cases(os.path.join(suite_dir, name))
            if missed:
                raise SystemExit(
                    "runners: %s holds no case Unity's generator will register.\n"
                    "  It collects file-scope `void test_<name>(void)` and nothing else, so these\n"
                    "  are walked past and never run: %s\n"
                    "  Rename each to test_<name> - a case the generator skips costs coverage in\n"
                    "  silence, because the suite still passes."
                    % (os.path.relpath(os.path.join(suite_dir, name), ROOT), ", ".join(missed))
                )
        raise SystemExit("runners: no test case found in %s" % os.path.relpath(suite_dir, ROOT))
    # The generator takes one input file and emits one main(). It cannot register cases across
    # several sources from any single one of them.
    if len(sources) > 1:
        raise SystemExit(
            "runners: %s holds test cases in %d sources (%s).\n"
            "  Unity's generator registers one source per runner, so the rest would never run.\n"
            "  Put the cases in one file, or give each file its own suite directory."
            % (os.path.relpath(suite_dir, ROOT), len(sources), ", ".join(sources))
        )
    ruby = find_ruby()
    if not ruby:
        raise SystemExit("runners: ruby not found on PATH - install it (choco install ruby)")
    if not os.path.isfile(unity_rb):
        raise SystemExit("runners: Unity's generate_test_runner.rb not found at %s" % unity_rb)
    src = os.path.join(suite_dir, sources[0])
    out = os.path.join(suite_dir, GENERATED_RUNNER)
    subprocess.run([ruby, unity_rb, src, out], check=True)
    # The generator of Unity opens its output in text mode. On Windows every line lands CRLF, while
    # .gitattributes holds this tree at LF in the repository and LF in the checkout. Git tracks the
    # runner, so that difference shows as a modified file after every build that writes one. Git
    # normalizes the content that it stores either way. The bytes written here leave the checkout
    # as the build found it, on every platform. This is a no-op where the generator wrote LF.
    with open(out, "rb") as fh:
        written = fh.read()
    lf = written.replace(b"\r\n", b"\n")
    if lf != written:
        with open(out, "wb") as fh:
            fh.write(lf)
    # Report the near misses also on success: the runner exists, and these still never ran.
    found, missed = runner_cases(src)
    if missed:
        print(
            "runners: %s registered %d cases, and walked past %s - rename each to test_<name>"
            % (os.path.relpath(src, ROOT), len(found), ", ".join(missed)),
            file=sys.stderr,
        )
    return out


# ------------------------------------------------------------------------------------------------
# Build trees
# ------------------------------------------------------------------------------------------------
# Each tree carries the flags that define it. With the flags here, a run of one tree takes no
# remembered shell invocation.
TREES = {
    "build": {
        "what": "the library as it ships",
        "args": [],
    },
    "build-werror": {
        "what": "the same, with every warning an error",
        # This library is headers that a consumer compiles inside its own translation unit. A warning
        # from the headers appears in that build, against that file. A diagnostic that nobody has to
        # fix here is one that somebody else has to read.
        "args": ["-DEMBEDDED_TYPES_WERROR=ON"],
    },
    "build-tsan": {
        "what": "the same, under the thread sanitizer",
        # The turnstile's suite runs threads on one set, and the sanitizer reports each race between them. GCC and
        # Clang have it; MSVC does not.
        "args": ["-DCMAKE_C_FLAGS=-fsanitize=thread -g -O1", "-DCMAKE_EXE_LINKER_FLAGS=-fsanitize=thread"],
    },
    "build-asan": {
        "what": "the same, under the address and undefined behavior sanitizers",
        # Each fault the two sanitizers find stops the suite, and the case that ran it fails.
        "args": ["-DCMAKE_C_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -g",
                 "-DCMAKE_EXE_LINKER_FLAGS=-fsanitize=address,undefined"],
    },
    "build-cov": {
        "what": "instrumented for gcov, with always_inline off",
        # --coverage on the compile and the link. The atomic update retains each count exact under the threads
        # of the suites. test/support/coverage_inline.h gives each header function one body in each unit. LTO is
        # off, so that each count stays with the line of the source it counts.
        "args": [
            "-DEMBEDDED_TYPES_LTO=OFF",
            "-DCMAKE_C_FLAGS=--coverage -fprofile-update=atomic -O0 -g -include "
            + os.path.join(ROOT, "test", "support", "coverage_inline.h"),
            "-DCMAKE_EXE_LINKER_FLAGS=--coverage",
        ],
    },
}


def msvc_environment_script():
    """The script that sets MSVC's environment on this host, or None where there is none to set.

    nvcc on Windows compiles through MSVC's cl and links through MSVC's link. Both read their
    include and library paths from the environment that script sets. Outside it, Git's own link
    comes first on PATH, and the CUDA check fails on it.
    """
    if os.name != "nt":
        return None
    roots = [r"C:\Program Files (x86)\Microsoft Visual Studio", r"C:\Program Files\Microsoft Visual Studio"]
    found = []
    for root in roots:
        found += glob.glob(os.path.join(root, "*", "*", "VC", "Auxiliary", "Build", "vcvarsall.bat"))
    return sorted(found)[-1] if found else None


def toolchain_environment():
    """The environment cmake runs in: the process's own, with MSVC's set on top where nvcc is present on Windows.

    The device suites alone need nvcc's host toolchain in the environment. A
    host without nvcc, or without MSVC, runs cmake as it is, and the build leaves the device suites out.
    """
    env = dict(os.environ)
    script = msvc_environment_script()
    if script is None or shutil.which("nvcc") is None:
        return env
    told = subprocess.run(["cmd", "/c", "call", script, "x64", ">nul", "&&", "set"], capture_output=True, text=True)
    if told.returncode != 0:
        return env
    for line in told.stdout.splitlines():
        name, sep, value = line.partition("=")
        if sep:
            env[name] = value
    return env


def run(cmd, quiet=True):
    """Run a command from the repository root, in the toolchain's environment, and hand back its completed process."""
    env = toolchain_environment()
    if quiet:
        return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, env=env)
    return subprocess.run(cmd, cwd=ROOT, text=True, env=env)


def borrowed_toolchain(skip):
    """Generator and compiler taken from whichever tree is already configured.

    cmake's default generator is not always the one that works on a given machine. A tree that
    already built is proof of one that does. This function reads it back, so the toolchain path stays
    in one place.
    """
    keys = {
        "CMAKE_GENERATOR": "-G",
        "CMAKE_C_COMPILER": "-DCMAKE_C_COMPILER=",
        "CMAKE_MAKE_PROGRAM": "-DCMAKE_MAKE_PROGRAM=",
    }
    for tree in TREES:
        if tree == skip:
            continue
        cache = os.path.join(tree_path(tree), "CMakeCache.txt")
        if not os.path.isfile(cache):
            continue
        out = []
        with open(cache, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                name, sep, value = line.partition(":")
                if not sep or name not in keys:
                    continue
                value = value.partition("=")[2].strip()
                out += [keys[name] + value] if keys[name].endswith("=") else [keys[name], value]
        if out:
            return out
    return []


def configure(tree):
    """Configure @p tree if it is not there yet."""
    if os.path.isfile(os.path.join(tree_path(tree), "CMakeCache.txt")):
        return 0
    cmd = ["cmake", "-S", ".", "-B", tree_path(tree), "-DCMAKE_BUILD_TYPE=Debug", "-DEMBEDDED_TYPES_BUILD_TESTS=ON"]
    cmd += TREES[tree]["args"] + borrowed_toolchain(tree) + shlex.split(CMAKE_ARGS)
    completed = run(cmd)
    if completed.returncode != 0:
        sys.stderr.write(completed.stdout[-3000:] + completed.stderr[-3000:])
        print("configure of %s failed" % tree)
        return 1
    print("configured %s - %s" % (tree, TREES[tree]["what"]))
    return 0


def build(tree, jobs):
    """Build @p tree, and report only what went wrong."""
    if configure(tree) != 0:
        return 1
    # A generator with many configurations builds the one named here, which ctest below runs
    completed = run(["cmake", "--build", tree_path(tree), "--config", "Debug", "-j", str(jobs)])
    if completed.returncode != 0:
        sys.stdout.write(completed.stdout[-4000:])
        sys.stderr.write(completed.stderr[-4000:])
        print("build of %s failed" % tree)
        return 1
    print("%s built" % tree)
    return 0


def ctest(tree, pattern):
    """Run @p tree's suites, and name the ones that failed."""
    # A generator with many configurations has each test once a configuration, and ctest runs none unnamed
    cmd = ["ctest", "--test-dir", tree_path(tree), "-C", "Debug", "--output-on-failure"]
    if pattern:
        cmd += ["-R", pattern]
    completed = run(cmd)

    for line in completed.stdout.splitlines():
        if "tests passed" in line or "tests failed" in line:
            print("  %s: %s" % (tree, line.strip()))
    if completed.returncode != 0:
        for line in completed.stdout.splitlines():
            if "(Failed)" in line or ":FAIL" in line:
                print("    " + line.strip())
    return completed.returncode


def cmd_build(parsed):
    return build(parsed.tree, parsed.jobs)


def cmd_test(parsed):
    if build(parsed.tree, parsed.jobs) != 0:
        return 1
    return 1 if ctest(parsed.tree, parsed.filter) != 0 else 0


def cmd_coverage(parsed):
    """Build build-cov, run its suites, and report what of include/ they reached.

    The counters carry a stamp from the notes file beside them at build time. The command removes the counters of
    the last run after the build and before the run. Thus a report always describes the binaries that produced it.
    The tool gcovr reads the counters, and --sonarqube writes the report that the scan reads, coverage.xml in the
    tree.
    """
    tree = "build-cov"
    if not parsed.no_build and build(tree, parsed.jobs) != 0:
        return 1
    if not parsed.no_run and coverage_run(tree) != 0:
        return 1
    report_json = os.path.join(tree_path(tree), "coverage.json")
    # No --exclude-unreachable-branches. That option drops the branches that gcovr reads as unreachable from the
    # source. Each branch of the compiler's records stays in the count, and a reader rules on each one.
    completed = run([
        sys.executable, "-m", "gcovr", "--root", ".", "--filter", "include/",
        "--print-summary", "--sonarqube", os.path.join(tree_path(tree), "coverage.xml"), "--json", report_json,
        tree_path(tree),
    ])
    if completed.returncode != 0:
        sys.stderr.write(completed.stderr[-4000:])
        print("gcovr failed")
        return 1
    for line in (completed.stdout + completed.stderr).splitlines():
        if line.startswith(("lines:", "functions:", "branches:")):
            print("  " + line)
    return report_gaps(report_json) if parsed.gaps else 0


def coverage_run(tree):
    """The counters of the last run of @p tree removed, then its suites run. Returns the result of ctest."""
    stale = []
    for base, _dirs, files in os.walk(tree_path(tree)):
        stale += [os.path.join(base, name) for name in files if name.endswith(".gcda")]
    for name in stale:
        os.unlink(name)
    print("cleared %d counter files" % len(stale))
    return ctest(tree, None)


def line_runs(numbers):
    """The sorted line numbers as (first, last) runs, so a function that no case calls prints as one range."""
    runs = []
    for number in numbers:
        if runs and number == runs[-1][1] + 1:
            runs[-1] = (runs[-1][0], number)
        else:
            runs.append((number, number))
    return runs


def source_line(path, number):
    """Line @p number of @p path, for a report that names a gap and shows it."""
    try:
        with open(os.path.join(ROOT, path), encoding="utf-8", errors="replace") as fh:
            for index, line in enumerate(fh, 1):
                if index == number:
                    return line.strip()
    except OSError:
        pass
    return "<unavailable>"


def report_gaps(report_json):
    """Name each line and each branch of include/ that no suite reached, with its source.

    The JSON of gcovr has one entry for each line in each translation unit that compiled it. Each suite compiles
    the headers, so one line arrives once for each suite. The entries combine before any count: a line has
    coverage where any suite reached it, and a branch where any suite took it. Returns 1 where a gap remains.
    """
    with open(report_json, encoding="utf-8") as fh:
        document = json.load(fh)
    files = []
    for entry in document["files"]:
        path = entry["file"].replace("\\", "/")
        lines, branches = merged_counts(entry)
        reached_lines = sum(1 for count in lines.values() if count > 0)
        reached_branches = sum(1 for count in branches.values() if count > 0)
        print("%s  %d/%d lines, %d/%d branches" % (path, reached_lines, len(lines), reached_branches, len(branches)))
        missed_lines = sorted(number for number, count in lines.items() if count == 0)
        missed_branches = sorted({number for (number, _index), count in branches.items() if count == 0})
        if missed_lines or missed_branches:
            files.append((path, branches, missed_lines, missed_branches))
    for path, branches, missed_lines, missed_branches in files:
        print_gaps(path, branches, missed_lines, missed_branches)
    missed = sum(len(row[2]) + len(row[3]) for row in files)
    print("\n%d files with gaps, %d lines and branch lines unreached" % (len(files), missed))
    return 1 if files else 0


def merged_counts(entry):
    """The count of each line and of each branch of one file of the gcovr JSON, summed over its entries."""
    lines, branches = {}, {}
    for line in entry["lines"]:
        if line.get("gcovr/noncode"):
            continue
        number = line["line_number"]
        lines[number] = lines.get(number, 0) + line["count"]
        for index, branch in enumerate(line.get("branches", [])):
            branches[(number, index)] = branches.get((number, index), 0) + branch["count"]
    return lines, branches


def print_gaps(path, branches, missed_lines, missed_branches):
    """Each unreached line of @p path as a range, and each line with an untaken branch, with its source."""
    print("\n=== %s" % path)
    for first, last in line_runs(missed_lines):
        span = "%d-%d" % (first, last)
        if first == last:
            span = "%d" % first
        print("  line   %s:%s | %s" % (path, span, source_line(path, first)))
    for number in missed_branches:
        counts = [count for (line, _index), count in branches.items() if line == number]
        taken = sum(1 for count in counts if count > 0)
        print("  branch %s:%d %d/%d | %s" % (path, number, taken, len(counts), source_line(path, number)))


def cmd_suites(parsed):
    unregistered = []
    conditional = []
    for suite_dir in discover():
        src = suite_source(suite_dir)
        found, missed = runner_cases(src)
        guarded = conditional_cases(src)
        name = os.path.relpath(suite_dir, ROOT).replace("\\", "/")
        unregistered += [(name, case) for case in missed]
        conditional += [(name, case) for case in guarded]
        note = "" if not missed else "   NOT REGISTERED: " + ", ".join(missed)
        note += "" if not guarded else "   INSIDE AN #if: " + ", ".join(guarded)
        print("%-46s %2d cases%s" % (name, len(found), note))

    if unregistered:
        print("\n%d definitions look like cases and will never run:\n" % len(unregistered))
        for suite, case in unregistered:
            print("   %-40s %s" % (suite, case))
        print(
            "\n  Unity's generator collects file-scope `void test_<name>(void)` and nothing else.\n"
            "  Rename each to test_<name>. The suite passes either way, which is the problem."
        )

    if conditional:
        print("\n%d cases sit inside a preprocessor conditional:\n" % len(conditional))
        for suite, case in conditional:
            print("   %-40s %s" % (suite, case))
        print(
            "\n  The generator does not see the conditional. The runner declares and calls each\n"
            "  of these however it went. Where it went the other way the definition is gone and the\n"
            "  suite fails to link.\n"
            "\n"
            "  Move the #if inside the case, so every arm compiles into one definition."
        )

    if not unregistered and not conditional:
        print("\nevery case is registered, and none is compiled away by a conditional")
        return 0
    return 1 if parsed.strict else 0


def cmd_cases(parsed):
    for suite_dir in parsed.suite:
        src = suite_source(suite_dir)
        if not src:
            print("%s: no collectable case" % suite_dir)
            continue
        found, missed = runner_cases(src)
        guarded = set(conditional_cases(src))
        print("%s" % os.path.relpath(src, ROOT).replace("\\", "/"))
        for name in found:
            print("   %-12s %s" % ("registered" if name not in guarded else "CONDITIONAL", name))
        for name in missed:
            print("   WALKED PAST  %s" % name)
    return 0


def cmd_runners_gen(parsed):
    for suite_dir in parsed.suite:
        out = generate_runner(suite_dir, parsed.unity)
        print("wrote %s" % os.path.relpath(out, ROOT).replace("\\", "/"))
    return 0


STE_CHECK = os.path.join(ROOT, "test", "ste_check.py")
STE_RATCHET = os.path.join(ROOT, "test", "ste_ratchet.tsv")
API_PAGES = os.path.join(ROOT, "tools", "api_pages.py")


def cmd_ste(parsed):
    """Hold each technical document to ASD-STE100: no document can have more findings than test/ste_ratchet.tsv.

    test/ste_check.py does the check, and orior, MMgr and embedded_types hold the same file. The option --show lists
    the findings of the documents that it names, or of the tree. The option --lower writes the count of each document into the
    ratchet, and it can lower a count but it cannot raise one. The pre-commit hook and the ste test in the suite
    run the ratchet. Vocabulary belongs to the banned-word check of orior, and this check reads no word list.

    The ratchet run also checks the API pages in docs/api. tools/api_pages.py makes them from the Doxygen comments
    in include/. A page that does not match its header stops the run, and so does one finding in a page.
    """
    if parsed.show is not None:
        return subprocess.run([sys.executable, STE_CHECK] + (parsed.show or ["."]), cwd=ROOT).returncode
    if parsed.lower:
        return subprocess.run([sys.executable, STE_CHECK, "--ratchet-write", STE_RATCHET, "."], cwd=ROOT).returncode
    documents = subprocess.run([sys.executable, STE_CHECK, "--ratchet", STE_RATCHET, "."], cwd=ROOT).returncode
    pages = subprocess.run([sys.executable, API_PAGES, "--check"], cwd=ROOT).returncode
    return documents or pages


def cmd_site(parsed):
    """Build the site into build/site, as the docs workflow builds it: strict, and stopped by an ASD-STE100 finding."""
    env = dict(os.environ, NO_MKDOCS_2_WARNING="1")
    command = [sys.executable, "-m", "mkdocs", "serve" if parsed.serve else "build", "--strict"]
    return subprocess.run(command, cwd=ROOT, env=env).returncode


def cmd_prove(parsed):
    """Run each proof harness and thread client under test/prove under each arm, or those named.

    test/prove/prove.py does the work, and its docstring states what each arm holds. The run's logs go under the
    build root as prove-<stamp>.
    """
    sys.path.insert(0, os.path.join(ROOT, "test", "prove"))
    import prove  # noqa: PLC0415  the module is only importable once its folder is on the path
    import time  # noqa: PLC0415

    run_root = os.path.join(BUILD_ROOT, "build", "prove-" + time.strftime("%Y%m%d-%H%M%S"))
    return prove.prove(ROOT, run_root, parsed.name, parsed.model, parsed.arm)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    # The whole build is a few small suites. Parallelism buys little and a low default retains the
    # machine usable while it runs.
    parser = sub.add_parser("build", help="configure if needed, then build")
    parser.add_argument("--tree", default="build", choices=sorted(TREES), help="which build tree")
    parser.add_argument("--jobs", type=int, default=2, help="build parallelism")
    parser.set_defaults(fn=cmd_build)

    parser = sub.add_parser("test", help="build, then run the suites")
    parser.add_argument("--tree", default="build", choices=sorted(TREES), help="which build tree")
    parser.add_argument("--filter", help="only suites matching this regex")
    parser.add_argument("--jobs", type=int, default=2, help="build parallelism")
    parser.set_defaults(fn=cmd_test)

    parser = sub.add_parser("coverage", help="what of include/ the suites reached, and coverage.xml for the scan")
    parser.add_argument("--gaps", action="store_true", help="name each line and branch that no suite reached")
    parser.add_argument("--no-build", action="store_true", help="report on what is already built")
    parser.add_argument("--no-run", action="store_true", help="report on the counters already there")
    parser.add_argument("--jobs", type=int, default=2, help="build parallelism")
    parser.set_defaults(fn=cmd_coverage)

    parser = sub.add_parser("suites", help="every suite, its cases, and what will never run")
    parser.add_argument("--strict", action="store_true", help="exit non-zero on a finding, for a CI gate")
    parser.set_defaults(fn=cmd_suites)

    parser = sub.add_parser("cases", help="what Unity will register, and what it will walk past")
    parser.add_argument("suite", nargs="+")
    parser.set_defaults(fn=cmd_cases)

    parser = sub.add_parser("runners", help="Unity runner generation")
    psub = parser.add_subparsers(dest="sub", required=True)
    gen = psub.add_parser("gen", help="write a suite's unity_runner.c")
    gen.add_argument("suite", nargs="+")
    gen.add_argument("--unity", required=True, help="path to Unity's auto/generate_test_runner.rb")
    gen.set_defaults(fn=cmd_runners_gen)

    parser = sub.add_parser("ste", help="every technical document checked against ASD-STE100 with the ratchet")
    parser.add_argument("--show", nargs="*", help="list the findings of these documents, or of the tree")
    parser.add_argument("--lower", action="store_true", help="write each document's count into the ratchet")
    parser.set_defaults(fn=cmd_ste)

    parser = sub.add_parser("prove", help="each proof harness and thread client under test/prove, under its provers")
    parser.add_argument("--name", action="append",
                        help="a harness or a client by name, without _prove.c or _threads.c, any number of times")
    parser.add_argument("--arm", action="append", help="cbmc, genmc, match, litmus or mutate, any number of times")
    parser.add_argument("--model", action="append", help="a memory model by name, without its dashes, any number of times")
    parser.set_defaults(fn=cmd_prove)

    parser = sub.add_parser("site", help="the site built into build/site, as the docs workflow builds it")
    parser.add_argument("--serve", action="store_true", help="serve the site and build it again at each edit")
    parser.set_defaults(fn=cmd_site)

    parsed = ap.parse_args()
    return parsed.fn(parsed)


if __name__ == "__main__":
    sys.exit(main())
