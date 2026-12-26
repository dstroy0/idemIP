#!/usr/bin/env python3
# MMgr - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception OR LicenseRef-Commercial OR LicenseRef-Educational
"""MMgr test harness: suite discovery and Unity runner generation.

  harness.py build [--tree T] [--fresh]       configure if needed, then build
  harness.py test [--tree T] [--filter RE]    build, then run the suites
  harness.py fuzz [--seconds S] [--filter RE] build the fuzz harnesses, then run them as tests or S seconds each
  harness.py verify [--module M] [--tag T]    every toolchain's build of a module: behavior, IR, lowering, disasm
  harness.py nolibc [--toolchain T] [--build B]  src/ by every host toolchain, LTO too: no C library in IR, object, link
  harness.py prove [--harness H] [--arm A]    each proof harness proved on the C by CBMC and on the machine code
  harness.py ste [--show [DOC ...]] [--lower] every technical document checked against ASD-STE100 with the ratchet
  harness.py ab                               both sides of the A/B, one after the other
  harness.py coverage [--worst N] [--gaps]    build, run and report what src/ the suites reached
  harness.py coverage --no-build --no-run --arms F:L   each arm of a branch, per translation unit
  harness.py trees                            which build trees exist and which one each name uses
  harness.py stray                            anything outside build/ that a build looks to have made
  harness.py device list                      which on-device benches exist and what is built
  harness.py device build B --target T        configure and build one bench for one part
  harness.py device flash B --target T --port P   flash the image that build produced
  harness.py suites                          every suite, its cases, and the capabilities it needs
  harness.py runners gen <dir> --unity <rb>  write <dir>/unity_runner.c
  harness.py runners device <dir> --out <cu> write the unit of the device suite of <dir>, --check for why none
  harness.py cases <dir>                     what Unity will register, and what it will walk past
  harness.py generated                       are the generated headers what their generators emit
  harness.py targets [--strict]              compile the module for every part, check its derivation
  harness.py remote <host> [--user U]        build and run the suite on another machine over ssh

This is the only entry point. Everything else here is a module, and a build reached any other way is
a build whose flags nobody wrote down.

Every tree lives under one container, build/, named for what it is and stamped with its date and
time: build/build-20260831-181500. Two builds can then never share objects, and a tree can stay
for a later comparison in place of a loss. A build retains its tree between invocations,
because a fresh one costs a full configure and a full compile every time. The --fresh option forces
a new one, the thing a changed target or a changed toolchain needs. The newest three per name stay and
the older ones go on the way in.

There are eight host trees and each one is a different question: each carries its own flags here
instead of in somebody's shell history:

  build           the library, as it ships
  build-oracle    MMGR_TEST_ORACLE on: every suite that includes oracle_divergence.h calls libc
  build-cov       instrumented, always_inline off, link time optimization off
  build-dma       DMA on, with recovery, the boundary word check and a settle window
  build-dma-lean  DMA on, with recovery and the settle window off
  build-extram    external memory on
  build-banks     banks of 64 bytes, so every pool spans many banks and every writer moves a frame
  build-fuzz      the libFuzzer harnesses, one for each module, under the address and undefined behavior sanitizers

One more tree answers a question about the GPU:

  build-device    MMGR_DEVICE on: every module also as CUDA, for the GPU

The device tree needs nvcc, and on Windows it runs in the environment of vcvarsall, since nvcc takes cl as the
compiler of its host pass. It names its own generator and compiler, Ninja and cl, and borrows none.

The device benches are ESP-IDF projects, which is a second build system with its own toolchain and
environment. To reach it needs a shell: this file writes the shell script out, runs it, and
removes it when it succeeds. A script retained in the tree is a second place the paths live, and it
drifts from what this file computes. One generated from the paths this file just resolved cannot.
A script that fails stays behind with its path printed. A build that failed is exactly when the
command that ran is worth a read.

The last two matter. The compiler honors always_inline at -O0. With it on, every call site of a
header entry gets its own copy of that entry's branch records. The report then counts optimizer
copies instead of source branches. Link time optimization rewrites the code across translation
units before the read of the counters, which measures something that is not what anyone wrote.

Two environment variables, because a first build has nothing to infer them from:

  MMGR_BUILD_ROOT   where the trees are made, ROOT by default. Windows caps a full object path at
                    250 characters and this tree's deepest object sits ~180 below its build dir, and
                    a checkout more than ~60 characters down cannot build in place at all.
  MMGR_CMAKE_ARGS   extra configure arguments, split like a shell would. The generator and the
                    compiler are otherwise read off a tree that already built, which answers
                    nothing in a fresh clone or worktree whose first build is this one.

`ab` runs the two sides one after the other, never at once. Two full builds at the same time are
what makes this machine unusable, and the comparison does not need them concurrent.

The mechanisms here are generic; the names, the paths and the two patterns that key on a per-project
idiom are this tree's.

A capability is a set of translation units the config selects. A suite whose capabilities are off
does not build at all:

  cmake -S . -B build -DMMGR_ENABLE_DMA=OFF

The capabilities each suite needs are test/CMakeLists.txt's map, the one `suites` reads. A
suite that names a capability it never drives, or drives one it does not name, is a defect. That
is how a reduced build fails while the full one passes.

A case Unity's generator does not collect is not an error to the generator. The runner never
registers it, and the suite passes while the case never ran. `cases` and `runners gen` both break
that silence and name the near misses.

Generators write some of src/, and nobody writes it by hand. It is tables nobody can check by
eye: the ASCII class bitmaps, the anchor cost profiles and the powers of five. The next run of
the generator quietly undoes any edit by hand. `generated` compares what is on disk against what
the generators emit and says which is which. It covers whole modules and never only headers. The
ASCII module's .c and its CMakeLists.txt come out of the same generator as its header, and a
profile is a .c.
"""

import argparse
import csv
import datetime
import fnmatch
import glob
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import time

# No __pycache__ beside the source. This process imports bench.py out of the bench tree, and the
# interpreter writes bytecode next to whatever it imports. That is a generated directory in the
# checkout, left by the one tool whose job is to retain generated things in a single place.
sys.dont_write_bytecode = True

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Where the build trees live. ROOT by default, because a tree beside the source is what anyone
# expects to find. MMGR_BUILD_ROOT moves them, which is not a convenience: Windows caps a full
# object path at 250 characters, and this tree's deepest object sits ~180 below its build dir. A
# checkout more than ~60 characters down cannot build in place at all. The cap is the compiler's: the only fix is a shorter prefix.
BUILD_ROOT = os.path.abspath(os.environ.get("MMGR_BUILD_ROOT", ROOT))

# Extra configure arguments, split like a shell would. borrowed_toolchain() reads the generator and
# the compiler off a tree that already built. That answers the question everywhere there is such a
# tree, and nowhere there is not. A fresh clone or worktree whose first build is this one has no
# such tree. The default cmake generator is not always one that works on a given machine. A first
# build with nothing to borrow from needs somewhere to hear the answer.
CMAKE_ARGS = os.environ.get("MMGR_CMAKE_ARGS", "")


# Every build tree lives under one container and nowhere else. A tree written beside the source, or
# into whatever directory a command happened to run from, is how two builds come to share objects.
BUILD_CONTAINER = os.path.join(BUILD_ROOT, "build")

# Which directory each tree uses now. Written here in place of inferred from the newest
# timestamp on disk. A run cut short does not silently hand the next one a half
# configured tree.
BUILD_POINTER = os.path.join(BUILD_CONTAINER, "current.json")

# Trees retained per name before the oldest goes. Small by design: an instrumented tree is
# hundreds of megabytes, and what anyone wants is the last few and never the last month.
BUILD_RETAIN = 3


def build_stamp():
    """A directory-safe stamp for a new tree, to the second."""
    return datetime.datetime.now().strftime("%Y%m%d-%H%M%S")


def read_pointer():
    """Which directory each tree uses now, as the pointer records it."""
    try:
        with open(BUILD_POINTER, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def write_pointer(current):
    """Record which directory each tree uses."""
    os.makedirs(BUILD_CONTAINER, exist_ok=True)
    with open(BUILD_POINTER, "w", encoding="utf-8") as fh:
        json.dump(current, fh, indent=2, sort_keys=True)


# Where the pointer retains the last good toolchain. Underscored so the tree lookups can tell
# it from a tree name without a list of exceptions.
REMEMBERED_TOOLCHAIN = "_toolchain"

# What a cache has to say for a tree to be worth a borrow, and the flag each answer becomes.
TOOLCHAIN_KEYS = {
    "CMAKE_GENERATOR": "-G",
    "CMAKE_C_COMPILER": "-DCMAKE_C_COMPILER=",
    "CMAKE_MAKE_PROGRAM": "-DCMAKE_MAKE_PROGRAM=",
}


def toolchain_from_cache(cache):
    """The generator and compiler flags a configured tree's cache records, or an empty list."""
    if not os.path.isfile(cache):
        return []
    out = []
    with open(cache, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            name, sep, value = line.partition(":")
            if not sep or name not in TOOLCHAIN_KEYS:
                continue
            value = value.partition("=")[2].strip()
            flag = TOOLCHAIN_KEYS[name]
            out += [flag + value] if flag.endswith("=") else [flag, value]
    return out


def remember_toolchain(path):
    """Record the toolchain a tree configured with: it outlives that tree.

    Trees rotate. Without this, a machine with a hundred builds behind it arrives at the same place
    as a fresh clone. That happens the moment the rotation removes the last tree. The generator
    cmake picks by default is not one that works here.
    """
    args = toolchain_from_cache(os.path.join(path, "CMakeCache.txt"))
    if not args:
        return
    current = read_pointer()
    if current.get(REMEMBERED_TOOLCHAIN) != args:
        current[REMEMBERED_TOOLCHAIN] = args
        write_pointer(current)


def tree_dirs(tree):
    """Directories under the container that belong to @p tree, oldest first.

    Matched against the whole name and not its prefix. "build" is a prefix of "build-oracle". A
    prefix test would let a rotation of one name remove another's trees. The stamp is part of the
    pattern for the same reason. Anything under the container that is not a tree this made stays as
    it is.
    """
    if not os.path.isdir(BUILD_CONTAINER):
        return []
    pattern = re.compile(r"^" + re.escape(tree) + r"-\d{8}-\d{6}$")
    return sorted(
        name
        for name in os.listdir(BUILD_CONTAINER)
        if pattern.match(name) and os.path.isdir(os.path.join(BUILD_CONTAINER, name))
    )


# Asked at max once per run. The query costs about a second, and the answer does not change in the
# middle of a build.
_DEFENDER_RT = "unasked"


def defender_state():
    """Real time protection, and the paths excluded from it. (None, []) where nothing can tell.

    None is an answer, no failure. The query needs the Defender module, which a machine with a
    different anti-virus does not have. To call that "off" would send the reader after the wrong
    thing.
    """
    global _DEFENDER_RT  # noqa: PLW0603  asked once and cached, which is the point of it
    if _DEFENDER_RT != "unasked":
        return _DEFENDER_RT

    _DEFENDER_RT = (None, [])
    if sys.platform == "win32":
        r = subprocess.run(
            [
                "powershell", "-NoProfile", "-Command",
                "[pscustomobject]@{rt=(Get-MpComputerStatus).RealTimeProtectionEnabled;"
                " ex=@((Get-MpPreference).ExclusionPath)} | ConvertTo-Json -Compress",
            ],
            capture_output=True,
            text=True,
        )
        try:
            answer = json.loads(r.stdout.strip())
            raw = [p for p in answer["ex"] if p]
            # Unelevated, Get-MpPreference answers the exclusion query with a sentence about the
            # administrator it wants and never with paths. A compare of the tree against a sentence
            # finds no match and reports "not excluded", which is an assertion this cannot make. So
            # an answer with no path at all becomes None: not knowable from here.
            paths = [p for p in raw if os.path.isabs(p)]
            _DEFENDER_RT = (bool(answer["rt"]), paths if paths or not raw else None)
        except (ValueError, KeyError, TypeError):
            pass
    return _DEFENDER_RT


def defender_covers(path):
    """True when real time protection is on and no exclusion covers @p path.

    The exclusion decides and the switch does not. Protection on says nothing about this tree if an
    exclusion already covers the tree. A warning that fires anyway is one that everyone ignores the
    one time it is right.
    """
    realtime, excluded = defender_state()
    if not realtime:
        return False
    if excluded is None:
        # Protection is on and the exclusions are out of reach from here. Worth a report, and the note
        # says which half it knows.
        return True
    target = os.path.normcase(os.path.abspath(path))
    for entry in excluded:
        # An exclusion covers a directory and everything under it: the separator matters, without
        # it "C:\\build" would read as an exclusion of "C:\\build-oracle" too.
        covered = os.path.normcase(os.path.abspath(entry))
        if target == covered or target.startswith(covered + os.sep):
            return False
    return True


def report_defender():
    """Print the Defender note where it is a likely explanation. A no-op anywhere it is not.

    Printed on failures and never on every command. On a good build it is noise. The symptoms it
    explains all arrive as a failure that names no cause. A tree that will not delete, a link step
    that fails on a file nothing else holds, a rebuild slower than the last one.
    """
    if not defender_covers(BUILD_CONTAINER):
        return

    _realtime, excluded = defender_state()
    if excluded is None:
        print(
            "  Windows Defender real time protection is on. Whether %s is excluded from it cannot\n"
            "  be read without an elevated shell: this may already be handled.\n"
            "  It scans every file a build writes and holds a handle open while it does. Where it\n"
            "  is not excluded that makes every build slower, reliably, and breaks a delete or a\n"
            "  link that lands in the same moment, intermittently - so it may be what just happened\n"
            "  here, and it may not be. To check and fix, in an elevated shell:\n"
            "    (Get-MpPreference).ExclusionPath\n"
            "    Add-MpPreference -ExclusionPath '%s'"
            % (os.path.relpath(BUILD_CONTAINER, ROOT).replace("\\", "/"), BUILD_CONTAINER)
        )
    else:
        print(
            "  Windows Defender real time protection is on and %s is not excluded from it.\n"
            "  It scans every file a build writes and holds a handle open while it does. That makes\n"
            "  every build slower, reliably. It also breaks a delete or a link that lands in the same\n"
            "  moment, intermittently - so it may be what just happened here, and it may not be.\n"
            "  Excluding the tree costs nothing to try, in an elevated shell:\n"
            "    Add-MpPreference -ExclusionPath '%s'"
            % (os.path.relpath(BUILD_CONTAINER, ROOT).replace("\\", "/"), BUILD_CONTAINER)
        )


def remove_tree(path):
    """Remove a build tree, and say whether it actually went.

    This clears every read-only bit under the tree first. FetchContent clones Unity into _deps with
    its .git intact, and git holds pack files at 0444, which Windows will not unlink. A plain
    rmtree of any fully built tree stops partway and leaves a directory with the majority of its contents
    gone. That husk still matches the tree pattern: the rotation counts it, `trees` lists it, and
    no later run removes it either.
    """
    for base, dirs, files in os.walk(path):
        for name in dirs + files:
            try:
                os.chmod(os.path.join(base, name), stat.S_IWRITE)
            except OSError:
                # Already gone, or not ours to change. The caller that reads the return reports
                # whatever genuinely blocks the removal, and nothing here guesses at it.
                pass
    shutil.rmtree(path, ignore_errors=True)
    return not os.path.exists(path)


def rotate_trees(tree, retain=BUILD_RETAIN):
    """Remove all but the newest @p retain directories that belong to @p tree.

    The name carries the stamp: a sort of the names sorts them by age with no stat of anything.
    The one the pointer names stays whatever its position. A rotation that removes the tree a
    build is about to use removes the wrong thing.
    """
    live = read_pointer().get(tree)
    mine = tree_dirs(tree)
    for name in mine[: max(0, len(mine) - retain)]:
        if name == live:
            continue
        # Said out loud. A rotation that cannot remove what it selected leaves the container one
        # tree larger every time. Silence turns that into a directory nobody can account for.
        if not remove_tree(os.path.join(BUILD_CONTAINER, name)):
            print("rotation could not remove %s, and it is still counted" % name)
            report_defender()


def tree_path(tree, fresh=False):
    """Absolute path of build tree @p tree, with a new one where @p fresh or none is current.

    A build retains its tree between invocations, because a fresh one means a full configure and a
    full compile every time. The common command runs constantly. What fresh buys is the case
    where reuse would be wrong. A different target, a different toolchain, anything that leaves a
    cache that describes a build nobody asked for.
    """
    current = read_pointer()
    name = current.get(tree)
    if not fresh and name and os.path.isdir(os.path.join(BUILD_CONTAINER, name)):
        return os.path.join(BUILD_CONTAINER, name)

    name = "%s-%s" % (tree, build_stamp())
    current[tree] = name
    write_pointer(current)
    # One fewer than the count retained, because the tree named above is not on disk yet - cmake makes it
    # on the way through configure. A rotation to BUILD_RETAIN here leaves that many behind and then adds
    # one, and the container settles at one more than this file says it retains.
    rotate_trees(tree, BUILD_RETAIN - 1)
    return os.path.join(BUILD_CONTAINER, name)

# A five-way split. A suite is a directory with exactly one .c
# with cases, and its generated runner sits beside it.
#
#   unit/<module>/test_<name>/     one per translation unit, mirroring src/<module>/
#   accuracy/test_<name>/          the value a conversion produces, against a reference that is
#                                  right by construction and never by agreement with this library
#   environment/test_<env>/        one per entry in MMGR_ENVIRONMENTS, asserting that the widths
#                                  the build claims are the widths the code actually got
#   integration/test_<name>/       more than one module together
#   interop/test_<name>/           this library's output against another implementation's
#
# accuracy is separate from unit by design. A unit suite asks whether an entry retains the contract
# its header states. A table-driven module can satisfy that with a table that is internally
# consistent and numerically wrong. An accuracy suite asks what the number actually is.
UNIT = os.path.join(ROOT, "test", "unit")
ACCURACY = os.path.join(ROOT, "test", "accuracy")
ENVIRONMENT = os.path.join(ROOT, "test", "environment")
INTEGRATION = os.path.join(ROOT, "test", "integration")
INTEROP = os.path.join(ROOT, "test", "interop")
GENERATED_RUNNER = "unity_runner.c"

# What Unity's generate_test_runner.rb collects, and the shape a case has to have for the generator to collect it.
UNITY_CASE = re.compile(r"^[ \t]*void[ \t]+(test_\w+)[ \t]*\([ \t]*(?:void)?[ \t]*\)", re.M)
NEAR_MISS = re.compile(r"^[ \t]*void[ \t]+(\w+)[ \t]*\([ \t]*(?:void)?[ \t]*\)[ \t]*\r?\n[ \t]*\{", re.M)
NOT_A_CASE = ("setUp", "tearDown", "main", "suiteSetUp", "suiteTearDown")

# test/CMakeLists.txt's map: which capabilities a suite needs before the build carries it.
SUITE_CAP = re.compile(r"^set\(MMGR_SUITE_CAP_(\w+)\s+([^)]*)\)", re.M)

# A conditional over a capability, and the two directives that end or invert one.
CAP_IF = re.compile(r"^[ \t]*#[ \t]*if[ \t]+MMGR_ENABLE_(\w+)[ \t]*$", re.M)
ANY_IF = re.compile(r"^[ \t]*#[ \t]*if")
ANY_ELSE = re.compile(r"^[ \t]*#[ \t]*el(se|if)")
ANY_ENDIF = re.compile(r"^[ \t]*#[ \t]*endif")


def guarded_cases(path):
    """Each registered case in @p path, with the capabilities whose #if it sits inside.

    Unity's generator reads the case names out of the source text and does not see a preprocessor
    conditional. The runner still declares and calls a case inside a capability's #if. With that
    capability off the definition does not exist and the suite fails to LINK. That makes this the
    same finding as a capability the map does not name.
    """
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    out = {}
    stack = []  # one entry per open #if: the capability it tests, or None
    for line in lines:
        if ANY_ENDIF.match(line):
            if stack:
                stack.pop()
            continue
        if ANY_ELSE.match(line):
            if stack:
                stack[-1] = None  # the other arm is not the capability's
            continue
        if ANY_IF.match(line):
            m = CAP_IF.match(line)
            stack.append(m.group(1) if m else None)
            continue
        m = UNITY_CASE.match(line)
        if m:
            out[m.group(1)] = sorted({c for c in stack if c})
    return out


def suite_caps():
    """The capabilities each suite needs, as test/CMakeLists.txt's map states them."""
    path = os.path.join(ROOT, "test", "CMakeLists.txt")
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    return {name: caps.split() for name, caps in SUITE_CAP.findall(text)}


def runner_cases(path):
    """The cases Unity's generator will register in @p path, and the ones it will walk past."""
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    found = UNITY_CASE.findall(text)
    missed = [n for n in NEAR_MISS.findall(text) if n not in found and n not in NOT_A_CASE]
    return found, missed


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
    """Every suite directory, which is any dir with a .c that has a collectable case."""
    out = []
    for base in (UNIT, ACCURACY, ENVIRONMENT, INTEGRATION, INTEROP):
        if not os.path.isdir(base):
            continue
        for dirpath, _dirnames, filenames in os.walk(base):
            if any(f.endswith(".c") and f != GENERATED_RUNNER for f in filenames):
                if suite_source(dirpath):
                    out.append(dirpath)
    return sorted(out)


def find_ruby():
    """Ruby runs Unity's generator. No Ruby is an error, never a silent skip."""
    return shutil.which("ruby")


def generate_runner(suite_dir, unity_rb):
    """Emit suite_dir/unity_runner.c from the one source that holds the cases."""
    candidates = [f for f in sorted(os.listdir(suite_dir)) if f.endswith(".c") and f != GENERATED_RUNNER]
    sources = [f for f in candidates if runner_cases(os.path.join(suite_dir, f))[0]]
    if not sources:
        for f in candidates:
            _, missed = runner_cases(os.path.join(suite_dir, f))
            if missed:
                raise SystemExit(
                    "runners: %s holds no case Unity's generator will register.\n"
                    "  It collects file-scope `void test_<name>(void)` and nothing else, so these\n"
                    "  are walked past and never run: %s\n"
                    "  Rename each to test_<name> - a case the generator skips costs coverage in\n"
                    "  silence, because the suite still passes."
                    % (os.path.relpath(os.path.join(suite_dir, f), ROOT), ", ".join(missed))
                )
        raise SystemExit("runners: no test case found in %s" % os.path.relpath(suite_dir, ROOT))
    # The generator takes one input file and emits one main(): no single source can register
    # cases spread across several of them.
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
    # Unity's generator opens its output in text mode, and on Windows every line lands CRLF. This
    # tree's .gitattributes holds it at LF in the repository and LF in the work tree. The runner is
    # under version control. So that difference shows as a modified file after every build that
    # regenerates one. git normalizes the content it stores either way. The rewrite here leaves the
    # work tree as the build found it on every platform, a no-op where the generator already wrote LF.
    with open(out, "rb") as fh:
        written = fh.read()
    fixed = written.replace(b"\r\n", b"\n")
    # Unity writes the source path it receives into UnityBegin, and the caller passes this function
    # an absolute one. The same argument as the line endings above applies, and it is worse. An
    # absolute path in a generated file under version control names the machine that produced it.
    # It rewrites itself on every checkout at a different location, and each diff reads as authored
    # work until somebody opens it. The cut of the root here leaves the same bytes on every machine.
    # The cut tries both separators: Unity normalizes the directory it receives to forward slashes
    # and joins the file name with a backslash of its own.
    root_forward = ROOT.replace("\\", "/").encode()
    root_backward = ROOT.replace("/", "\\").encode()
    fixed = fixed.replace(root_forward + b"/", b"").replace(root_backward + b"\\", b"")
    if fixed != written:
        with open(out, "wb") as fh:
            fh.write(fixed)
    # Report the near misses even on success: the runner exists, and these still never ran.
    _, missed = runner_cases(src)
    if missed:
        print(
            "runners: %s registered %d cases, and walked past %s - rename each to test_<name>"
            % (os.path.relpath(src, ROOT), len(runner_cases(src)[0]), ", ".join(missed)),
            file=sys.stderr,
        )
    return out


# A suite that borrows a region and never drives it looks covered and is not.
#
# This tree's shape is the golden one: operands go into <Mod>V.<entry>_args and the call of the
# entry then takes the borrow. So the pattern to match is the assignment into an Args record. The
# word "driven" means some line names the borrow that is not its declaration, its assignment, or a clear.
BIND_DEP = re.compile(r"(\w+)V\.\w*_?args\.(\w+)\s*=\s*(\w+_work)\b")


def _is_setup_use(line, mem):
    """True when this line only declares, binds, or clears the borrow.

    Those three make a dependency ready and do not exercise it. A suite that does only them binds
    a unit it never asks anything of. Where the setup lives does not matter, and this keys on the
    line and never on the function around it.
    """
    esc = re.escape(mem)
    if re.search(r"\b(static|uint8_t)\b.*\b" + esc + r"\b\s*\[", line):
        return True  # the declaration
    if re.search(r"\w+V\.\w*_?args\.\w+\s*=\s*" + esc + r"\b", line):
        return True  # the bind
    if re.search(r"\w+\.(clear|reset|zero)\s*\(\s*" + esc + r"\s*\)", line):
        return True  # made ready, not asked anything
    return False


def undriven_deps(path):
    """Dependencies a suite binds that no line exercises beyond a declaration, a bind and a clear."""
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().split("\n")
    text = "\n".join(lines)
    out = []
    for _ns, dep, mem in set(BIND_DEP.findall(text)):
        driven = any(mem in ln and not _is_setup_use(ln, mem) for ln in lines)
        if not driven:
            out.append((dep, mem))
    return sorted(out)


# ------------------------------------------------------------------------------------------------
# Build trees
# ------------------------------------------------------------------------------------------------
# The DMA schedule's knobs, answered the way a host build answers them. A host defines no counter to
# pin a timer to: the clock is the caller's. The two DMA trees, the target probe and the remote
# columns all start from these. Each replaces a knob by name where it asks a different question.
PRAET_KNOBS = (
    "PRAET_CHANNELS=8u", "PRAET_SETTLE_MICROS=40u", "PRAET_KEEPALIVE_MICROS=250u",
    "PRAET_RECOVERY=1", "EMBED_CLOCK_HZ=240000000u", "EMBED_CLOCK_SOURCE=EMBED_CLOCK_CALLER",
)


def praet_knobs(replaced):
    """PRAET_KNOBS as NAME=value, where each knob @p replaced names takes the value it gives there.

    A replaced knob stays out of the base instead of a repeat after it. A second definition of one
    name is a redefinition warning on every build that sets it, and the suites count warnings.
    """
    names = {knob.split("=", 1)[0] for knob in replaced}
    return [knob for knob in PRAET_KNOBS if knob.split("=", 1)[0] not in names] + list(replaced)


# The boundary word answer the lean arm declares its context with. Test side, the same way the oracle
# is: the library reads no such knob. The suite needs it on the arm where recovery is off, since
# the library refuses the check without recovery.
CRC_OFF = "-DPRAET_SUITE_CRC_CHOICE=AD_VERBI_CONFINIUM_RESTITUE_PAULATIM_CRC_DISABLE"

# Each tree is a question, and the flags are the question. Written down here so that a run of one is
# a command instead of a remembered incantation.
TREES = {
    "build": {
        "what": "the library as it ships",
        "args": [],
    },
    "build-oracle": {
        "what": "every entry with a libc equivalent replaced by that equivalent",
        # Test side. The library has no oracle in it and no option to turn one on. The define
        # reaches test/support/oracle_divergence.h, which pulls in the substitution for the suites
        # that include it. Nothing in src compiles differently.
        "args": ["-DCMAKE_C_FLAGS=-DMMGR_TEST_ORACLE=1"],
    },
    "build-cov": {
        "what": "instrumented, with always_inline and link time optimisation off",
        "args": [
            "-DMMGR_LTO=OFF",
            "-DMMGR_MODULE_OPTIMIZE=OFF",
            "-DCMAKE_C_FLAGS=--coverage -fprofile-update=atomic -O0 -g -include "
            + os.path.join(ROOT, "test", "support", "coverage_inline.h"),
            "-DCMAKE_EXE_LINKER_FLAGS=--coverage",
        ],
    },
    "build-dma": {
        "what": "DMA on, with recovery, the boundary word check and a settle window",
        "args": ["-DMMGR_ENABLE_DMA=ON", "-DMMGR_PRAET_KNOBS=" + ";".join(praet_knobs([]))],
    },
    "build-dma-lean": {
        "what": "DMA on, with recovery and the settle window off",
        "args": [
            "-DMMGR_ENABLE_DMA=ON",
            "-DMMGR_PRAET_KNOBS=" + ";".join(praet_knobs(["PRAET_SETTLE_MICROS=0u", "PRAET_RECOVERY=0"])),
            "-DCMAKE_C_FLAGS=" + CRC_OFF,
        ],
    },
    "build-extram": {
        "what": "external memory on",
        "args": ["-DMMGR_ENABLE_EXTRAM=ON"],
    },
    # A bank of 64 bytes, so a pool of every suite spans many banks, and each writer that stores a boundary moves a
    # frame. The suites then run every path of the frames that a pool past a half's reach takes. small_banks.h keeps
    # the default bank on a closed word too narrow for the pools of the suites.
    "build-banks": {
        "what": "banks of 64 bytes, so every pool spans many banks",
        "args": ["-DCMAKE_C_FLAGS=-include " + os.path.join(ROOT, "test", "support", "small_banks.h")],
    },
    "build-fuzz": {
        "what": "the libFuzzer harnesses, one for each module, under the address and undefined behavior sanitizers",
        "args": ["-DMMGR_FUZZ=ON", "-DMMGR_LTO=OFF", "-DCMAKE_BUILD_TYPE=RelWithDebInfo",
                 "-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded"],
    },
    # nvcc on Windows takes cl as the compiler of its host pass, and cl and link read their paths from the
    # environment that vcvarsall sets. So this tree names its own generator and compiler, and it runs in that
    # environment. It borrows no toolchain from another tree and lends none: a toolchain of another tree has no CUDA.
    "build-device": {
        "what": "every module for the GPU as well, through nvcc",
        "args": ["-DMMGR_DEVICE=ON", "-G", "Ninja", "-DCMAKE_C_COMPILER=cl"],
        "own_toolchain": True,
        "msvc": True,
    },
}


def msvc_environment_script():
    """The vcvarsall.bat of the newest Visual Studio on this host, or None where there is none."""
    if os.name != "nt":
        return None
    found = []
    for root in (r"C:\Program Files (x86)\Microsoft Visual Studio", r"C:\Program Files\Microsoft Visual Studio"):
        found += glob.glob(os.path.join(root, "*", "*", "VC", "Auxiliary", "Build", "vcvarsall.bat"))
    return sorted(found)[-1] if found else None


_MSVC_ENVIRONMENT = []


def msvc_environment():
    """The environment of this process with MSVC's for x64 on top, or None where this host has no MSVC.

    vcvarsall runs once, and each later call takes its answer.
    """
    if _MSVC_ENVIRONMENT:
        return _MSVC_ENVIRONMENT[0]
    script = msvc_environment_script()
    if script is None:
        return None
    told = subprocess.run(["cmd", "/c", "call", script, "x64", ">nul", "&&", "set"], capture_output=True, text=True)
    if told.returncode != 0:
        return None
    env = dict(os.environ)
    for line in told.stdout.splitlines():
        name, sep, value = line.partition("=")
        if sep:
            env[name] = value
    _MSVC_ENVIRONMENT.append(env)
    return env


def tree_environment(tree):
    """The environment the commands of @p tree run in: MSVC's for a tree that asks for it, and this process's else."""
    if TREES[tree].get("msvc"):
        env = msvc_environment()
        if env is None:
            raise SystemExit("%s needs MSVC and nvcc on Windows, and this host has no vcvarsall.bat" % tree)
        return env
    return None


def run(cmd, quiet=True, stdin=None, env=None):
    """Run a command from the repository root and hand back its completed process.

    @p stdin feeds text in. cmd_vectors drives a helper that reads a message per line. A file of
    those would put a temporary beside whatever directory it ran from.
    @p env is the environment of the command, and None is the environment of this process.
    """
    if quiet:
        return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, input=stdin, env=env)
    return subprocess.run(cmd, cwd=ROOT, text=True, input=stdin, env=env)


def borrowed_toolchain(skip_path):
    """Generator and compiler taken from whichever tree is already configured.

    cmake's default generator is not always the one that works on a given machine. A tree that
    already built is proof of one that does. Beats a second place to retain a toolchain path.

    @p skip_path is the directory under configuration, and it is the only one this passes over. A
    skip of the whole tree NAME would read as "never borrow from a tree of the type you build". That
    type is the one likely to have one.
    """
    # Read off the directories and never through tree_path. That function makes a directory and
    # rotates when a tree has none, and a probe for a toolchain must not create anything.
    #
    # This considers every tree on disk, newest first, not only the ones the pointer names. A tree
    # that configured still proves a toolchain that works even after another build took the name.
    # A skip of it would send a machine with many builds behind it back to the answer a fresh clone
    # gets.
    # The remembered one first. The pointer is a record of a configure that succeeded, where a tree
    # on disk may be the wreck of one that did not.
    current = read_pointer()
    remembered = current.get(REMEMBERED_TOOLCHAIN, [])
    if remembered:
        return remembered

    for tree in TREES:
        for name in reversed(tree_dirs(tree)):
            path = os.path.join(BUILD_CONTAINER, name)
            if os.path.abspath(path) == os.path.abspath(skip_path):
                continue
            out = toolchain_from_cache(os.path.join(path, "CMakeCache.txt"))
            if out:
                return out
    return []


def configure(tree, fresh=False):
    """Configure @p tree if it is not there yet."""
    # Taken before the path, because tree_path writes the pointer when it makes a new tree. A
    # failed configure has to put back what was there in place of a name left unset.
    was = read_pointer().get(tree)

    path = tree_path(tree, fresh)
    if os.path.isfile(os.path.join(path, "CMakeCache.txt")):
        return 0
    cmd = ["cmake", "-S", ".", "-B", path, "-DCMAKE_BUILD_TYPE=Debug", "-DMMGR_BUILD_TESTS=ON"]
    own = TREES[tree].get("own_toolchain", False)
    cmd += TREES[tree]["args"] + ([] if own else borrowed_toolchain(tree)) + shlex.split(CMAKE_ARGS)
    r = run(cmd, env=tree_environment(tree))
    if r.returncode != 0:
        sys.stderr.write(r.stdout[-3000:] + r.stderr[-3000:])
        print("configure of %s failed" % tree)
        report_defender()
        # A configure that failed still leaves a cache. That cache holds whatever cmake settled on
        # before it stopped: a generator nobody asked for, or a compiler it could not find. The
        # next run sees a cache, treats the tree as configured, and builds against it. Its removal
        # makes a failed configure fail again in place of a half success.
        remove_tree(path)
        current = read_pointer()
        # Put back whatever the name pointed at before. A failed --fresh leaves the current tree
        # in place. It does not unset the name and leave a tree that is still on disk with no name.
        if was and os.path.isdir(os.path.join(BUILD_CONTAINER, was)):
            current[tree] = was
        else:
            current.pop(tree, None)
        write_pointer(current)
        return 1
    if not own:
        remember_toolchain(path)
    print("configured %s - %s" % (os.path.relpath(path, BUILD_ROOT), TREES[tree]["what"]))
    return 0


def build(tree, jobs, fresh=False):
    """Build @p tree, and report only what went wrong."""
    if configure(tree, fresh) != 0:
        return 1
    r = run(["cmake", "--build", tree_path(tree), "-j", str(jobs)], env=tree_environment(tree))
    if r.returncode != 0:
        sys.stdout.write(r.stdout[-4000:])
        sys.stderr.write(r.stderr[-4000:])
        print("build of %s failed" % tree)
        report_defender()
        return 1
    print("%s built" % os.path.relpath(tree_path(tree), BUILD_ROOT))
    return 0


def ctest(tree, pattern):
    """Run @p tree's suites, and name the ones that failed."""
    cmd = ["ctest", "--test-dir", tree_path(tree), "--output-on-failure"]
    if pattern:
        cmd += ["-R", pattern]
    r = run(cmd, env=tree_environment(tree))

    for line in r.stdout.splitlines():
        if "tests passed" in line or "tests failed" in line:
            print("  %s: %s" % (tree, line.strip()))
    if r.returncode != 0:
        for line in r.stdout.splitlines():
            if "(Failed)" in line or ":FAIL" in line:
                print("    " + line.strip())
    return r.returncode


# ------------------------------------------------------------------------------------------------
# Device benches
# ------------------------------------------------------------------------------------------------
# The on-device benches are ESP-IDF projects, which is a second build system with its own toolchain
# and its own environment. To reach it needs a shell. A shell script retained in the tree is a second
# place the paths live. It drifts from what this file computes and is wrong exactly when nobody
# checks. So this file writes the script out, runs it, and removes it on success.
#
# Left behind on failure, with its path printed. A build that failed is when the exact command that
# ran is worth a read. To work it out again from a script that deleted itself is guesswork.
BENCH_ROOT = os.path.join(ROOT, "test", "performance_benching")

# Where an emitted script goes. Under the container with the build trees: one directory holds
# everything a build makes and nothing lands beside the source.
SANDBOX = os.path.join(BUILD_CONTAINER, "sandbox")

# The IDF install this machine carries. Read from the environment where that holds it. A different
# install needs no edit here.
IDF_PATH = os.environ.get("IDF_PATH", r"C:\Espressif\frameworks\esp-idf-v5.5.5")
IDF_TOOLS_PATH = os.environ.get("IDF_TOOLS_PATH", r"C:\Espressif")
IDF_PYTHON = os.environ.get("MMGR_IDF_PYTHON", r"C:\Espressif\python_env\idf5.5_py3.14_env\Scripts\python.exe")


def emit_script(name, body):
    """Write @p body to a script under the sandbox and hand back its path."""
    os.makedirs(SANDBOX, exist_ok=True)
    path = os.path.join(SANDBOX, "%s-%s.ps1" % (name, build_stamp()))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(body)
    return path


def run_script(path, quiet=False):
    """Run an emitted script, remove it on success and leave it on failure."""
    r = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", path],
        cwd=ROOT,
        text=True,
        capture_output=quiet,
    )
    if r.returncode == 0:
        os.unlink(path)
    else:
        print("script retained for reading: %s" % os.path.relpath(path, ROOT).replace("\\", "/"))
    return r


# idf.py invoked by name goes through the Windows .py association on this machine, which prints
# nothing and exits 0. A failure reads as a success and the build directory is never made. Every
# invocation goes through the IDF python explicitly for that reason.
IDF_PREAMBLE = """\
$ErrorActionPreference = "Stop"

# idf.py refuses to run under MSys/Mingw and stops before it configures anything. Those variables
# come down from whichever shell started the harness, and a POSIX shell on this machine sets
# them. A device build reached from one dies on a message about the environment and never
# about the build. Cleared here, an emitted script runs the same way whichever shell got here.
foreach ($name in "MSYSTEM", "MSYSTEM_PREFIX", "MINGW_PREFIX", "MSYS", "MSYS2_PATH_TYPE") {{
    Remove-Item -Path ("env:" + $name) -ErrorAction SilentlyContinue
}}

$env:IDF_PATH = "{idf_path}"
$env:IDF_TOOLS_PATH = "{idf_tools}"
$idfPython = "{idf_python}"

$pairs = & $idfPython "$env:IDF_PATH\\tools\\idf_tools.py" export --format key-value
foreach ($line in $pairs) {{
    if ($line -match '^\\s*([A-Za-z_][A-Za-z0-9_]*)=(.*)$') {{
        Set-Item -Path ("env:" + $matches[1]) -Value $matches[2].Replace('%PATH%', $env:PATH)
    }}
}}
$env:PATH = "$env:IDF_PATH\\tools;" + $env:PATH
$idfPy = "$env:IDF_PATH\\tools\\idf.py"
"""


def bench_names():
    """Every bench project under test/performance_benching that carries a CMakeLists."""
    if not os.path.isdir(BENCH_ROOT):
        return []
    return sorted(
        name
        for name in os.listdir(BENCH_ROOT)
        if os.path.isfile(os.path.join(BENCH_ROOT, name, "CMakeLists.txt"))
    )


def cmd_device_build(a):
    """Configure and build one device bench into its own tree under the container."""
    if a.bench not in bench_names():
        print("no bench called %s. There is: %s" % (a.bench, ", ".join(bench_names())))
        return 1

    proj = os.path.join(BENCH_ROOT, a.bench)
    # Always a new tree. An IDF tree carries the target of its configure. Reuse of one across
    # targets is the case that reports success for a part the image does not fit.
    tree = tree_path("%s-%s" % (a.bench, a.target), fresh=True)

    body = IDF_PREAMBLE.format(idf_path=IDF_PATH, idf_tools=IDF_TOOLS_PATH, idf_python=IDF_PYTHON)
    body += '\nSet-Location "{root}"\n'.format(root=ROOT)
    # sdkconfig into the tree and never beside the source. By default idf.py writes it into the
    # project directory. That leaves generated config in the checkout, and leaves it there after the
    # loss of the tree it describes. The name it writes, plain "sdkconfig", is not what .gitignore
    # covers. In the tree the file comes with the tree, goes with it, and comes again from
    # sdkconfig.defaults for the next one. Forward slashes because the value reaches cmake, which
    # reads a backslash in a -D as an escape.
    sdkconfig = os.path.join(tree, "sdkconfig").replace("\\", "/")
    body += '& $idfPython $idfPy -C "{proj}" -B "{tree}" -D SDKCONFIG="{sdkconfig}" set-target {target}\n'.format(
        proj=proj, tree=tree, sdkconfig=sdkconfig, target=a.target
    )
    # Single braces, and an explicit exit in place of a throw. This line is a plain join and never
    # a format. A doubled brace is not an escape here: it emits a scriptblock wrapped in a
    # scriptblock, which PowerShell prints instead of runs. The guard then never fires and the
    # step reports success no matter what it did.
    body += 'if ($LASTEXITCODE -ne 0) { Write-Error "set-target failed"; exit 1 }\n'
    # Job count capped: ninja defaults to cores + 2, and a full IDF tree at that width takes this
    # machine down.
    body += 'ninja -C "{tree}" -j {jobs}\n'.format(tree=tree, jobs=a.jobs)
    body += 'if ($LASTEXITCODE -ne 0) { Write-Error "build failed"; exit 1 }\n'
    body += "exit 0\n"

    path = emit_script("device-build-%s-%s" % (a.bench, a.target), body)
    r = run_script(path)
    if r.returncode != 0:
        print("device build of %s for %s failed" % (a.bench, a.target))
        return 1
    # An exit code is one witness, the image on disk is a second and an independent one. This command
    # can report a part built while nothing compiled. So this checks for what flash needs here, in
    # place of a flash that finds it absent later and cannot say why.
    if not os.path.isfile(os.path.join(tree, "flash_args")):
        print(
            "device build of %s for %s exited clean and produced no image in %s - treat the exit\n"
            "code as unreliable and read the script that ran"
            % (a.bench, a.target, os.path.relpath(tree, ROOT).replace("\\", "/"))
        )
        return 1
    print("built %s for %s in %s" % (a.bench, a.target, os.path.relpath(tree, ROOT).replace("\\", "/")))
    return 0


def cmd_device_flash(a):
    """Flash the image a previous device build produced."""
    tree = tree_path("%s-%s" % (a.bench, a.target))
    if not os.path.isfile(os.path.join(tree, "flash_args")):
        print("no built image for %s at %s - run: harness.py device build %s --target %s"
              % (a.bench, os.path.relpath(tree, ROOT).replace("\\", "/"), a.bench, a.target))
        return 1

    body = IDF_PREAMBLE.format(idf_path=IDF_PATH, idf_tools=IDF_TOOLS_PATH, idf_python=IDF_PYTHON)
    body += '\nSet-Location "{tree}"\n'.format(tree=tree)
    body += '& $idfPython -m esptool --chip {chip} --port {port} --baud {baud} write_flash "@flash_args"\n'.format(
        chip=a.target, port=a.port, baud=a.baud
    )
    body += 'if ($LASTEXITCODE -ne 0) { Write-Error "flash failed"; exit 1 }\n'
    body += "exit 0\n"

    path = emit_script("device-flash-%s-%s" % (a.bench, a.target), body)
    r = run_script(path)
    if r.returncode != 0:
        print("flash of %s to %s failed" % (a.bench, a.port))
        return 1
    print("flashed %s to %s on %s" % (a.bench, a.target, a.port))
    return 0


def cmd_device_monitor(a):
    """Reset a part and print its console until it goes quiet.

    A bench prints its rows once at startup and then stops. The idf.py monitor serves a person at a
    log and never returns on its own. A fixed-duration read either truncates a slow bench or waits
    out a fast one. So this resets the part, captures from the first line, and stops after --quiet
    of silence. The --seconds value is the ceiling for a part stuck in a loop.
    """
    try:
        import serial  # noqa: PLC0415  only this command needs it, and it is not in the stdlib
    except ImportError:
        print("pyserial is not installed for %s - pip install pyserial" % sys.executable)
        return 1

    try:
        port = serial.Serial(a.port, a.baud, timeout=0.2)
    except serial.SerialException as exc:
        print("cannot open %s: %s" % (a.port, exc))
        return 1

    with port:
        # The bridge drives EN from DTR/RTS. That makes a capture start at the bench's first line
        # in place of partway through whatever it already printed.
        port.dtr = False
        port.rts = True
        time.sleep(0.1)
        port.rts = False

        said = b""
        deadline = time.time() + a.seconds
        last = time.time()
        while time.time() < deadline:
            chunk = port.read(4096)
            if chunk:
                said += chunk
                last = time.time()
                # Written as bytes. A part out of reset emits its ROM banner at a different rate, and
                # the first chunk is always noise. As text it produces replacement characters
                # that a cp1252 console then cannot encode, which crashes the capture before the
                # bench says anything.
                sys.stdout.buffer.write(chunk)
                sys.stdout.buffer.flush()
            elif said and (time.time() - last) > a.quiet:
                break

    if not said:
        print("%s said nothing in %gs - wrong port, wrong baud, or nothing flashed" % (a.port, a.seconds))
        return 1
    return 0


def cmd_bench(a):
    """Forward to the matrix module, which does not run on its own.

    bench.py owns bench_matrix.json and every mutation of it. Those commands are still worth a
    reach: this reaches them in place of a second copy of them here.
    """
    sys.path.insert(0, BENCH_ROOT)
    try:
        import bench  # noqa: PLC0415  the module is only importable once BENCH_ROOT is on the path
    except ImportError as exc:
        print("cannot reach the matrix module: %s" % exc)
        return 1
    # bench.py resolves the matrix beside itself: it runs from its own directory.
    here = os.getcwd()
    os.chdir(BENCH_ROOT)
    try:
        return bench.main(a.rest)
    finally:
        os.chdir(here)


def cmd_device_list(a):
    """Which bench projects exist, and which trees exist for them."""
    del a
    names = bench_names()
    if not names:
        print("no bench projects under %s" % os.path.relpath(BENCH_ROOT, ROOT).replace("\\", "/"))
        return 0
    current = read_pointer()
    for name in names:
        built = sorted(key for key in current if key.startswith(name + "-"))
        print("  %-14s %s" % (name, ", ".join(built) if built else "not built"))
    return 0


def cmd_trees(a):
    """What is under the container, and which directory each name uses now."""
    del a
    current = read_pointer()
    if not os.path.isdir(BUILD_CONTAINER):
        print("no build container at %s" % os.path.relpath(BUILD_CONTAINER, ROOT).replace("\\", "/"))
        return 0

    names = [name for tree in sorted(TREES) for name in tree_dirs(tree)]
    if not names:
        print("no build trees yet")
        return 0

    print("%s  (retention %d per name)" % (os.path.relpath(BUILD_CONTAINER, ROOT).replace("\\", "/"), BUILD_RETAIN))
    # Only the tree entries. The pointer also carries the remembered toolchain, whose value is a list
    # and would not go into a set at all.
    live = {name for key, name in current.items() if not key.startswith("_")}
    for name in names:
        configured = os.path.isfile(os.path.join(BUILD_CONTAINER, name, "CMakeCache.txt"))
        print("  %-34s %-12s %s" % (name, "current" if name in live else "", "" if configured else "not configured"))
    return 0


# What build output looks like when it turns up somewhere it does not belong. Each carries what it
# is, because a path on its own does not tell the reader why it is on the list.
#
# The names here are deliberately narrow. A source file that belongs in the tree is
# sdkconfig.defaults, and sdkconfig is a generated one that does not. This matches the second and
# not the first. A check that cries wolf on a real source file is one that runs once.
STRAY_DIRS = (
    ("__pycache__", "python bytecode, written beside an imported module"),
    (".pio", "PlatformIO build tree"),
    ("build", "a build tree outside the container"),
    ("build_*", "an ESP-IDF build tree outside the container"),
    ("cmake-build*", "a CMake build tree outside the container"),
    (".pytest_cache", "pytest state"),
    (".mypy_cache", "mypy state"),
)

STRAY_FILES = (
    ("*.o", "object file"),
    ("*.obj", "object file"),
    ("*.a", "static archive"),
    ("*.elf", "linked image"),
    ("*.pyc", "python bytecode"),
    ("*.gcda", "coverage counters"),
    ("*.gcno", "coverage notes"),
    ("sdkconfig", "generated ESP-IDF config"),
    ("sdkconfig.old", "generated ESP-IDF config"),
    ("sdkconfig.esp32*", "generated ESP-IDF config"),
)


def cmd_stray(a):
    """Everything outside the container that looks like something a build produced.

    The container rule is only worth its retain if a break of it is visible. Left to the eye, a stray
    tree turns up days later, and by then there are several and nobody knows which tool made which.
    So this makes a dirty tree one line of output instead of an afternoon in the directories.

    Reports and removes nothing. What disappears from a checkout is the reader's call, not a tool's.
    """
    container = os.path.abspath(BUILD_CONTAINER)
    hits = []
    for base, dirs, files in os.walk(ROOT):
        # Never descend into .git, and never into the container. The container is where every one of
        # these belongs, and a report of its contents would present the rule at work as a break.
        dirs[:] = [
            d for d in dirs if d != ".git" and os.path.abspath(os.path.join(base, d)) != container
        ]
        for name in list(dirs):
            for pattern, why in STRAY_DIRS:
                if fnmatch.fnmatch(name, pattern):
                    hits.append((os.path.join(base, name), why, True))
                    # Not descended into. One line for the tree in place of one per object inside
                    # it, which for an IDF tree is thousands.
                    dirs.remove(name)
                    break
        for name in files:
            for pattern, why in STRAY_FILES:
                if fnmatch.fnmatch(name, pattern):
                    hits.append((os.path.join(base, name), why, False))
                    break

    where = os.path.relpath(container, ROOT).replace("\\", "/")
    if not hits:
        print("nothing outside %s/ looks like build output" % where)
        return 0

    for path, why, is_dir in sorted(hits, key=lambda h: h[0]):
        print("  %-4s %-56s %s" % ("dir" if is_dir else "file", os.path.relpath(path, ROOT).replace("\\", "/"), why))
    print(
        "\n%d stray path(s). Everything a build makes belongs under %s/, where it is named for what\n"
        "made it, rotated, and removed with the tree it came from." % (len(hits), where)
    )
    return 1 if a.strict else 0


def cmd_build(a):
    return build(a.tree, a.jobs, a.fresh)


def cmd_test(a):
    if build(a.tree, a.jobs, a.fresh) != 0:
        return 1
    return 1 if ctest(a.tree, a.filter) != 0 else 0


def cmd_verify(a):
    """Build each module chosen with every toolchain here, and compare their behavior, IR, lowering and disassembly.

    test/verify/verify.py does the work and its docstring says what each part compares. The run lands under the
    build container as verify-<stamp>, beside the trees.
    """
    sys.path.insert(0, os.path.join(ROOT, "test", "verify"))
    import verify  # noqa: PLC0415  the module is only importable once its folder is on the path
    objdump = shutil.which("llvm-objdump")
    if objdump is None:
        print("verify: llvm-objdump not found on PATH - install LLVM")
        return 1
    run_root = os.path.join(BUILD_CONTAINER, "verify-" + build_stamp())
    return verify.verify(ROOT, run_root, a.module, a.tag, a.runs, a.seed, not a.no_ghidra, objdump)


def cmd_nolibc(a):
    """Build src/ with each host toolchain, and hold its IR, its objects and its link to no symbol of a C library.

    test/verify/nolibc.py does the work and its docstring says what each stage holds. The run lands under the build
    container as nolibc-<stamp>, beside the trees.
    """
    sys.path.insert(0, os.path.join(ROOT, "test", "verify"))
    import nolibc  # noqa: PLC0415  the module is only importable once its folder is on the path
    if a.report:
        # The summary of a run that has ended, read off its findings: each symbol left and the functions that hold it
        return nolibc.report(os.path.abspath(a.report))
    if shutil.which("llvm-nm") is None:
        print("nolibc: llvm-nm not found on PATH - install LLVM")
        return 1
    run_root = os.path.join(BUILD_CONTAINER, "nolibc-" + build_stamp())
    return nolibc.nolibc(ROOT, run_root, a.toolchain, a.environment, a.build, a.jobs)


STE_CHECK = os.path.join(ROOT, "test", "ste_check.py")
STE_RATCHET = os.path.join(ROOT, "test", "ste_ratchet.tsv")


def cmd_ste(a):
    """Hold every technical document to ASD-STE100: no document carries more findings than test/ste_ratchet.tsv.

    The checker is test/ste_check.py, the same file in orior, MMgr and embedded_types. The --show option lists
    the findings of the documents named, or of the tree. The --lower option writes each count into the ratchet,
    lowered and never raised.
    The pre-commit hook and the ste test in the suite run the ratchet, and the check is part of every commit and
    every suite run. Vocabulary is orior's banned-word check's to hold, and this check reads no word list.
    """
    if a.show is not None:
        return subprocess.run([sys.executable, STE_CHECK] + (a.show or ["."]), cwd=ROOT).returncode
    if a.lower:
        return subprocess.run([sys.executable, STE_CHECK, "--ratchet-write", STE_RATCHET, "."], cwd=ROOT).returncode
    return subprocess.run([sys.executable, STE_CHECK, "--ratchet", STE_RATCHET, "."], cwd=ROOT).returncode


def cmd_prove(a):
    """Hold each proof harness under test/prove on the C source with CBMC and on each toolchain's machine code.

    test/prove/prove.py does the work and its docstring says what each arm holds. The run lands under the build
    container as prove-<stamp>, beside the trees.
    """
    # The provers read the headers of embedded_types from deps/. The configure of a tree puts them there, and a
    # fresh clone has no tree yet.
    if not os.path.isdir(os.path.join(ROOT, "deps", "embedded_types", "include")) and configure("build") != 0:
        return 1
    sys.path.insert(0, os.path.join(ROOT, "test", "prove"))
    import prove  # noqa: PLC0415  the module is only importable once its folder is on the path
    run_root = os.path.join(BUILD_CONTAINER, "prove-" + build_stamp())
    return prove.prove(ROOT, run_root, a.harness, a.arm or ["cbmc", "machine", "genmc"], a.hosted, a.model)


def cmd_fuzz(a):
    """Build the fuzz tree, then run its harnesses: as the suite runs them, or for a time each over a corpus.

    With no --seconds every harness runs its fixed seed and count as a test. With --seconds each runs that long
    over a corpus retained under the tree at fuzz/<name>, which grows with what libFuzzer finds between runs. An
    input that fails lands beside it as crash-*, the file to hand back to the harness to see it again.
    """
    tree = "build-fuzz"
    if build(tree, a.jobs, a.fresh) != 0:
        return 1
    if not a.seconds:
        pattern = "_fuzz$" if not a.filter else "(%s).*_fuzz$" % a.filter
        return 1 if ctest(tree, pattern) != 0 else 0

    host = os.path.join(tree_path(tree), "test", "host")
    suffix = ".exe" if os.name == "nt" else ""
    names = sorted(entry[: -len("_fuzz_host" + suffix)] for entry in os.listdir(host)
                   if entry.endswith("_fuzz_host" + suffix))
    if a.filter:
        names = [name for name in names if re.search(a.filter, name)]
    if not names:
        print("no fuzz harness matches")
        return 1
    failed = []
    for name in names:
        corpus = os.path.join(tree_path(tree), "fuzz", name)
        os.makedirs(corpus, exist_ok=True)
        cmd = [os.path.join(host, name + "_fuzz_host" + suffix), "-max_total_time=%d" % a.seconds,
               "-max_len=4096", "-artifact_prefix=" + corpus + os.sep, corpus]
        r = subprocess.run(cmd, capture_output=True, text=True)
        tail = [line for line in r.stderr.splitlines() if line.startswith(("#", "fuzz:", "==", "SUMMARY"))]
        print("%-34s %s" % (name, "ok" if r.returncode == 0 else "FAILED"))
        if r.returncode != 0:
            failed.append(name)
            for line in tail[-12:]:
                print("    " + line)
    if failed:
        print("%d of %d harnesses failed: %s" % (len(failed), len(names), ", ".join(failed)))
        return 1
    print("%d harnesses ran %d s each" % (len(names), a.seconds))
    return 0


def cmd_ab(a):
    """Both sides, one after the other.

    Concurrently would halve the wall clock and make the machine unusable while it ran, and the
    comparison does not need them at the same time.
    """
    bad = 0
    for tree in ("build", "build-oracle"):
        print("%s - %s" % (tree, TREES[tree]["what"]))
        if build(tree, a.jobs, a.fresh) != 0:
            return 1
        if ctest(tree, a.filter) != 0:
            bad = 1
    print("\nthe A/B agrees" if bad == 0 else "\nthe A/B does not agree")
    return bad


def cmd_coverage(a):
    """Build, run and report what of src/ the suites reached.

    The counters carry a stamp from the .gcno beside them at build time. The last run's counters go
    after the build and before the run, so a report always describes the binaries that produced it.
    Every environment runs, not just host. Which arm of a width conditional compiles is
    MMGR_ENVIRONMENTS' business, and only the whole set describes the library.
    """
    tree = "build-cov"
    if not a.no_build and build(tree, a.jobs, a.fresh) != 0:
        return 1

    if not a.no_run:
        stale = []
        for base, _dirs, files in os.walk(tree_path(tree)):
            stale += [os.path.join(base, f) for f in files if f.endswith(".gcda")]
        for f in stale:
            os.unlink(f)
        print("cleared %d counter files" % len(stale))
        ctest(tree, None)

    out = os.path.join(tree_path(tree), "coverage.csv")
    js = os.path.join(tree_path(tree), "coverage.json")
    # No --exclude-unreachable-branches. It drops branches gcov attributes to a line gcovr believes
    # nothing can reach. The tool rules on what needs no coverage, and it rules from the compiler's
    # records and never from the source. A branch this report does not print is a branch nobody
    # looked at. A reader establishes anything truly unreachable and writes it down, and the
    # denominator retains it.
    #
    # A failed MMGR_ASSERT stops the program, and so its failure arm is no branch a green suite
    # runs. The checks environment still tests its condition.
    #
    # A static function can have one definition in each arm of a build switch. The separate mode
    # keeps each definition on its own line, and the report counts each as a function.
    #
    # The notes are the compiler's, and only the gcov of that compiler reads them, so the tool comes from the
    # compiler that configured the tree.
    r = run(
        [
            sys.executable, "-m", "gcovr", "--root", ".", "--filter", "src/",
            "--gcov-executable", coverage_gcov(tree_path(tree)),
            "--exclude-branches-by-pattern", ".*MMGR_ASSERT.*",
            "--merge-mode-functions=separate",
            "--print-summary", "--txt-metric", "branch",
            "--csv", "-o", out, "--json", js, tree_path(tree),
        ]
    )
    if r.returncode != 0:
        sys.stderr.write(r.stderr[-4000:])
        print("gcovr failed")
        return 1

    for line in (r.stdout + r.stderr).splitlines():
        if line.startswith(("lines:", "functions:", "branches:")):
            print("  " + line)

    if a.worst:
        with open(out, encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))

        def gap(row):
            """How many unreached lines and branches a file still has."""
            return (int(row["line_total"]) - int(row["line_covered"])) + (
                int(row["branch_total"]) - int(row["branch_covered"])
            )

        print("\n  %-46s %13s %15s" % ("file", "lines", "branches"))
        for row in sorted(rows, key=gap, reverse=True)[: a.worst]:
            lt, lc = int(row["line_total"]), int(row["line_covered"])
            bt, bc = int(row["branch_total"]), int(row["branch_covered"])
            if lt == lc and bt == bc:
                continue
            print(
                "  %-46s %5d/%-5d%3d%% %5d/%-5d%3d%%"
                % (row["filename"], lc, lt, 100 * lc // max(lt, 1), bc, bt, 100 * bc // max(bt, 1))
            )

    if a.gaps:
        report_gaps(js)
    if a.arms:
        report_arms(js, a.arms)
    return 0


def coverage_gcov(tree):
    """The gcov tool that reads the notes of the compiler that configured the tree, for gcovr's --gcov-executable.

    CMake writes the compiler and its version into CMakeFiles/<version>/CMakeCCompiler.cmake. gcc's notes take the
    gcov of the same major version, and clang's take llvm-cov gcov of the same major version. Each falls to the tool
    with no version where the one with a version is not on the PATH, and any other compiler takes gcov.
    """
    compiler, version = "", ""
    for record in glob.glob(os.path.join(tree, "CMakeFiles", "*", "CMakeCCompiler.cmake")):
        with open(record, encoding="utf-8") as fh:
            text = fh.read()
        named = re.search(r'set\(CMAKE_C_COMPILER_ID "([^"]*)"\)', text)
        numbered = re.search(r'set\(CMAKE_C_COMPILER_VERSION "([^"]*)"\)', text)
        compiler = named.group(1) if named else compiler
        version = numbered.group(1) if numbered else version
    major = version.split(".")[0]
    if compiler in ("Clang", "AppleClang"):
        tool = "llvm-cov-%s" % major if major and shutil.which("llvm-cov-%s" % major) else "llvm-cov"
        return "%s gcov" % tool
    if compiler == "GNU" and major and shutil.which("gcov-%s" % major):
        return "gcov-%s" % major
    return "gcov"


def report_arms(js, wanted):
    """Each arm of each branch on the lines named, with its count in each translation unit that compiled the line.

    report_gaps combines the environments, and so a branch shows taken where any environment took it. A gap that is
    one arm in one environment, as a compare that only a narrow word reaches, shows here as that arm at 0.
    """
    with open(js, encoding="utf-8") as fh:
        doc = json.load(fh)
    lines = {}
    for spec in wanted:
        path, _, number = spec.rpartition(":")
        lines.setdefault(path.replace("\\", "/"), set()).add(int(number))
    for f in doc["files"]:
        path = f["file"].replace("\\", "/")
        for ln in f["lines"]:
            if ln["line_number"] in lines.get(path, ()):
                arms = " ".join("%d:%d" % (b.get("branchno", i), b["count"]) for i, b in enumerate(ln.get("branches", [])))
                print("  arms %s:%d %s | %s" % (path, ln["line_number"], arms or "no branch", ln.get("function_name", "")))


def line_runs(nums):
    """Collapse sorted line numbers into (first, last) runs.

    A function no case ever calls is a run of unreached lines, and printed one per line it is forty
    entries that say one thing. Printed as a range it says it once.
    """
    out = []
    for n in nums:
        if out and n == out[-1][1] + 1:
            out[-1] = (out[-1][0], n)
        else:
            out.append((n, n))
    return out


def src_line(path, n):
    """Line @p n of @p path, for a report that names a gap and shows it."""
    try:
        with open(os.path.join(ROOT, path), encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh, 1):
                if i == n:
                    return line.strip()
    except OSError:
        pass
    return "<unavailable>"


def report_gaps(js):
    """Name every unreached line and branch, with the source that nothing reaches.

    gcovr's JSON carries one entry per line per translation unit that compiled it. This library
    compiles every source once per environment, so the same physical line arrives five times. They
    combine before any count: a line has coverage if any environment reached it, and a branch if
    any environment took it. A sum instead counts an untested line once per environment and
    reports a gap five times its real size.

    Lines and branches fail in different places and the report prints both. A function no case calls has
    no unreached branch - it has no *covered* branch either, and a branch-only report calls
    it clean.
    """
    with open(js, encoding="utf-8") as fh:
        doc = json.load(fh)

    files = []
    for f in doc["files"]:
        lines, branches = {}, {}
        for ln in f["lines"]:
            if ln.get("gcovr/noncode"):
                continue
            n = ln["line_number"]
            lines[n] = lines.get(n, 0) + ln["count"]
            for i, b in enumerate(ln.get("branches", [])):
                branches[(n, i)] = branches.get((n, i), 0) + b["count"]
        ul = sorted(n for n, c in lines.items() if c == 0)
        ub = sorted({n for (n, _i), c in branches.items() if c == 0})
        if ul or ub:
            files.append((len(ul) + len(ub), f["file"].replace("\\", "/"), lines, branches, ul, ub))

    files.sort(reverse=True)
    for _gap, path, lines, branches, ul, ub in files:
        lc = sum(1 for c in lines.values() if c > 0)
        bc = sum(1 for c in branches.values() if c > 0)
        print(
            "\n=== %s  %d/%d lines, %d/%d branches"
            % (path, lc, len(lines), bc, len(branches))
        )
        for lo, hi in line_runs(ul):
            if lo == hi:
                print("  line   %s:%d | %s" % (path, lo, src_line(path, lo)))
            else:
                print("  lines  %s:%d-%d (%d) | %s" % (path, lo, hi, hi - lo + 1, src_line(path, lo)))
        for n in ub:
            taken = sum(1 for (ln, _i), c in branches.items() if ln == n and c > 0)
            total = sum(1 for (ln, _i) in branches if ln == n)
            print("  branch %s:%d %d/%d | %s" % (path, n, taken, total, src_line(path, n)))

    tl = sum(len(r[4]) for r in files)
    tb = sum(len(r[5]) for r in files)
    print("\n%d files with gaps: %d unreached lines, %d unreached branches" % (len(files), tl, tb))


def cmd_deps(a):
    bad = 0
    for d in discover():
        src = suite_source(d)
        if not src:
            continue
        un = undriven_deps(src)
        rel = os.path.relpath(d, ROOT).replace("\\", "/")
        if un:
            bad += len(un)
            print("%s" % rel)
            for dep, mem in un:
                print("   UNASSERTED  %-14s (%s)" % (dep, mem))
    if not bad:
        print("every bound dependency is asserted on by at least one case")
        return 0
    print(
        "\n%d dependencies are bound and then never named again outside setup.\n"
        "\n"
        "  This points at a smell and proves nothing. A unit the suite reaches only THROUGH the unit under\n"
        "  test is still exercised, and this cannot see that. What it does prove is that no case\n"
        "  ASSERTS anything about the dependency's own state. A defect in the interaction\n"
        "  between the two is invisible either way.\n"
        "\n"
        "  Fix one of two ways: drive it and assert its state, or stop binding it so the suite\n"
        "  says what it tests." % bad
    )
    return 1 if a.strict else 0


def cmd_suites(a):
    caps = suite_caps()
    unnamed = []
    for d in discover():
        src = suite_source(d)
        found, missed = runner_cases(src)
        name = os.path.basename(d)
        need = caps.get(name, [])
        note = "" if not missed else "   NOT REGISTERED: " + ", ".join(missed)
        for case, guards in guarded_cases(src).items():
            for cap in guards:
                if cap not in need:
                    unnamed.append((name, cap, case))
        print(
            "%-52s %2d cases  %-18s%s"
            % (os.path.relpath(d, ROOT).replace("\\", "/"), len(found), " ".join(need) or "-", note)
        )

    if not unnamed:
        print("\nevery case a capability guards is in a suite that names that capability")
        return 0

    print("\n%d cases sit inside a capability their suite does not name:\n" % len(unnamed))
    for suite, cap, case in unnamed:
        print("   %-22s needs %-10s %s" % (suite, cap, case))
    print("""
  Unity's generator reads the case names out of the source text and does not see a
  preprocessor conditional, and the runner declares and calls each of these however the
  capability is set. With it off the definition is gone and the suite fails to LINK, and
  the reduced build breaks while the full one stays green.

  Fix one of two ways: add the capability to the suite's MMGR_SUITE_CAP_ line in
  test/CMakeLists.txt, which gates the whole suite on it, or move the cases to a suite
  that already names it.""")
    return 1 if a.strict else 0


def cmd_cases(a):
    for d in a.suite:
        src = suite_source(d)
        if not src:
            print("%s: no collectable case" % d)
            continue
        found, missed = runner_cases(src)
        print("%s" % os.path.relpath(src, ROOT).replace("\\", "/"))
        for name in found:
            print("   registered   %s" % name)
        for name in missed:
            print("   WALKED PAST  %s" % name)
    return 0


def cmd_runners_gen(a):
    for d in a.suite:
        out = generate_runner(d, a.unity)
        print("wrote %s" % os.path.relpath(out, ROOT).replace("\\", "/"))
    return 0


# ------------------------------------------------------------------------------------------------
# Device suites
# ------------------------------------------------------------------------------------------------
# A device suite runs each case of a suite in a kernel of its own on the GPU (support/device_unity.h). The unit of
# the suite is a copy of its source with each function at file scope marked for both passes and each static object
# at file scope marked for the memory of each pass. Then one kernel for each case, and the main that launches them.
#
# A device pass has no body for a header of the C library past the freestanding ones, or for the support of the
# host. A suite that includes one is not a device suite, and the configure step names it with the include.

DEVICE_FREE_HEADERS = ("stdint.h", "stddef.h", "limits.h", "float.h", "stdbool.h", "stdarg.h", "stdalign.h",
                       "stdnoreturn.h")
DEVICE_INCLUDE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*([<"])([^>"]+)[>"]', re.M)
DEVICE_TOP_LINE = re.compile(r"^[A-Za-z_]")
# The hooks that support/device_hooks.cu defines for the device pass, where the suite defines none of its own
DEVICE_HOOKS = ("embed_clock_ns", "embed_word_wait", "embed_word_wake", "embed_thread_place", "mmgr_carcer_hw_clock_ns",
                "mmgr_carcer_owner_misnamed")
DEVICE_NOT_A_HEAD = ("typedef", "struct", "union", "enum", "extern", "EMBED_", "MMGR_", "#")
# A static object at file scope whose alignment comes first, as mmgr.h writes its pools
DEVICE_ALIGNED_STATIC = re.compile(r"^(EMBED_ALIGN\([^)]*\)[ \t]+)static[ \t]+")
# A string, a character or a line comment, whose braces open and close no block
DEVICE_NOT_CODE = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//.*$')


def device_braces(line):
    """The braces that @p line opens, less those it closes, outside its strings, characters and comment."""
    code = DEVICE_NOT_CODE.sub("", line)
    return code.count("{") - code.count("}")


def device_refusal(source):
    """The reason the suite of @p source does not run on the device, or None where it does."""
    with open(source, encoding="utf-8") as fh:
        text = fh.read()
    host = []
    for mark, name in DEVICE_INCLUDE.findall(text):
        base = name.split("/")[-1]
        if mark == "<" and base not in DEVICE_FREE_HEADERS:
            host.append(name)
        elif mark == '"' and "/" not in name and base != "unity.h" and not base.startswith(("mmgr", "embed")):
            host.append(name)
    if host:
        return "it includes %s, which the device pass has no body for" % ", ".join(host)
    # A suite that includes the source of a module defines what the device library of that module defines. The
    # device link takes each library whole, and so each name of the module would have two definitions there
    module = re.search(r'^[ \t]*#[ \t]*include[ \t]*"([a-z_]+/[a-z_]+\.c)"', text, re.M)
    if module:
        return "it includes %s, and the device link takes the library of that module whole" % module.group(1)
    # The string shim takes the names of the C library, which a device does not have
    if "mmgr_string_shim.h" in text:
        return "it checks the string shim, which takes the names of the C library, and a device has no C library"
    # On Windows nvcc compiles the host pass with cl, which defines no __BYTE_ORDER__
    if os.name == "nt" and re.search(r"^[ \t]*#[ \t]*error[^\n]*__BYTE_ORDER__", text, re.M):
        return "it needs __BYTE_ORDER__, which cl does not define, and cl compiles the host pass of nvcc here"
    return None


def device_statement(lines, start):
    """The lines of the statement at file scope that starts at @p start: through its ';', or up to its '{'."""
    end = start
    while end < len(lines):
        line = lines[end]
        if line.rstrip().endswith(";") or (end > start and line.startswith("{")):
            return end
        if end > start and not line.strip():
            return end
        end += 1
    return end


def device_marked(text):
    """@p text with each function of file scope marked EMBED_HOST_DEVICE, and each static object of file scope marked
    EMBED_PASS_MEMORY. The suites of MMgr open a function body with a '{' alone at column 0, and that is what this
    reads."""
    lines = text.split("\n")
    out = list(lines)
    depth = 0
    comment = False
    at = 0
    while at < len(lines):
        line = lines[at]
        if comment:
            comment = "*/" not in line
            at += 1
            continue
        if line.lstrip().startswith("/*") and "*/" not in line:
            comment = True
            at += 1
            continue
        aligned = DEVICE_ALIGNED_STATIC.match(line) if depth == 0 else None
        if aligned:
            out[at] = aligned.group(1) + "static EMBED_PASS_MEMORY " + line[aligned.end():]
        elif depth == 0 and DEVICE_TOP_LINE.match(line) and not line.startswith(DEVICE_NOT_A_HEAD):
            end = device_statement(lines, at)
            head = " ".join(lines[at:end + 1])
            body = end < len(lines) and lines[end].startswith("{")
            object_start = head.split("(")[0]
            if body or ("(" in head and "=" not in object_start and head.rstrip().endswith(");")):
                out[at] = "EMBED_HOST_DEVICE " + line
            elif line.startswith("static ") and ("(" not in object_start or "=" in object_start):
                out[at] = "static EMBED_PASS_MEMORY " + line[len("static "):]
        depth += device_braces(line)
        at += 1
    return "\n".join(out)


def generate_device_unit(suite_dir, out):
    """Write @p out, the unit of the device suite of @p suite_dir: the marked source, one kernel for each case, and
    the main that runs them."""
    source = suite_source(suite_dir)
    if source is None:
        raise SystemExit("runners: no test case found in %s" % os.path.relpath(suite_dir, ROOT))
    reason = device_refusal(source)
    if reason:
        raise SystemExit("runners: %s is not a device suite: %s" % (os.path.relpath(source, ROOT), reason))
    cases, _missed = runner_cases(source)
    with open(source, encoding="utf-8") as fh:
        text = fh.read()
    name = os.path.relpath(source, ROOT).replace("\\", "/")
    unit = ['/* The device suite of %s, which harness.py runners device writes. */' % name,
            '#include "device_unity.h"',
            '#include "locus_carcerum/locus_carcerum.h"',
            '#line 1 "%s"' % source.replace("\\", "/"),
            device_marked(text),
            '']
    # The hooks of the device pass (support/device_hooks.cu), each one that the suite does not define itself
    for hook in DEVICE_HOOKS:
        if re.search(r"^[A-Za-z_][\w \t\*]*\b%s[ \t]*\([^;]*$" % hook, text, re.M):
            unit.append("#define DEVICE_HOOKS_SUITE_%s 1" % hook)
    unit.append('#include "device_hooks.cu"')
    if "MMGR_OWNERS(" not in text:
        # the device copy of the table of no owners, which locus_carcerum.c defines for the host as its weak default
        unit += ['__device__ CellOwner mmgr_owner_table_device[1] = {{"", 1u, EMBED_ATOMIC_INIT(0u), EMBED_ATOMIC_INIT(0u)}};',
                 '__device__ const size_t mmgr_owner_table_count_device = 0u;']
    setup = "setUp();" if re.search(r"^void[ \t]+setUp[ \t]*\(", text, re.M) else ""
    teardown = "tearDown();" if re.search(r"^void[ \t]+tearDown[ \t]*\(", text, re.M) else ""
    for place, case in enumerate(cases):
        unit += ['__global__ void mmgr_device_case_%d(MmgrDeviceCase *record)' % place,
                 '{',
                 '    mmgr_device_case_begin(record, "%s", "%s");' % (name, case),
                 '    %s' % setup,
                 '    %s();' % case,
                 '    %s' % teardown,
                 '}',
                 'static void mmgr_device_launch_%d(MmgrDeviceCase *record)' % place,
                 '{',
                 '    mmgr_device_case_%d<<<1, 1>>>(record);' % place,
                 '}']
    unit += ['static const MmgrDeviceSuiteCase s_device_cases[] = {']
    unit += ['    {"%s", mmgr_device_launch_%d},' % (case, place) for place, case in enumerate(cases)]
    unit += ['};',
             'int main(void)',
             '{',
             '    return mmgr_device_suite_run("%s", s_device_cases, %du);' % (name, len(cases)),
             '}',
             '']
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    written = "\n".join(unit)
    previous = None
    if os.path.isfile(out):
        with open(out, encoding="utf-8") as fh:
            previous = fh.read()
    if previous != written:
        with open(out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(written)
    return out


def cmd_runners_device(a):
    if a.check:
        source = suite_source(a.suite)
        reason = device_refusal(source) if source else "it holds no case"
        if reason:
            print(reason)
            return 1
        return 0
    out = generate_device_unit(a.suite, a.out)
    print("wrote %s" % out.replace("\\", "/"))
    return 0



# ------------------------------------------------------------------------------------------------
# Generated headers
# ------------------------------------------------------------------------------------------------
# A generated header that someone edited by hand looks fine until the next regeneration throws the
# edit away. These pair each output with the tool that owns it: the check is mechanical.
GENERATED = (
    (
        "tools/dev_env/gen_ascii_persona_bitorum.py",
        (
            "src/ascii_persona_bitorum/ascii_persona_bitorum.h",
            "src/ascii_persona_bitorum/ascii_persona_bitorum.c",
            "src/ascii_persona_bitorum/CMakeLists.txt",
        ),
    ),
    ("tools/dev_env/gen_pow5.py", ("src/pow5/pow5.h",)),
    (
        "tools/dev_env/gen_praet_scenarios.py",
        ("test/integration/test_praet_correctness/praet_scenarios.h",),
    ),
    (
        "tools/dev_env/gen_ancorae_formae.py",
        (
            "src/impensa_ancorae_acus/impensa_ancorae_acus_generic.c",
            "src/impensa_ancorae_acus/impensa_ancorae_acus_english.c",
            "src/impensa_ancorae_acus/impensa_ancorae_acus_uri.c",
            "src/impensa_ancorae_acus/impensa_ancorae_acus_inet.c",
            "src/impensa_ancorae_acus/impensa_ancorae_acus_route.c",
        ),
    ),
)


def cmd_generated(a):
    """Regenerate into a scratch copy and diff. A check never writes."""
    stale, missing = [], []

    for tool, outs in GENERATED:
        tool_path = os.path.join(ROOT, tool)
        if not os.path.exists(tool_path):
            missing.append(tool)
            continue

        before = {}
        for rel in outs:
            p = os.path.join(ROOT, rel)
            before[rel] = open(p, "rb").read() if os.path.exists(p) else None

        r = subprocess.run([sys.executable, tool_path], capture_output=True, text=True)
        if r.returncode != 0:
            print("%s failed:" % tool)
            print(r.stderr.strip())
            return 1

        for rel in outs:
            p = os.path.join(ROOT, rel)
            after = open(p, "rb").read() if os.path.exists(p) else None
            if after is None:
                # The generator does not emit something this table says it owns. A report of that
                # as "created" is how a dropped output passes a green check. The file is absent
                # before and after, and nothing compares absent to absent.
                missing.append("%s (no output from %s)" % (rel, tool))
                print("  ABSENT   %s" % rel)
            elif before[rel] is None:
                print("  created  %s" % rel)
            elif before[rel] != after:
                stale.append(rel)
                if not a.write:
                    open(p, "wb").write(before[rel])  # a check does not write
                print("  STALE    %s" % rel)
            else:
                print("  ok       %s" % rel)

    for tool in missing:
        print("  MISSING  %s" % tool)

    if missing:
        print("\n%d generator(s) missing" % len(missing))
    if stale:
        verb = "regenerated" if a.write else "left as they were"
        print("\n%d header(s) differ from their generator, %s" % (len(stale), verb))
        print("fix with: python test/harness.py generated --write")
    if not stale and not missing:
        print("\nevery generated header matches its generator")

    if a.strict and (stale or missing):
        return 1
    return 0


# ------------------------------------------------------------------------------------------------
# Cross targets and remote runs
# ------------------------------------------------------------------------------------------------
# Two questions a host build cannot answer.
#
#   targets   compile the module for every part, and the platform derivation is exercised by the
#             toolchain that actually defines the macros it reads. A host defines none of them.
#   remote    build and run the whole suite on another machine, the only thing here that
#             runs it on an instruction set that is not x86.
#
# Add a part: one row in TARGETS. Add a toolchain: one constant, overridable from the environment, and
# a different install needs no edit. A row whose compiler is absent reports SKIP and never a pass.

ESP_TOOLS = os.environ.get("MMGR_ESP_TOOLS", r"C:\Espressif\tools")
XT_14 = os.path.join(ESP_TOOLS, "xtensa-esp-elf", "esp-14.2.0_20260121", "xtensa-esp-elf", "bin")
XT_15 = os.path.join(ESP_TOOLS, "xtensa-esp-elf", "esp-15.2.0_20251204", "xtensa-esp-elf", "bin")
RV_14 = os.path.join(ESP_TOOLS, "riscv32-esp-elf", "esp-14.2.0_20260121", "riscv32-esp-elf", "bin",
                     "riscv32-esp-elf-gcc.exe")
RV_15 = os.path.join(ESP_TOOLS, "riscv32-esp-elf", "esp-15.2.0_20251204", "riscv32-esp-elf", "bin",
                     "riscv32-esp-elf-gcc.exe")

# Current Arm GNU. PlatformIO ships GCC 5.4.1 from 2016, which predates ARMv8-M and cannot build a
# Cortex-M23 or M33 at all. ARM_OLD retains two rows anyway: a header this full of preprocessor tests
# is just what compiles on one compiler generation and not another.
ARM = os.environ.get("MMGR_ARM_GCC",
                     r"C:\Program Files (x86)\Arm GNU Toolchain arm-none-eabi\14.2 rel1\bin\arm-none-eabi-gcc.exe")
ARM_OLD = os.environ.get("MMGR_ARM_GCC_OLD",
                         os.path.expanduser(r"~\.platformio\packages\toolchain-gccarmnoneeabi\bin\arm-none-eabi-gcc.exe"))

# A compiler that targets the 64 bit state, which arm-none-eabi is not. The wsl: prefix routes the row
# through WSL and translates every path on the way.
AARCH64 = "wsl:aarch64-linux-gnu-gcc"

HOST_GCC = os.environ.get("MMGR_HOST_GCC", r"C:\Strawberry\c\bin\gcc.exe")

# A target with a counter pins its own timer. One without needs a clock from the caller, and to
# ask it to pin one is the refusal row.
CLOCK_OWN = ["-DPRAET_CLOCK_SOURCE=EMBED_CLOCK_OWN", "-DPRAET_CLOCK_CORE=0u"]
CLOCK_CALLER = ["-DPRAET_CLOCK_SOURCE=EMBED_CLOCK_CALLER"]

# name, compiler, arch flags, (arm, riscv, xtensa, xlen, counter), clock, must_build, text a refusal needs
TARGETS = (
    ("esp32s3   gcc14", os.path.join(XT_14, "xtensa-esp32s3-elf-gcc.exe"), [], (0, 0, 1, 32, 1), CLOCK_OWN, True, None),
    ("esp32s3   gcc15", os.path.join(XT_15, "xtensa-esp32s3-elf-gcc.exe"), [], (0, 0, 1, 32, 1), CLOCK_OWN, True, None),
    ("esp32s2   gcc14", os.path.join(XT_14, "xtensa-esp32s2-elf-gcc.exe"), [], (0, 0, 1, 32, 1), CLOCK_OWN, True, None),
    ("esp32     gcc14", os.path.join(XT_14, "xtensa-esp32-elf-gcc.exe"), [], (0, 0, 1, 32, 1), CLOCK_OWN, True, None),
    ("esp32c6   gcc14", RV_14, ["-march=rv32imac_zicsr_zifencei", "-mabi=ilp32"], (0, 1, 0, 32, 1), CLOCK_OWN, True, None),
    ("esp32c6   gcc15", RV_15, ["-march=rv32imac_zicsr_zifencei", "-mabi=ilp32"], (0, 1, 0, 32, 1), CLOCK_OWN, True, None),
    ("esp32p4   gcc14", RV_14, ["-march=rv32imafc_zicsr_zifencei", "-mabi=ilp32f"], (0, 1, 0, 32, 1), CLOCK_OWN, True, None),
    # Teensy 4.1 is an i.MX RT1062: Cortex-M7, ARMv7E-M, carries a DWT.
    ("teensy41  m7", ARM, ["-mcpu=cortex-m7", "-mthumb"], (1, 0, 0, 32, 1), CLOCK_OWN, True, None),
    ("atsamd51  m4", ARM, ["-mcpu=cortex-m4", "-mthumb"], (1, 0, 0, 32, 1), CLOCK_OWN, True, None),
    ("cortex-m3   v7m", ARM, ["-mcpu=cortex-m3", "-mthumb"], (1, 0, 0, 32, 1), CLOCK_OWN, True, None),
    ("cortex-m33  v8m.main", ARM, ["-mcpu=cortex-m33", "-mthumb"], (1, 0, 0, 32, 1), CLOCK_OWN, True, None),
    ("cortex-m23  v8m.base", ARM, ["-mcpu=cortex-m23", "-mthumb"], (1, 0, 0, 32, 1), CLOCK_OWN, True, None),
    # AArch32 and never AArch64. arm-none-eabi targets the 32 bit state: this is __ARM_ARCH 8 with
    # profile 'A' and no __aarch64__. It is the application profile row alone.
    ("cortex-a53  v8a aarch32", ARM, ["-mcpu=cortex-a53"], (1, 0, 0, 32, 1), CLOCK_OWN, True, None),
    ("aarch64     v8a", AARCH64, [], (1, 0, 0, 64, 1), CLOCK_OWN, True, None),
    # The same two parts on the 2016 compiler. Nine years of GCC must change nothing here.
    ("teensy41  m7 gcc5", ARM_OLD, ["-mcpu=cortex-m7", "-mthumb"], (1, 0, 0, 32, 1), CLOCK_OWN, True, None),
    ("atsamd51  m4 gcc5", ARM_OLD, ["-mcpu=cortex-m4", "-mthumb"], (1, 0, 0, 32, 1), CLOCK_OWN, True, None),
    # ARMv6-M has no DWT. The derivation has to see that and refuse to pin a timer there.
    ("cortex-m0+  v6m", ARM, ["-mcpu=cortex-m0plus", "-mthumb"], (1, 0, 0, 32, 0), CLOCK_CALLER, True, None),
    ("cortex-m0+  pinned REFUSAL", ARM, ["-mcpu=cortex-m0plus", "-mthumb"], (1, 0, 0, 32, 0), CLOCK_OWN, False,
     "defines no cycle counter"),
    ("host      x86-64", HOST_GCC, [], (0, 0, 0, 64, 0), CLOCK_CALLER, True, None),
)

# Every knob the probe reads that is not this table's subject. A row only fails for its own reason.
# The clock source is each row's own: it stays out here.
TARGET_KNOBS = ["-DMMGR_ENABLE_DMA=1", "-DMMGR_ENABLE_EXTRAM=0"] + [
    "-D" + knob for knob in PRAET_KNOBS if not knob.startswith("EMBED_CLOCK_SOURCE=")]

PRAET_SUITE = os.path.join(INTEGRATION, "test_praet_correctness")


def to_wsl(path):
    """A Windows path as WSL sees it. C:\\x becomes /mnt/c/x."""
    text = str(path).replace("\\", "/")
    return "/mnt/" + text[0].lower() + text[2:] if len(text) > 1 and text[1] == ":" else text


def compiler_present(compiler):
    """Whether a row's compiler is there, on either side of the WSL boundary."""
    if str(compiler).startswith("wsl:"):
        tool = str(compiler).split(":", 1)[1]
        return subprocess.run(["wsl", "-e", "which", tool], capture_output=True, text=True).returncode == 0
    return os.path.isfile(compiler)


def cmd_targets(a):
    """Compile the module for every part, and hold each one's derivation to what it should answer."""
    probe = os.path.join(PRAET_SUITE, "praet_target_probe.c")
    if not os.path.isfile(probe):
        print("no probe at %s" % os.path.relpath(probe, ROOT).replace("\\", "/"))
        return 1

    scratch = os.path.join(BUILD_CONTAINER, "targets")
    os.makedirs(scratch, exist_ok=True)

    bad = 0
    print("%-28s %-8s %s" % ("target", "result", "derived"))

    for name, compiler, arch, expect, clock, must_build, wanted in TARGETS:
        if not compiler_present(compiler):
            print("%-28s %-8s no compiler at %s" % (name, "SKIP", compiler))
            continue

        in_wsl = str(compiler).startswith("wsl:")
        where = to_wsl if in_wsl else (lambda path: str(path))
        arm, riscv, xtensa, xlen, counter = expect

        cmd = ["wsl", "-e", str(compiler).split(":", 1)[1]] if in_wsl else [compiler]
        cmd += ["-std=c11", "-O2", "-Wall", "-Wextra", "-Wconversion", "-Wsign-conversion"]
        cmd += list(arch) + list(TARGET_KNOBS) + list(clock)
        cmd += ["-DEXPECT_ARM=%d" % arm, "-DEXPECT_RISCV=%d" % riscv, "-DEXPECT_XTENSA=%d" % xtensa,
                "-DEXPECT_XLEN=%d" % xlen, "-DEXPECT_COUNTER=%d" % counter]
        cmd += ["-I" + where(os.path.join(ROOT, "src")), "-I" + where(os.path.join(ROOT, "include")),
                "-I" + where(os.path.join(ROOT, "deps", "embedded_types", "include"))]
        cmd += ["-c", where(probe), "-o", where(os.path.join(scratch, "probe_%s.o" % name.split()[0]))]

        done = subprocess.run(cmd, capture_output=True, text=True)
        out = done.stdout + done.stderr
        built = done.returncode == 0

        family = "arm" if arm else ("riscv" if riscv else ("xtensa" if xtensa else "host"))
        problems = []
        if built != must_build:
            problems.append("expected %s, it %s" % ("a build" if must_build else "a refusal",
                                                    "built" if built else "failed"))
            problems += ["  " + ln.strip() for ln in out.splitlines() if "error" in ln.lower()][:3]
        if wanted and wanted not in out:
            problems.append("the refusal never said %r" % wanted)
        # The boundary word token appears on every build that declares a context. Anything
        # else is a diagnostic nobody asked for.
        noise = [ln for ln in out.splitlines()
                 if ("warning" in ln.lower() or "error" in ln.lower())
                 and "AD_VERBI_CONFINIUM" not in ln and "deprecated" not in ln.lower()]
        if must_build and noise:
            problems.append("%d diagnostic(s) beyond the token" % len(noise))
            problems += ["  " + ln.strip() for ln in noise[:3]]

        print("%-28s %-8s %s xlen=%d counter=%d" % (name, "ok" if not problems else "FAIL", family, xlen, counter))
        for line in problems:
            print("       %s" % line)
            bad += 1

    print()
    if bad:
        print("%d expectation(s) not met" % bad)
        return 1 if a.strict else 0
    print("every target derives its own family, width and counter, and the part with no counter is")
    print("refused when asked to pin a timer")
    return 0


# The suite's columns: label, knobs replaced by name, and any other flags. A remote run is comparable
# row for row with the host trees.
REMOTE_COLUMNS = (
    ("host    ", [], []),
    ("word32  ", [], ["-DEMBED_WORD_BITS=32"]),
    ("word16  ", [], ["-DEMBED_WORD_BITS=16"]),
    ("settle=0", ["PRAET_SETTLE_MICROS=0u"], []),
    ("crcoff  ", [], [CRC_OFF]),
    ("clk1MHz ", ["EMBED_CLOCK_HZ=1000000u"], []),
    ("norecov ", ["PRAET_RECOVERY=0"], [CRC_OFF]),
    ("examine ", ["PRAET_PROCURATOR=1"], []),
    ("optimize", ["PRAET_OPTIMIZE=1"], []),
)


def cmd_remote(a):
    """Build and run the praet suite on another machine, over ssh.

    The password comes from MMGR_REMOTE_PW and is never written down here. WSLENV carries a
    Windows variable across into WSL, which is where ssh and rsync live on this host.
    """
    if not os.environ.get("MMGR_REMOTE_PW"):
        print("set MMGR_REMOTE_PW before running this")
        return 1
    already = os.environ.get("WSLENV", "")
    os.environ["WSLENV"] = "MMGR_REMOTE_PW" + (":" + already if already else "")

    target = "%s@%s" % (a.user, a.host)

    unity = os.path.join(tree_path("build"), "_deps", "unity-src", "src")
    if not os.path.isfile(os.path.join(unity, "unity.c")):
        print("no unity at %s - run: harness.py build" % unity)
        return 1

    # Regenerate the runner from the source about to go over. A stale runner runs the cases that
    # existed when somebody last generated it, green, with the newer cases never run.
    generate_runner(PRAET_SUITE, os.path.join(os.path.dirname(unity), "auto", "generate_test_runner.rb"))
    found, _missed = runner_cases(os.path.join(PRAET_SUITE, "test_praet_correctness.c"))
    print("%d cases" % len(found))

    def over_there(command):
        """One command on the far end."""
        return subprocess.run(
            ["wsl", "-e", "bash", "-lc",
             'sshpass -p "$MMGR_REMOTE_PW" ssh -o StrictHostKeyChecking=accept-new %s %s'
             % (target, json.dumps(command))],
            capture_output=True, text=True)

    made = over_there("mkdir -p %s/{suite,src,include,embed,unity}" % a.dir)
    if made.returncode != 0:
        print("cannot reach %s:" % target)
        print((made.stdout + made.stderr).strip()[:500])
        return 1

    # src and include go over whole. The suite reaches other modules' headers through them, and a
    # list of which would be a second copy of that fact, free to drift.
    for source, into in ((PRAET_SUITE, "suite"), (os.path.join(ROOT, "src"), "src"),
                         (os.path.join(ROOT, "include"), "include"),
                         (os.path.join(ROOT, "deps", "embedded_types", "include"), "embed"),
                         (unity, "unity")):
        sent = subprocess.run(
            ["wsl", "-e", "bash", "-lc",
             'sshpass -p "$MMGR_REMOTE_PW" rsync -a -e "ssh -o StrictHostKeyChecking=accept-new" %s/ %s:%s/%s/'
             % (to_wsl(source), target, a.dir, into)],
            capture_output=True, text=True)
        if sent.returncode != 0:
            print("rsync of %s failed:" % into)
            print((sent.stdout + sent.stderr).strip()[:500])
            return 1

    said = over_there("uname -srm")
    print("%s: %s" % (target, (said.stdout or "").strip()))
    print("%-10s %s" % ("column", "result"))

    bad = 0
    for label, replaced, extra in REMOTE_COLUMNS:
        tag = label.strip().replace("=", "")
        flags = ["-D" + knob for knob in praet_knobs(replaced)] + extra
        build = (
            "cd %s && gcc -std=c11 -O2 -Wall -Wextra -Wconversion -Wsign-conversion %s "
            "-DMMGR_ENABLE_DMA=1 -DMMGR_ENABLE_EXTRAM=0 "
            "-DUNITY_INCLUDE_DOUBLE -DUNITY_INCLUDE_FLOAT -Isrc -Iinclude -Iembed -Isuite -Iunity "
            "suite/test_praet_correctness.c suite/%s unity/unity.c "
            "src/memoriam_praetereo/memoriam_praetereo.c src/memoriam_praetereo/praet_ordo.c "
            "src/memoriam_praetereo/praet_descriptor.c -o suite_%s 2>&1 | "
            "grep -E 'error|warning' | grep -v unity | grep -v AD_VERBI_CONFINIUM | wc -l"
        ) % (a.dir, " ".join(flags), GENERATED_RUNNER, tag)

        built = over_there(build)
        ours = (built.stdout or "").strip().splitlines()
        ran = over_there("cd %s && ./suite_%s 2>&1 | tail -3" % (a.dir, tag))
        summary = [ln for ln in (ran.stdout or "").splitlines() if "Tests" in ln]

        if not summary:
            print("%-10s BUILD OR RUN FAILED" % label)
            print("       %s" % (built.stdout + built.stderr).strip()[:300])
            bad += 1
            continue

        print("%-10s ours=%s  %s" % (label, ours[-1] if ours else "?", summary[0].strip()))
        if "0 Failures" not in summary[0]:
            bad += 1

    print()
    print("every column passes on %s" % a.host if bad == 0 else "%d column(s) failed" % bad)
    return 1 if bad else 0


# ------------------------------------------------------------------------------------------------
# Published vectors
# ------------------------------------------------------------------------------------------------
# Everything published for SHA-256 that this tree can reach, run offline. The bytes sit vendored
# under test/vectors with their sources and digests in MANIFEST.json.
#
#   CAVP ShortMsg/LongMsg   the normative one shot tables
#   CAVP Monte              100 checkpoints x 1000 chained rounds, the only published case
#                           that catches state carried wrongly between blocks
#   Wycheproof HMAC         adversarial: modified tags that must NOT reproduce
#   splits                  every way of cutting one message across take() must reach one digest
#   differential            against a second implementation over boundary and random lengths
#
# The last two need no vector file. They are invariants. They cover the stream path that the
# published tables cannot reach, because those tables only ever hash a message in one call.

VECTORS_DIR = os.path.join(ROOT, "test", "vectors")

# Lengths where SHA-256 padding decides something: the block, one short of the length field, the
# rollover into a second padding block, and a few multiples.
VECTOR_EDGE_LENGTHS = (0, 1, 2, 3, 54, 55, 56, 57, 63, 64, 65, 111, 112, 113, 119, 120, 127, 128,
                       129, 191, 192, 255, 256, 1000)

SHA_HELPER = r'''
/* Modes: digest (hex per line, "." is empty), monte (seed, 100 checkpoints),
 * hmac (key<space>msg per line), splits (hex per line, every split verified internally). */
#include <stdio.h>
#include <string.h>
#include "mmgr_sha256.h"

static size_t unhex(const char *text, uint8_t *into, size_t room)
{
    size_t used = 0u;
    while ((text[used * 2u] != '\0') && (text[(used * 2u) + 1u] != '\0') && (used < room))
    {
        unsigned value = 0u;
        sscanf(&text[used * 2u], "%2x", &value);
        into[used] = (uint8_t)value;
        used++;
    }
    return used;
}

static void put_hex(const uint8_t *bytes, size_t length)
{
    for (size_t i = 0u; i < length; i++) { printf("%02x", bytes[i]); }
    printf("\n");
}

static char line[300000];
static uint8_t msg[150000];
static uint8_t key[4096];

/* CAVP publishes a hundred checkpoints. The construction does not stop there, and past a hundred it
 * is still a valid chain with no published answer. A soak runs it as far as asked and a second
 * implementation supplies the expectation. Errors in a chain compound forward, and for that reason this
 * finds state bugs that independent messages hide. */
static int monte(unsigned checkpoints)
{
    uint8_t md[MMGR_SHA256_BYTES];
    if (fgets(line, (int)sizeof line, stdin) == NULL) { return 1; }
    char *end = strchr(line, '\n'); if (end) { *end = '\0'; }
    if (unhex(line, md, sizeof md) != MMGR_SHA256_BYTES) { return 1; }

    for (unsigned cp = 0u; cp < checkpoints; cp++)
    {
        uint8_t a[MMGR_SHA256_BYTES], b[MMGR_SHA256_BYTES], c[MMGR_SHA256_BYTES];
        memcpy(a, md, sizeof a); memcpy(b, md, sizeof b); memcpy(c, md, sizeof c);
        for (unsigned r = 0u; r < 1000u; r++)
        {
            uint8_t feed[MMGR_SHA256_BYTES * 3u], next[MMGR_SHA256_BYTES];
            memcpy(feed, a, MMGR_SHA256_BYTES);
            memcpy(feed + MMGR_SHA256_BYTES, b, MMGR_SHA256_BYTES);
            memcpy(feed + (MMGR_SHA256_BYTES * 2u), c, MMGR_SHA256_BYTES);
            mmgr_sha256(feed, sizeof feed, next);
            memcpy(a, b, MMGR_SHA256_BYTES); memcpy(b, c, MMGR_SHA256_BYTES);
            memcpy(c, next, MMGR_SHA256_BYTES);
        }
        memcpy(md, c, sizeof md);
        put_hex(md, sizeof md);
    }
    return 0;
}

/* Every single cut of the message, plus the one shot, must reach the same digest. That is the
 * invariant the published tables cannot test, because they only ever hash in one call. */
static int splits(void)
{
    while (fgets(line, (int)sizeof line, stdin) != NULL)
    {
        char *end = strchr(line, '\n'); if (end) { *end = '\0'; }
        size_t len = 0u;
        if (strcmp(line, ".") != 0) { len = unhex(line, msg, sizeof msg); }

        uint8_t want[MMGR_SHA256_BYTES];
        mmgr_sha256(msg, len, want);

        unsigned bad = 0u;
        for (size_t cut = 0u; cut <= len; cut++)
        {
            uint8_t got[MMGR_SHA256_BYTES];
            MmgrSha256 running;
            mmgr_sha256_begin(&running);
            mmgr_sha256_take(&running, msg, cut);
            mmgr_sha256_take(&running, msg + cut, len - cut);
            mmgr_sha256_finish(&running, got);
            if (memcmp(got, want, MMGR_SHA256_BYTES) != 0) { bad++; }
        }
        /* And a byte at a time, the worst case for the partial block path. */
        {
            uint8_t got[MMGR_SHA256_BYTES];
            MmgrSha256 running;
            mmgr_sha256_begin(&running);
            for (size_t i = 0u; i < len; i++) { mmgr_sha256_take(&running, &msg[i], 1u); }
            mmgr_sha256_finish(&running, got);
            if (memcmp(got, want, MMGR_SHA256_BYTES) != 0) { bad++; }
        }
        printf("%u %u\n", (unsigned)len, bad);
        fflush(stdout);
    }
    return 0;
}

int main(int argc, char **argv)
{
    const char *mode = (argc > 1) ? argv[1] : "digest";

    if (strcmp(mode, "selftest") == 0) { printf("%d\n", mmgr_sha256_self_test()); return 0; }
    if (strcmp(mode, "monte") == 0)
    {
        unsigned checkpoints = 100u;
        if (argc > 2) { sscanf(argv[2], "%u", &checkpoints); }
        return monte(checkpoints);
    }
    if (strcmp(mode, "splits") == 0) { return splits(); }

    while (fgets(line, (int)sizeof line, stdin) != NULL)
    {
        char *end = strchr(line, '\n'); if (end) { *end = '\0'; }
        uint8_t out[MMGR_SHA256_BYTES];

        if (strcmp(mode, "bits") == 0)
        {
            /* "<bitlen> <hex>", the bits left aligned in the last byte as CAVP packs them. */
            char *space = strchr(line, ' ');
            if (space == NULL) { continue; }
            *space = '\0';
            unsigned long long want = 0ull;
            sscanf(line, "%llu", &want);
            unhex(space + 1, msg, sizeof msg);
            mmgr_sha256_bits(msg, (uint64_t)want, out);
        }
        else if (strcmp(mode, "hmac") == 0)
        {
            char *space = strchr(line, ' ');
            if (space == NULL) { continue; }
            *space = '\0';
            const size_t klen = unhex(line, key, sizeof key);
            const size_t mlen = unhex(space + 1, msg, sizeof msg);
            mmgr_hmac_sha256(key, klen, msg, mlen, out);
        }
        else
        {
            size_t len = 0u;
            if (strcmp(line, ".") != 0) { len = unhex(line, msg, sizeof msg); }
            mmgr_sha256(msg, len, out);
        }
        put_hex(out, MMGR_SHA256_BYTES);
    }
    return 0;
}
'''


def vectors_helper():
    """Build the helper that reaches mmgr_sha256, and hand back its path."""
    scratch = os.path.join(BUILD_CONTAINER, "vectors")
    os.makedirs(scratch, exist_ok=True)
    source = os.path.join(scratch, "sha_helper.c")
    with open(source, "w", encoding="utf-8") as fh:
        fh.write(SHA_HELPER)

    exe = os.path.join(scratch, "sha_helper.exe")
    built = run([
        HOST_GCC, "-std=c11", "-O2", "-Wall", "-Wextra", "-Wconversion", "-Wsign-conversion",
        "-I" + os.path.join(ROOT, "test", "support"), "-I" + os.path.join(ROOT, "include"),
        "-I" + os.path.join(ROOT, "src"), "-I" + os.path.join(ROOT, "deps", "embedded_types", "include"),
        source, os.path.join(ROOT, "test", "support", "mmgr_sha256.c"), "-o", exe,
    ])
    if built.returncode != 0:
        sys.stderr.write(built.stdout + built.stderr)
        return None
    return exe


def parse_rsp(text):
    """Every (message hex, expected digest hex) pair in a CAVP response file."""
    cases, msg, length = [], None, None
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("Len ="):
            length = int(line.split("=")[1].strip())
        elif line.startswith("Msg ="):
            msg = line.split("=")[1].strip()
        elif line.startswith("MD ="):
            # CAVP writes one 00 byte for the zero length message
            cases.append(("" if length == 0 else msg, line.split("=")[1].strip()))
    return cases


def cmd_vectors(a):
    """Run every published SHA-256 vector this tree carries, plus the stream invariants."""
    import hashlib  # noqa: PLC0415  only this command needs a reference implementation

    manifest_path = os.path.join(VECTORS_DIR, "MANIFEST.json")
    if not os.path.isfile(manifest_path):
        print("no vendored vectors - run tools vendor_vectors.py")
        return 1

    with open(manifest_path, encoding="utf-8") as fh:
        manifest = json.load(fh)

    # The vectors are evidence: a check of their hash comes before any read of them
    drifted = 0
    for entry in manifest["files"]:
        path = os.path.join(VECTORS_DIR, entry["file"])
        with open(path, "rb") as fh:
            got = hashlib.sha256(fh.read()).hexdigest()
        if got != entry["sha256"]:
            print("DRIFT %s\n  manifest %s\n  on disk  %s" % (entry["file"], entry["sha256"], got))
            drifted += 1
    if drifted:
        print("\n%d vendored file(s) do not match the manifest" % drifted)
        return 1
    print("%d vendored file(s) match the manifest" % len(manifest["files"]))

    exe = vectors_helper()
    if exe is None:
        print("the helper did not build")
        return 1

    said = run([exe, "selftest"])
    if said.stdout.strip() != "1":
        print("the RFC 6234 self test failed: nothing below can be read")
        return 1
    print("%-22s %s" % ("RFC 6234 + RFC 8448", "self test passed"))

    bad = 0

    def digest_file(name, label):
        with open(os.path.join(VECTORS_DIR, name), encoding="utf-8", errors="replace") as fh:
            cases = parse_rsp(fh.read())
        feed = "".join((m if m else ".") + "\n" for m, _ in cases)
        got = [ln.strip() for ln in run([exe], quiet=True, stdin=feed).stdout.splitlines() if ln.strip()]
        wrong = sum(1 for (_, want), have in zip(cases, got) if have.lower() != want.lower())
        wrong += abs(len(got) - len(cases))
        print("%-22s %4d vectors, %d wrong" % (label, len(cases), wrong))
        return wrong

    bad += digest_file("nist_cavp_sha256shortmsg.rsp", "CAVP ShortMsg")
    bad += digest_file("nist_cavp_sha256longmsg.rsp", "CAVP LongMsg")

    with open(os.path.join(VECTORS_DIR, "nist_cavp_sha256monte.rsp"), encoding="utf-8") as fh:
        text = fh.read()
    seed = next(l.split("=")[1].strip() for l in text.splitlines() if l.strip().startswith("Seed ="))
    want = [l.split("=")[1].strip() for l in text.splitlines() if l.strip().startswith("MD =")]
    got = [ln.strip() for ln in run([exe, "monte"], quiet=True, stdin=seed + "\n").stdout.splitlines() if ln.strip()]
    wrong = sum(1 for w, g in zip(want, got) if w.lower() != g.lower()) + abs(len(got) - len(want))
    print("%-22s %4d checkpoints x 1000 rounds, %d wrong" % ("CAVP Monte", len(want), wrong))
    bad += wrong

    # The bit oriented tables, where Len counts bits and a message need not end on a byte. These are
    # the only published vectors that reach mmgr_sha256_bits.
    def bit_file(name, label):
        with open(os.path.join(VECTORS_DIR, name), encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        cases, msg, length = [], None, None
        for raw in text.splitlines():
            line = raw.strip()
            if line.startswith("Len ="):
                length = int(line.split("=")[1].strip())
            elif line.startswith("Msg ="):
                msg = line.split("=")[1].strip()
            elif line.startswith("MD ="):
                cases.append((length, msg, line.split("=")[1].strip()))
        feed = "".join("%d %s\n" % (n, m) for n, m, _ in cases)
        out = [ln.strip() for ln in run([exe, "bits"], quiet=True, stdin=feed).stdout.splitlines() if ln.strip()]
        wrong = abs(len(out) - len(cases))
        wrong += sum(1 for (_, _, want), have in zip(cases, out) if have.lower() != want.lower())
        ragged = sum(1 for n, _, _ in cases if (n % 8) != 0)
        print("%-22s %4d vectors (%d not on a byte), %d wrong" % (label, len(cases), ragged, wrong))
        return wrong

    bad += bit_file("nist_cavp_bit_sha256shortmsg.rsp", "CAVP bit ShortMsg")
    bad += bit_file("nist_cavp_bit_sha256longmsg.rsp", "CAVP bit LongMsg")

    # CAVP HMAC. Tlen is a truncated tag: the comparison is against the leading Tlen bytes, and that
    # makes this reach truncation as well as the MAC itself.
    with open(os.path.join(VECTORS_DIR, "nist_cavp_hmac_sha256.rsp"), encoding="utf-8") as fh:
        hmac_text = fh.read()
    hmac_cases, current = [], {}
    for raw in hmac_text.splitlines():
        line = raw.strip()
        if line.startswith("#") or line.startswith("["):
            continue
        if "=" in line:
            field, _, value = line.partition("=")
            current[field.strip()] = value.strip()
            if field.strip() == "Mac":
                hmac_cases.append(current)
                current = {}
    feed = "".join("%s %s\n" % (c["Key"], c["Msg"]) for c in hmac_cases)
    got = [ln.strip() for ln in run([exe, "hmac"], quiet=True, stdin=feed).stdout.splitlines() if ln.strip()]
    wrong = abs(len(got) - len(hmac_cases))
    truncated = 0
    for case, have in zip(hmac_cases, got):
        retain = int(case["Tlen"]) * 2
        if int(case["Tlen"]) < 32:
            truncated += 1
        if have[:retain].lower() != case["Mac"].lower():
            wrong += 1
    print("%-22s %4d vectors (%d truncated tags), %d wrong"
          % ("CAVP HMAC", len(hmac_cases), truncated, wrong))
    bad += wrong

    with open(os.path.join(VECTORS_DIR, "wycheproof_hmac_sha256.json"), encoding="utf-8") as fh:
        doc = json.load(fh)
    cases = [v for v in doc["vectors"] if str(v.get("tagSize")) == "256"]
    feed = "".join("%s %s\n" % (v["key"], v["msg"]) for v in cases)
    got = [ln.strip() for ln in run([exe, "hmac"], quiet=True, stdin=feed).stdout.splitlines() if ln.strip()]
    wrong = 0
    for case, have in zip(cases, got):
        matched = have.lower() == case["tag"].lower()
        # An invalid vector is a modified tag: a match on it would mean a forgery verifies
        if (case["result"] == "valid") != matched:
            wrong += 1
    valid = sum(1 for c in cases if c["result"] == "valid")
    print("%-22s %4d vectors (%d valid, %d modified), %d wrong"
          % ("Wycheproof HMAC", len(cases), valid, len(cases) - valid, wrong))
    bad += wrong

    # Every cut of a message must reach one digest. The published tables hash in a single call and
    # cannot reach the stream path: this is the only test of it.
    import random  # noqa: PLC0415  only this command needs it
    rng = random.Random(20260901)
    bodies = []
    for length in VECTOR_EDGE_LENGTHS:
        bodies.append(bytes(rng.randrange(256) for _ in range(length)))
    feed = "".join((body.hex() if body else ".") + "\n" for body in bodies)
    lines = [ln.split() for ln in run([exe, "splits"], quiet=True, stdin=feed).stdout.splitlines() if ln.strip()]
    cuts = sum(len(b) + 2 for b in bodies)
    wrong = sum(int(parts[1]) for parts in lines)
    print("%-22s %4d messages, %d split points, %d disagreed" % ("streaming splits", len(bodies), cuts, wrong))
    bad += wrong

    # A second implementation, over the padding edges and a spread of random lengths
    trials = [bytes(rng.randrange(256) for _ in range(n)) for n in VECTOR_EDGE_LENGTHS]
    trials += [bytes(rng.randrange(256) for _ in range(rng.randrange(0, 4096))) for _ in range(400)]
    feed = "".join((b.hex() if b else ".") + "\n" for b in trials)
    got = [ln.strip() for ln in run([exe], quiet=True, stdin=feed).stdout.splitlines() if ln.strip()]
    wrong = sum(1 for b, g in zip(trials, got) if hashlib.sha256(b).hexdigest() != g)
    print("%-22s %4d messages, %d disagreed" % ("differential", len(trials), wrong))
    bad += wrong

    # The chain past where NIST stops. CAVP's hundred checkpoints are the anchored part. Beyond them
    # the construction is still valid and a second implementation supplies the expectation, and
    # patience bounds the volume and never what anyone published.
    if a.soak > 0:
        checkpoints = a.soak
        got = [ln.strip() for ln in
               run([exe, "monte", str(checkpoints)], quiet=True, stdin=seed + "\n").stdout.splitlines() if ln.strip()]

        reference = []
        md = bytes.fromhex(seed)
        for _ in range(checkpoints):
            first, second, third = md, md, md
            for _ in range(1000):
                nxt = hashlib.sha256(first + second + third).digest()
                first, second, third = second, third, nxt
            md = third
            reference.append(md.hex())

        anchored = sum(1 for w, g in zip(want, got) if w.lower() == g.lower())
        diverged = next((i for i, (r, g) in enumerate(zip(reference, got)) if r.lower() != g.lower()), None)
        wrong = 0 if diverged is None else 1

        print("%-22s %4d checkpoints, %d anchored to CAVP, %s"
              % ("Monte soak", len(got), anchored,
                 "no divergence" if diverged is None else "DIVERGED at checkpoint %d" % diverged))
        print("%-22s %d SHA-256 calls over %d chained rounds"
              % ("", checkpoints * 1000, checkpoints * 1000))
        bad += wrong

    print()
    if bad:
        print("%d check(s) failed" % bad)
        return 1
    print("every published vector this tree carries passes, and the streaming path agrees with a")
    print("second implementation on every message tried")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    fresh_help = "make a new tree instead of reusing the current one"

    p = sub.add_parser("build", help="configure if needed, then build")
    p.add_argument("--tree", default="build", choices=sorted(TREES), help="which build tree")
    p.add_argument("--jobs", type=int, default=2, help="build parallelism, retained low on purpose")
    p.add_argument("--fresh", action="store_true", help=fresh_help)
    p.set_defaults(fn=cmd_build)

    p = sub.add_parser("test", help="build, then run the suites")
    p.add_argument("--tree", default="build", choices=sorted(TREES), help="which build tree")
    p.add_argument("--filter", help="only suites matching this regex")
    p.add_argument("--jobs", type=int, default=2, help="build parallelism, retained low on purpose")
    p.add_argument("--fresh", action="store_true", help=fresh_help)
    p.set_defaults(fn=cmd_test)

    p = sub.add_parser("fuzz", help="build the fuzz harnesses, then run them as tests or for a time each")
    p.add_argument("--seconds", type=int, default=0, help="seconds each harness runs over its corpus, 0 for the tests")
    p.add_argument("--filter", help="only harnesses matching this regex")
    p.add_argument("--jobs", type=int, default=2, help="build parallelism, retained low on purpose")
    p.add_argument("--fresh", action="store_true", help=fresh_help)
    p.set_defaults(fn=cmd_fuzz)

    p = sub.add_parser("verify", help="each module built by every toolchain here: behavior, IR, lowering, disassembly")
    p.add_argument("--module", action="append", help="a module to verify, any number of times")
    p.add_argument("--tag", action="append", help="a tag of modules to verify: memory, text, number, stream")
    p.add_argument("--runs", type=int, default=2000, help="inputs each behavior run draws")
    p.add_argument("--seed", type=int, default=1, help="the seed every toolchain's inputs are drawn from")
    p.add_argument("--no-ghidra", action="store_true", help="leave out Ghidra's decompile")
    p.set_defaults(fn=cmd_verify)

    p = sub.add_parser("nolibc", help="src/ built by each host toolchain, its IR, objects and link held to no C library")
    p.add_argument("--toolchain", action="append", help="one toolchain of TOOLCHAINS only, any number of times")
    p.add_argument("--environment", action="append", help="one environment only, any number of times")
    p.add_argument("--build", action="append", help="one build of a row only, as O2 or O2-lto, any number of times")
    p.add_argument("--jobs", type=int, default=os.cpu_count() or 4, help="builds at once")
    p.add_argument("--report", metavar="RUN", help="print the summary of a run that has ended, build/nolibc-<stamp>")
    p.set_defaults(fn=cmd_nolibc)

    p = sub.add_parser("prove", help="each proof harness proved on the C with CBMC and on each toolchain's machine code, and each thread client under every memory model with GenMC")
    p.add_argument("--harness", action="append", help="a harness by name, without _prove.c, any number of times")
    p.add_argument("--arm", action="append", choices=["cbmc", "machine", "genmc"], help="one prover only, any number of times")
    p.add_argument("--hosted", action="store_true", help="leave out each harness whose bound needs more memory or time than a hosted runner has")
    p.add_argument("--model", action="append", help="one GenMC memory model only, as sc, tso, rc11, imm or arm8, any number of times")
    p.set_defaults(fn=cmd_prove)

    p = sub.add_parser("ste", help="every technical document checked against ASD-STE100 with the ratchet")
    p.add_argument("--show", nargs="*", help="list the findings of these documents, or of the tree")
    p.add_argument("--lower", action="store_true", help="write each document's count into the ratchet, never raised")
    p.set_defaults(fn=cmd_ste)

    p = sub.add_parser("ab", help="both sides of the A/B, one after the other")
    p.add_argument("--filter", help="only suites matching this regex")
    p.add_argument("--jobs", type=int, default=2, help="build parallelism, retained low on purpose")
    p.add_argument("--fresh", action="store_true", help=fresh_help)
    p.set_defaults(fn=cmd_ab)

    p = sub.add_parser("coverage", help="what of src/ the suites reached")
    p.add_argument("--worst", type=int, default=0, help="list the N thinnest files")
    p.add_argument("--gaps", action="store_true", help="name every uncovered line and branch")
    p.add_argument("--arms", action="append", metavar="FILE:LINE",
                   help="each arm of the branches on a line, with its count per translation unit, any number of times")
    p.add_argument("--no-build", action="store_true", help="report on what is already built")
    p.add_argument("--no-run", action="store_true", help="report on the counters already there")
    p.add_argument("--jobs", type=int, default=2, help="build parallelism, retained low on purpose")
    p.add_argument("--fresh", action="store_true", help=fresh_help)
    p.set_defaults(fn=cmd_coverage)

    p = sub.add_parser("trees", help="which build trees exist, and which one each name is using")
    p.set_defaults(fn=cmd_trees)

    p = sub.add_parser("stray", help="anything outside build/ that a build looks to have made")
    p.add_argument("--strict", action="store_true", help="exit non-zero on a finding, for a CI gate")
    p.set_defaults(fn=cmd_stray)

    p = sub.add_parser("device", help="the on-device benches under test/performance_benching")
    dsub = p.add_subparsers(dest="sub", required=True)

    d = dsub.add_parser("list", help="which bench projects exist and what has been built")
    d.set_defaults(fn=cmd_device_list)

    d = dsub.add_parser("build", help="configure and build one bench for one part")
    d.add_argument("bench")
    d.add_argument("--target", required=True, help="esp32s3, esp32c6")
    d.add_argument("--jobs", type=int, default=2, help="build parallelism, retained low on purpose")
    d.set_defaults(fn=cmd_device_build)

    d = dsub.add_parser("flash", help="flash the image a build produced")
    d.add_argument("bench")
    d.add_argument("--target", required=True, help="esp32s3, esp32c6")
    d.add_argument("--port", required=True, help="serial port, COM3 and the like")
    d.add_argument("--baud", type=int, default=921600)
    d.set_defaults(fn=cmd_device_flash)

    d = dsub.add_parser("monitor", help="reset a part and print its console until it goes quiet")
    d.add_argument("--port", required=True, help="serial port, COM3 and the like")
    d.add_argument("--baud", type=int, default=115200, help="the IDF console rate")
    d.add_argument("--seconds", type=float, default=60.0, help="ceiling, for a part stuck in a loop")
    d.add_argument("--quiet", type=float, default=5.0, help="stop after this long with nothing said")
    d.set_defaults(fn=cmd_device_monitor)

    p = sub.add_parser("bench", help="the bench matrix: list, add, update, deps, gen")
    p.add_argument("rest", nargs=argparse.REMAINDER, help="passed to the matrix module unchanged")
    p.set_defaults(fn=cmd_bench)

    p = sub.add_parser("suites", help="every suite, its cases, and the capabilities it needs")
    p.add_argument("--strict", action="store_true", help="exit non-zero on a finding, for a CI gate")
    p.set_defaults(fn=cmd_suites)

    p = sub.add_parser("deps", help="dependencies a suite binds but no case asserts on")
    p.add_argument("--strict", action="store_true", help="exit non-zero on a finding, for a CI gate")
    p.set_defaults(fn=cmd_deps)

    p = sub.add_parser("cases", help="what Unity will register, and what it will walk past")
    p.add_argument("suite", nargs="+")
    p.set_defaults(fn=cmd_cases)

    p = sub.add_parser("runners", help="Unity runner generation")
    psub = p.add_subparsers(dest="sub", required=True)
    g = psub.add_parser("gen", help="write a suite's unity_runner.c")
    g.add_argument("suite", nargs="+")
    g.add_argument("--unity", required=True, help="path to Unity's auto/generate_test_runner.rb")
    g.set_defaults(fn=cmd_runners_gen)
    g = psub.add_parser("device", help="write the unit of a suite's device suite, or say why it has none")
    g.add_argument("suite", help="the folder of the suite")
    g.add_argument("--out", help="the unit to write")
    g.add_argument("--check", action="store_true", help="print why the suite has no device suite, and exit 1")
    g.set_defaults(fn=cmd_runners_device)

    p = sub.add_parser("generated", help="are the generated headers what their generators emit")
    p.add_argument("--write", action="store_true", help="retain the regenerated output instead of restoring")
    p.add_argument("--strict", action="store_true", help="exit non-zero on a finding, for a CI gate")
    p.set_defaults(fn=cmd_generated)

    p = sub.add_parser("vectors", help="run every published SHA-256 vector, offline, plus the streaming invariants")
    p.add_argument("--soak", type=int, default=0, metavar="N",
                   help="carry the CAVP Monte chain to N checkpoints, past where NIST stops")
    p.set_defaults(fn=cmd_vectors)

    p = sub.add_parser("targets", help="compile the module for every part and check its derivation")
    p.add_argument("--strict", action="store_true", help="exit non-zero on a finding, for a CI gate")
    p.set_defaults(fn=cmd_targets)

    p = sub.add_parser("remote", help="build and run the praet suite on another machine over ssh")
    p.add_argument("host", help="address of the machine, as ssh takes it")
    p.add_argument("--user", default="dstroy0", help="account there")
    p.add_argument("--dir", default="~/mmgr-praet", help="working directory there, made if absent")
    p.set_defaults(fn=cmd_remote)

    a = ap.parse_args()
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
