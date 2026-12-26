#!/usr/bin/env python3
# idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The proof of the builds: each job of CI stops at a defect of the kind that it is there for.

test/tools_test.py has the same proof for the gates that read the source. Here a defect goes into the tree that a job
built, the job builds and runs it again, and it must fail and must say why. Then the file is as it was. A job runs this
after its own steps, so the compiler, the flags and the runner are the ones of the job.

    python test/build_proof.py warnings build
    python test/build_proof.py sanitizers build/all --tree ~/idemip_harness/sanitizers

The jobs are warnings, cases, runners, sanitizers, coverage, conditions, marks, objects, fuzz and
each. A directory of a build is relative to the tree.
This tool writes in the tree, so it needs a copy, or the checkout of CI.
"""
import argparse
import os
import re
import subprocess
import sys

LIBRARY = "src/checksum.c"
SUITE = "test_checksum"
CASES = "test/unit/base/test_checksum/test_checksum.c"
COVERAGE = ["gcovr", "--merge-mode-functions=separate", "--gcov-suspicious-hits-threshold=0", "--root", ".", "--filter", "src/",
            "--fail-under-line", "100", "--fail-under-branch", "100"]
CONDITIONS = COVERAGE + ["--gcov-executable", "gcov-14", "--fail-under-condition", "100", "--json", "build/planted.json"]


class Tree:
    def __init__(self, root, build):
        self.root, self.build = os.path.abspath(root), build

    def read(self, name):
        with open(os.path.join(self.root, name), encoding="utf-8", newline="") as handle:
            return handle.read()

    def write(self, name, text):
        with open(os.path.join(self.root, name), "w", encoding="utf-8", newline="") as handle:
            handle.write(text)

    def run(self, *steps):
        """The exit code and the output of the steps, up to the first one that fails."""
        said = ""
        for step in steps:
            done = subprocess.run(step, cwd=self.root, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            said += done.stdout.decode("utf-8", "replace")
            if done.returncode != 0:
                return done.returncode, said
        return 0, said

    def make(self, *targets):
        return ["cmake", "--build", self.build] + (["--target"] + list(targets) if targets else [])

    def test(self, suite=SUITE):
        return ["ctest", "--test-dir", self.build, "--output-on-failure", "--no-tests=error", "-R", "^%s$" % suite]


def first_function(text):
    """The place behind the first { of a function body of a file."""
    return re.search(r"^[A-Za-z_][^;{}#/]*\)\n\{\n", text, re.M).end()


def in_library(body):
    def plant(tree):
        text = tree.read(LIBRARY)
        at = first_function(text)
        return LIBRARY, text[:at] + body + text[at:]
    return plant


def in_case(body):
    def plant(tree):
        text = tree.read(CASES)
        at = re.search(r"^void test_\w+\(void\)\n\{\n", text, re.M).end()
        return CASES, text[:at] + body + text[at:]
    return plant


def behind(name, text):
    return lambda tree: (name, tree.read(name) + text)


# The suites take each branch of this decision: n has the values 0 to 3 in turn. But the second condition is false only
# where the third one is true, so no pair of runs shows its own effect. Branch coverage does not see it, and MC/DC does.
MASKED = """    static const uint8_t third[4] = {0u, 1u, 1u, 0u};
    static volatile uint32_t n = 0u;
    static volatile uint32_t out = 0u;
    n = (n + 1u) & 3u;
    const uint32_t now = n;
    if ((now >= 2u && now == 3u) || third[now] != 0u)
    {
        out = now;
    }
"""
IDLE = """    // The next line is not measured.
    static volatile uint32_t idle = 0u;
    idle = 1u; // GCOVR_EXCL_LINE
"""

# Each job: the steps that it runs again, and (the defect, where it goes, what the job must say). gcovr says it with its exit
# code, which is 2 for the lines, 4 for the branches and 8 for the conditions.
ADDRESS = "    static volatile uint32_t at = 4u;\n    volatile uint8_t few[4] = {0u};\n    few[at] = 1u;\n"
SIGNED = "    static volatile int32_t most = 0x7FFFFFFF;\n    most = most + 1;\n"
SHIFT = "    static volatile uint32_t by = 32u;\n    static volatile uint32_t word = 1u;\n    word = word << by;\n"
ALIGN = "    static const uint32_t words[2] = {1u, 2u};\n    static volatile uint32_t got;\n" \
        "    got = *(const volatile uint32_t *)(const void *)((const uint8_t *)words + 1);\n"


def jobs(tree):
    suite = [tree.make(SUITE), tree.test()]
    fuzz = [tree.make("fuzz_dispatch"), ["%s/fuzz_dispatch" % tree.build] + (seeds(tree) or ["no seed"])]
    return {
        "warnings": ([tree.make("idemip")], [
            ("a value that a conversion can cut", behind(LIBRARY, "\nuint8_t idemip_planted(uint32_t word);\n"
             "uint8_t idemip_planted(uint32_t word)\n{\n    return word;\n}\n"), r"error:.*\[-Werror=conversion\]"),
            ("a local with the name of an outer one", behind(LIBRARY, "\nuint32_t idemip_planted(uint32_t word);\n"
             "uint32_t idemip_planted(uint32_t word)\n{\n    {\n        const uint32_t word = 1u;\n        (void)word;\n    }\n    return word;\n}\n"),
             r"error:.*-Werror=shadow"),
            ("a function with no prototype", behind(LIBRARY, "\nuint32_t idemip_planted(void)\n{\n    return 1u;\n}\n"),
             r"error:.*-Werror=missing-prototypes"),
        ]),
        "cases": (suite, [
            ("a case that does not hold", in_case("    TEST_ASSERT_EQUAL_UINT32(1u, 2u);\n"), r":FAIL: Expected 1 Was 2"),
            ("a case that never ends its suite", in_case("    __builtin_trap();\n"), r"\*\*\*(?:Exception|Failed)"),
        ]),
        "runners": ([tree.make(SUITE), ["git", "diff", "--exit-code", "--", "test/unit"]], [
            ("a case that the committed runner does not have", behind(CASES, "\nvoid test_planted(void)\n{\n}\n"),
             r"run_test\(test_planted"),
        ]),
        "sanitizers": (suite, [
            ("a write past an array, in the library", in_library(ADDRESS), r"AddressSanitizer: stack-buffer-overflow|out of bounds"),
            ("a write past an array, in a case", in_case(ADDRESS), r"AddressSanitizer: stack-buffer-overflow|out of bounds"),
            ("a signed sum that does not fit", in_library(SIGNED), r"runtime error: signed integer overflow"),
            ("a shift by the width of the word", in_library(SHIFT), r"runtime error: shift exponent"),
            ("a read at an odd address", in_library(ALIGN), r"runtime error: load of misaligned address"),
        ]),
        "coverage": ([tree.make(SUITE), tree.test(), COVERAGE + [tree.build]], [
            ("a function that no case calls", behind(LIBRARY, "\nuint32_t idemip_planted(uint32_t word);\n"
             "uint32_t idemip_planted(uint32_t word)\n{\n    return word + 1u;\n}\n"), 2),
            ("a condition that no case has true", in_library("    static volatile uint32_t never = 0u;\n    never = (never != 0u) ? 0u : never;\n"),
             4),
        ]),
        "objects": ([tree.make("idemip"), [sys.executable, "tools/dev_env/objects.py", tree.build]], [
            ("a call of a function that nobody named", behind(LIBRARY, "\nint planted_outside(int one);\nint idemip_planted(int one);\n"
             "int idemip_planted(int one)\n{\n    return planted_outside(one) + 1;\n}\n"), r"planted_outside: the object code needs it"),
            ("a function that calls itself by way of another", behind(LIBRARY, "\nuint32_t idemip_one(uint32_t n);\nuint32_t idemip_two(uint32_t n);\n"
             "__attribute__((noinline)) uint32_t idemip_one(uint32_t n)\n{\n    return (n == 0u) ? 1u : idemip_two(n - 1u) * 3u;\n}\n"
             "__attribute__((noinline)) uint32_t idemip_two(uint32_t n)\n{\n    return (n == 0u) ? 2u : idemip_one(n - 1u) + 5u;\n}\n"),
             r"a function calls itself: (?:idemip_one > idemip_two|idemip_two > idemip_one)"),
            ("a frame over the limit", behind(LIBRARY, "\nuint32_t idemip_planted(uint32_t n);\nuint32_t idemip_planted(uint32_t n)\n{\n"
             "    volatile uint8_t big[5000];\n    big[n % 5000u] = 1u;\n    return big[(n + 1u) % 5000u];\n}\n"),
             r"octets of stack, and the limit is"),
            ("a frame that only the run knows", behind(LIBRARY, "\nuint32_t idemip_planted(uint32_t n);\nuint32_t idemip_planted(uint32_t n)\n{\n"
             "    volatile uint8_t *const some = __builtin_alloca(n);\n    some[0] = 1u;\n    return some[n - 1u];\n}\n"),
             r"idemip_planted: only the run knows its stack"),
            ("a call through a pointer", behind(LIBRARY, "\nuint32_t idemip_planted(uint32_t (*way)(uint32_t));\n"
             "uint32_t idemip_planted(uint32_t (*way)(uint32_t))\n{\n    return way(1u) + 1u;\n}\n"),
             r"idemip_planted: it calls through a pointer"),
            ("a divide in the cryptography", behind("src/crypto/pqc/ml_kem.c", "\nuint32_t idemip_planted(uint32_t secret, uint32_t by);\n"
             "uint32_t idemip_planted(uint32_t secret, uint32_t by)\n{\n    return secret % by;\n}\n"),
             r"idemip_planted: it divides, and the register does not say"),
        ]),
        "conditions": ([tree.make(SUITE), tree.test(), CONDITIONS + [tree.build]], [
            ("a condition with no effect of its own, on branches that are all taken", in_library(MASKED), 8),
        ]),
        "marks": ([tree.make(SUITE), tree.test(), COVERAGE + ["--gcov-executable", "gcov-14", "--json", "build/planted.json", tree.build],
                   [sys.executable, "tools/dev_env/marks.py", "--report", "build/planted.json"]], [
            ("a mark on a line that the suites take", in_library(IDLE), r"src/checksum\.c:\d+: a mark that hides nothing"),
        ]),
        "fuzz": (fuzz, [
            ("a write past an array that each frame reaches", in_library(ADDRESS), r"AddressSanitizer|out of bounds"),
            ("a signed sum that does not fit", in_library(SIGNED), r"runtime error: signed integer overflow"),
        ]),
        "each": ([[sys.executable, "tools/dev_env/eachoff.py", tree.build, "-G", "Ninja", "--only", "IDEMIP_ENABLE_TCP_DSACK"]], [
            ("a call of a function that the build has with a feature alone",
             behind("src/tcp/tcp.c", "\n#if IDEMIP_ENABLE_TCP_DSACK\nstatic uint32_t planted(void)\n{\n    return 1u;\n}\n#endif\n"
                                     "uint32_t idemip_planted(void);\nuint32_t idemip_planted(void)\n{\n    return planted();\n}\n"),
             r"IDEMIP_ENABLE_TCP_DSACK off: src/tcp/tcp\.c"),
        ]),
    }


def seeds(tree):
    folder = os.path.join(tree.root, "build", "fuzz_corpus")
    names = sorted(os.listdir(folder)) if os.path.isdir(folder) else []
    return ["build/fuzz_corpus/" + name for name in names if name.endswith(".bin")][:40]


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("job")
    parser.add_argument("build", help="the directory of the build, relative to the tree")
    parser.add_argument("--tree", default=".", help="the tree that the build is of")
    args = parser.parse_args()
    tree = Tree(args.tree, args.build)
    known = jobs(tree)
    if args.job not in known:
        parser.error("the jobs are: " + ", ".join(known))
    steps, defects = known[args.job]
    # The runner of the suite can differ from the committed one in a copy, so that job starts with its defect.
    code, said = tree.run(*steps) if args.job not in ("coverage", "conditions", "marks", "runners") else (0, "")
    if code != 0:
        print("%s: it fails with no defect:\n%s" % (args.job, "\n".join(said.splitlines()[-20:])))
        return 1
    bad = 0
    for text, plant, says in defects:
        name, planted = plant(tree)
        before = tree.read(name)
        runner = os.path.join(os.path.dirname(name), "unity_runner.c")
        kept = tree.read(runner) if name == CASES else None
        try:
            tree.write(name, planted)
            code, said = tree.run(*steps)
        finally:
            tree.write(name, before)
            if kept is not None:
                tree.write(runner, kept)
        found = code == says if isinstance(says, int) else code != 0 and re.search(says, said) is not None
        bad += not found
        print("%-10s %s: %s" % (args.job, text, "it stops" if found else "IT DOES NOT SAY SO"))
        if not found:
            print("    exit %d\n    %s" % (code, "\n    ".join(said.splitlines()[-12:])))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
