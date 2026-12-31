#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The proof of the builds: each job of CI stops at a defect of the kind that it is there for.

test/tools_test.py has the same proof for the gates that read the source. Here a defect goes into the tree that a job
built, the job builds and runs it again, and it must fail and must say why. Then the file is as it was. A job runs this
after its own steps, so the compiler, the flags and the runner are the ones of the job.

    python test/build_proof.py warnings build
    python test/build_proof.py sanitizers build/all --tree ~/idemip_harness/sanitizers

The jobs are warnings, cases, refusals, runners, sanitizers, coverage, conditions, marks, included, objects, fuzz, verify-behavior,
verify-ir, verify-code, wcet-turns, wcet-times, coupling, vectors and each. A directory of a build is relative to the tree.
This tool writes in the tree, so it needs a copy, or the checkout of CI.
"""
import argparse
import ast
import os
import re
import subprocess
import sys

import harness_build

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


def in_function(name, function, body):
    def plant(tree):
        text = tree.read(name)
        at = re.search(r"^[^\n;]*\b%s\([^;{]*\)\n\{\n" % function, text, re.M).end()
        return name, text[:at] + body + text[at:]
    return plant


def swapped(name, old, new, ahead):
    """The one place that has @p old gets @p new. The text of @p ahead goes behind the last include."""
    def plant(tree):
        text = tree.read(name)
        assert text.count(old) == 1, (name, old, text.count(old))
        at = text.index("\n", text.rindex("#include ")) + 1
        return name, text[:at] + ahead + text[at:].replace(old, new)
    return plant


def replaced(name, old, new):
    """A defect in each place of a pattern. One place must be there."""
    def plant(tree):
        text, count = re.subn(old, new, tree.read(name))
        assert count, "%s has no %s" % (name, old)
        return name, text
    return plant


def once(name, old, new):
    """The first place that has @p old gets @p new."""
    def plant(tree):
        text = tree.read(name)
        assert old in text, (name, old)
        return name, text.replace(old, new, 1)
    return plant


def verify_steps(tree, part):
    """The builds of the job, which are the folders beside the one that the command names, and one part of their comparison."""
    home = os.path.dirname(tree.build)
    names = ("gcc", "clang", "gcc-m32", "clang-lto", "gcc-older", "clang-older") + (("powerpc",) if part == "behavior" else ())
    builds = ["%s/%s" % (home, name) for name in names]
    return [["cmake", "--build", one, "--target", "fuzz_replay", "message_replay"] for one in builds] + \
        [[sys.executable, "test/verify/verify.py", home + "/planted", "--seeds", "--part", part] + builds]


def in_case(body):
    def plant(tree):
        text = tree.read(CASES)
        at = re.search(r"^void test_\w+\(void\)\n\{\n", text, re.M).end()
        return CASES, text[:at] + body + text[at:]
    return plant


def unshown(tree):
    """The first value of a function goes on without its fault, as one does that no suite looks at."""
    name = "src/ip/ip6_forward.c"
    text, count = re.subn(r"COUPLING\((\d+u), c\.ok\)", r"((void)COUPLING(\1, c.ok), c.ok)", tree.read(name), count=1)
    assert count == 1, name
    return name, text


def behind(name, text):
    return lambda tree: (name, tree.read(name) + text)


# The suites take each branch of this decision: n has the values 0 to 3 in turn. But the second condition is false only
# where the third one is true, so no pair of runs shows its own effect. Branch coverage does not see it, and MC/DC does.
MASKED = """    static const embed_u8 third[4] = {0u, 1u, 1u, 0u};
    static volatile embed_u32 n = 0u;
    static volatile embed_u32 out = 0u;
    n = (n + 1u) & 3u;
    const embed_u32 now = n;
    if ((now >= 2u && now == 3u) || third[now] != 0u)
    {
        out = now;
    }
"""
IDLE = """    // The next line is not measured.
    static volatile embed_u32 idle = 0u;
    idle = 1u; // GCOVR_EXCL_LINE
"""

# Each job: the steps that it runs again, and (the defect, where it goes, what the job must say). gcovr says it with its exit
# code, which is 2 for the lines, 4 for the branches and 8 for the conditions.
ADDRESS = "    static volatile embed_u32 at = 4u;\n    volatile embed_u8 few[4] = {0u};\n    few[at] = 1u;\n"
SIGNED = "    static volatile embed_i32 most = 0x7FFFFFFF;\n    most = most + 1;\n"
SHIFT = "    static volatile embed_u32 by = 32u;\n    static volatile embed_u32 word = 1u;\n    word = word << by;\n"
ALIGN = "    static const embed_u32 words[2] = {1u, 2u};\n    static volatile embed_u32 got;\n" \
        "    got = *(const volatile embed_u32 *)(const void *)((const embed_u8 *)words + 1);\n"


def without_check(kind):
    """The check of the twiddle constants with one part of it gone, for ML-KEM or ML-DSA."""
    name, low, top = "src/crypto/pqc/ml_%s.c" % kind, kind, kind.upper()
    parts = (
        ("the product of two roots", "set->fault |= zeta ^ %s_mul(%s_root(place ^ low), %s_root(low));" % (low, low, low),
         "set->fault |= (zeta ^ %s_mul(%s_root(place ^ low), %s_root(low))) & 0u;" % (low, low, low)),
        ("the square of the next root", "set->fault |= zeta ^ ((place == %s_TOP) ? %s_FIRST : %s_mul(above, above));" % (top, top, low),
         "set->fault |= (zeta ^ ((place == %s_TOP) ? %s_FIRST : %s_mul(above, above))) & 0u;" % (top, top, low)),
        ("the order of the first root", "(%s_mul(zeta, zeta) ^ %s_MINUS_ONE) : 0u;" % (low, top), "((%s_mul(zeta, zeta) ^ %s_MINUS_ONE) & 0u) : 0u;" % (low, top)),
        ("the certificate of the modulus", "set->fault = power ^ %s_MINUS_ONE;" % top, "set->fault = (power ^ %s_MINUS_ONE) & 0u;" % top),
        ("the verdict", "return (embed_bool)(set->fault == 0u);", "return (embed_bool)((set->fault & 0u) == 0u);"),
    )
    return [("ML-%s without %s" % (top, what), once(name, old, new), r"test_ml_%s_fault \.*\*\*\*Failed" % kind) for what, old, new in parts]


def jobs(tree):
    suite = [tree.make(SUITE), tree.test()]
    fuzz = [tree.make("fuzz_dispatch", "fuzz_message"), ["%s/fuzz_message" % tree.build] + (seeds(tree, "message_corpus") or ["no seed"]),
            ["%s/fuzz_dispatch" % tree.build] + (seeds(tree, "fuzz_corpus") or ["no seed"])]
    return {
        "warnings": ([tree.make("idemip")], [
            ("a value that a conversion can cut", behind(LIBRARY, "\nembed_u8 idemip_planted(embed_u32 word);\n"
             "embed_u8 idemip_planted(embed_u32 word)\n{\n    return word;\n}\n"), r"error:.*\[-Werror=conversion\]"),
            ("a local with the name of an outer one", behind(LIBRARY, "\nembed_u32 idemip_planted(embed_u32 word);\n"
             "embed_u32 idemip_planted(embed_u32 word)\n{\n    {\n        const embed_u32 word = 1u;\n        (void)word;\n    }\n    return word;\n}\n"),
             r"error:.*-Werror=shadow"),
            ("a function with no prototype", behind(LIBRARY, "\nembed_u32 idemip_planted(void)\n{\n    return 1u;\n}\n"),
             r"error:.*-Werror=missing-prototypes"),
        ]),
        "cases": (suite, [
            ("a case that does not hold", in_case("    TEST_ASSERT_EQUAL_UINT32(1u, 2u);\n"), r":FAIL: Expected 1 Was 2"),
            ("a case that never ends its suite", in_case("    __builtin_trap();\n"), r"\*\*\*(?:Exception|Failed)"),
        ]),
        # The table of the suite comes from the headers, so no line of it names the entries that these defects are in.
        "refusals": ([tree.make("test_refusals"), tree.test("test_refusals")], [
            ("an entry that reads a null borrow", once("src/ip/ip4_addr.c", "void idemip_ip4_addr_match(embed_u8 *work)\n{\n    if (!work)\n",
             "void idemip_ip4_addr_match(embed_u8 *work)\n{\n    if (work == (embed_u8 *)1)\n"), r"\*\*\*(?:Failed|Exception)"),
            ("an entry that does not look for the mark of a clear", in_function("src/ip/ip4_addr.c", "idemip_ip4_addr_match",
             "    if (work)\n    {\n        IP4_ADDR_IO(work)->status = IDEMIP_OK;\n        return;\n    }\n"),
             r"idemip_ip4_addr_match: it does not report ERR"),
            ("an entry that writes ahead of that look", in_function("src/ip/ip4_addr.c", "idemip_ip4_addr_match",
             "    if (work)\n    {\n        IP4_ADDR_CTX(work)->ready ^= 1u;\n    }\n"), r"idemip_ip4_addr_match: it writes outside its operand block"),
        ]),
        "twiddles": ([tree.make("test_ml_kem_fault", "test_ml_dsa_fault"), tree.test("test_ml_(kem|dsa)_fault")],
                     without_check("kem") + without_check("dsa")),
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
            ("a function that no case calls", behind(LIBRARY, "\nembed_u32 idemip_planted(embed_u32 word);\n"
             "embed_u32 idemip_planted(embed_u32 word)\n{\n    return word + 1u;\n}\n"), 2),
            ("a condition that no case has true", in_library("    static volatile embed_u32 never = 0u;\n    never = (never != 0u) ? 0u : never;\n"),
             4),
        ]),
        # The tree is the copy of MMgr that `harness.py included` makes.
        # Some suites have many threads that wait for each other, so half of the processors run them.
        "included": ([tree.make(), ["ctest", "--test-dir", tree.build, "--output-on-failure", "--timeout", "900", "-j", str(max(1, (os.cpu_count() or 2) // 2))],
                      harness_build.INCLUDED], [
            ("a compare that orders two texts the wrong way", once("src/memoria_operor/memoria_operor.c",
             "return (embed_iword)args->src[first_diff] - (embed_iword)args->other[first_diff];",
             "return (embed_iword)args->other[first_diff] - (embed_iword)args->src[first_diff];"), r"\*\*\*(?:Failed|Exception)"),
            ("a function that no suite of it calls", behind("src/endian/endian.c", "\nembed_u32 mmgr_planted(embed_u32 word);\n"
             "embed_u32 mmgr_planted(embed_u32 word)\n{\n    return word + 1u;\n}\n"), 2),
        ]),
        "objects": ([tree.make("idemip"), [sys.executable, "tools/dev_env/objects.py", tree.build]], [
            ("a call of a function that nobody named", behind(LIBRARY, "\nint planted_outside(int one);\nint idemip_planted(int one);\n"
             "int idemip_planted(int one)\n{\n    return planted_outside(one) + 1;\n}\n"), r"planted_outside: the object code needs it"),
            ("a function that calls itself by way of another", behind(LIBRARY, "\nembed_u32 idemip_one(embed_u32 n);\nembed_u32 idemip_two(embed_u32 n);\n"
             "__attribute__((noinline)) embed_u32 idemip_one(embed_u32 n)\n{\n    return (n == 0u) ? 1u : idemip_two(n - 1u) * 3u;\n}\n"
             "__attribute__((noinline)) embed_u32 idemip_two(embed_u32 n)\n{\n    return (n == 0u) ? 2u : idemip_one(n - 1u) + 5u;\n}\n"),
             r"a function calls itself: (?:idemip_one > idemip_two|idemip_two > idemip_one)"),
            ("a frame over the limit", behind(LIBRARY, "\nembed_u32 idemip_planted(embed_u32 n);\nembed_u32 idemip_planted(embed_u32 n)\n{\n"
             "    volatile embed_u8 big[5000];\n    big[n % 5000u] = 1u;\n    return big[(n + 1u) % 5000u];\n}\n"),
             r"octets of stack, and the limit is"),
            ("a frame that only the run knows", behind(LIBRARY, "\nembed_u32 idemip_planted(embed_u32 n);\nembed_u32 idemip_planted(embed_u32 n)\n{\n"
             "    volatile embed_u8 *const some = __builtin_alloca(n);\n    some[0] = 1u;\n    return some[n - 1u];\n}\n"),
             r"idemip_planted: only the run knows its stack"),
            ("a call through a pointer", behind(LIBRARY, "\nembed_u32 idemip_planted(embed_u32 (*way)(embed_u32));\n"
             "embed_u32 idemip_planted(embed_u32 (*way)(embed_u32))\n{\n    return way(1u) + 1u;\n}\n"),
             r"idemip_planted: it calls through a pointer"),
            ("a divide in the cryptography", behind("src/crypto/pqc/ml_kem.c", "\nembed_u32 idemip_planted(embed_u32 secret, embed_u32 by);\n"
             "embed_u32 idemip_planted(embed_u32 secret, embed_u32 by)\n{\n    return secret % by;\n}\n"),
             r"idemip_planted: it divides, and src/crypto has no divide"),
        ]),
        # The tree has the counters, and the build beside it has the loops that this one does not run.
        "wcet-turns": ([tree.make(), [sys.executable, "test/wcet/run.py", "turns", tree.build],
                        [sys.executable, "tools/dev_env/wcet_count.py", "read", tree.build + "/turns", "../turns2/" + tree.build + "/turns"]], [
            ("a ceiling below what a loop does", once("src/arp/arp_table.c", "(embed_u64)(IDEMIP_ARP_ENTRIES)", "(embed_u64)(2)"),
             r"src/arp/arp_table\.c:\d+ \w+: \d+ turns in \w+\.turns, and the ceiling is 2"),
            ("an entry whose turns together are more than its bound", replaced("src/arp/arp_table.c", r"(WCET_ENTRY\(\d+u, )10ULL,", r"\g<1>2ULL,"),
             r"src/arp/arp_table\.c:\d+ idemip_arp_\w+: \d+ turns in \w+\.turns, and the ceiling is 3: 10ULL"),
            ("a function that another one reaches too many times", replaced("src/nd/ndp.c", r"(WCET_MOST\(\d+, \(embed_u64\)\()NDP_ROWS\)", r"\g<1>0)"),
             r"src/nd/ndp\.c:\d+ ndp_router_advert: \d+ turns in \w+\.turns, and the ceiling is 0"),
            ("a function of MMgr with more turns than its model", replaced("build/wcet_spans.h", r"(WCET_SPAN_memor_cpy\(n\)) .*", r"\g<1> (3)"),
             r"memor_cpy makes more turns than its ceiling"),
            ("an object with another size", replaced("tools/dev_env/wcet_sizes.tsv", r"\t\d+\n\Z", "\t1\n"),
             r"has \d+ octets, and tools/dev_env/wcet_sizes\.tsv has 1$"),
            # The build beside this one has no RACK, so nothing else counts this loop.
            ("a loop that no program enters", once("src/tcp/tcp_out.c", "while (more)\n    { wcet_turn(", "while (more)\n    { if (0) wcet_turn("),
             r"src/tcp/tcp_out\.c:\d+ tcp_out_rack_resent: no program enters the loop"),
        ]),
        # The copy has the place of each value, and the register beside it.
        "coupling": ([tree.make(), [sys.executable, "tools/dev_env/coupling.py", "measure", tree.build, "--file", "src/ip/ip6_forward.c"]], [
            ("a value that no suite shows", unshown, r"src/ip/ip6_forward\.c:\d+ \w+: it reads c\.ok: no suite shows a fault of the value"),
            ("a line of the register for a value that a suite shows", behind("tools/dev_env/coupling.txt",
             "src/ip/ip6_forward.c | ip6_forward_carries_icmp_error | reads | 1 | c.ok | open\n"), r"it reads c\.ok: a suite shows it"),
            ("a line of the register for no value", behind("tools/dev_env/coupling.txt", "src/gone.c | go | reads | 1 | x | open\n"),
             r"src/gone\.c .*: src/ has no such value"),
        ]),
        "wcet-times": ([tree.make(), [sys.executable, "test/wcet/run.py", "times", tree.build, "--runs", "3"],
                        [sys.executable, "tools/dev_env/wcet.py", "--against", tree.build + "/wcet"]], [
            # The least time that fails is 10 us, and a fast processor makes four turns or more in a nanosecond.
            ("an entry that got much slower", in_function("src/nd/nat64.c", "idemip_nat64_extract", "    volatile embed_u32 planted = 0u;\n"
             "    for (embed_u32 i = 0u; i < 2000000u; i++)\n    {\n        planted += i;\n    }\n"), r"Nat64\.extract took \d+ ns"),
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
            ("a DHCPv4 parser that reads the octet behind its message", in_function("src/dhcp/dhcp4.c", "idemip_dhcp4_input",
             "    static volatile embed_u8 got;\n    got = IDEMIP_DHCP4_IO(work)->input_args.msg[IDEMIP_DHCP4_IO(work)->input_args.len];\n"),
             r"AddressSanitizer: global-buffer-overflow"),
            ("a verifier whose verdict comes from the old octets of its working set", in_function("src/crypto/pqc/lms.c", "idemip_lms_verify",
             "    if (work[0] == 0xFFu)\n    {\n        return EMBED_TRUE;\n    }\n"),
             r"the verdict depends on the old octets"),
        ]),
        # The build stays as it is, so a defect of the library shows as one in the control, which compiles the file again.
        "regress": ([[sys.executable, REGRESS, "measure", tree.build, "--only", FROM_NO_ADDRESS]], [
            ("a defect that changes nothing", once(DEFECTS, NO_ADDRESS, NO_ADDRESS.replace("+    if (EMBED_FALSE)", "+    if (0u == io->dst)")),
             r"does not show: its case has the state 'passed'"),
            ("a defect that the compiler refuses", once(DEFECTS, NO_ADDRESS, NO_ADDRESS.replace("+    if (EMBED_FALSE)", "+    if (")),
             r"does not show: its case has the state 'no compile'"),
            ("a case that fails with no defect in the file", in_function("src/icmp/icmp_in.c", "idemip_icmp_in_recv",
             "    if (work)\n    {\n        return;\n    }\n"), r"failed with no fault in src/icmp/icmp_in\.c"),
        ]),
        "verify-behavior": (verify_steps(tree, "behavior"), [
            ("a datagram that one compiler sends with another Time to Live", swapped("src/ip/ipv4.c", "c->f->ttl",
             "(embed_u8)(c->f->ttl - PLANTED)", "#ifdef __clang__\n#define PLANTED 1u\n#else\n#define PLANTED 0u\n#endif\n"),
             r"gcc and clang differ in fuzz_replay, input \S+ step \w+\n    frame \w+\n    frame \w+"),
            ("the same for a build of 32 bits", swapped("src/ip/ipv4.c", "c->f->ttl", "(embed_u8)(c->f->ttl - (EMBED_SIZEOF(void *) == 4u))", ""),
             r"gcc and gcc-m32 differ in fuzz_replay"),
            ("a value in the order of the octets of the machine", swapped("src/ip/ipv4.c", "c->f->ttl",
             "(embed_u8)(c->f->ttl - *(const embed_u8 *)&(const embed_u16){1u})", ""), r"gcc and powerpc differ in fuzz_replay"),
        ]),
        "verify-ir": (verify_steps(tree, "ir"), [
            ("a function that the link of an LTO build does not have", behind(LIBRARY, "\n#ifndef NDEBUG\nembed_u32 idemip_planted(void);\n"
             "embed_u32 idemip_planted(void)\n{\n    return 1u;\n}\n#endif\n"), r"clang-lto: the image does not define idemip_planted"),
            ("an object that its IR does not give", behind(LIBRARY, "\nembed_u32 idemip_planted(void);\nembed_u32 idemip_planted(void)\n{\n"
             "    return ((embed_u32)__TIME__[4] << 16) | ((embed_u32)__TIME__[6] << 8) | (embed_u32)__TIME__[7];\n}\n"),
             r"src/checksum\.c:idemip_planted has other instructions from its IR"),
        ]),
        "verify-code": (verify_steps(tree, "code"), [
            ("a clause whose function nobody calls", swapped("src/crypto/asymmetric/rsa.c", "!rsa_has(message->digest) ||", "", ""),
             r"rsa_has has no code in clang clang-lto clang-older gcc"),
            ("an instruction that no source line has", behind(LIBRARY, "\n__asm__(\".globl idemip_planted\\nidemip_planted:\\n    ret\\n\");\n"),
             r"src/checksum\.c: ret\w* in idemip_planted has no source"),
        ]),
        "vectors": ([tree.make("test_crypto_kat", "test_rsa_kat"), tree.test("test_(crypto|rsa)_kat")],
                    [("a wrong answer in the table %s" % table, wrong_answers(name, table), r"\*\*\*Failed") for name, table in tables(tree)]),
        "each": ([[sys.executable, "tools/dev_env/eachoff.py", tree.build, "-G", "Ninja", "--only", "IDEMIP_ENABLE_TCP_DSACK",
                   "--only", "IDEMIP_ENABLE_SIXRD"]], [
            ("a call of a function that the build has with a feature alone",
             behind("src/tcp/tcp.c", "\n#if IDEMIP_ENABLE_TCP_DSACK\nstatic embed_u32 planted(void)\n{\n    return 1u;\n}\n#endif\n"
                                     "embed_u32 idemip_planted(void);\nembed_u32 idemip_planted(void)\n{\n    return planted();\n}\n"),
             r"IDEMIP_ENABLE_TCP_DSACK off: src/tcp/tcp\.c"),
            ("a file with no switch around its content, which CMake leaves out",
             once("src/ip/sixrd.c", "#if IDEMIP_RUNS_SIXRD\n", "#if 1\n"), r"IDEMIP_ENABLE_SIXRD off: src/ip/sixrd\.c"),
        ]),
    }


def tables(tree):
    """Each table of the known answers."""
    out = []
    for name in ("test/unit/crypto/test_crypto_kat/kat_data.inc", "test/unit/crypto/test_rsa_kat/rsa_kat_data.inc"):
        if not os.path.isfile(os.path.join(tree.root, name)):
            continue  # the copy of MMgr has no table, and main refuses a job with no defect
        out += [(name, table) for table in re.findall(r"^static const \w+ (\w+)\[\] = \{$", tree.read(name), re.M)]
    return out


def wrong_answers(name, table):
    """The verdict of each row the other way round, or for a table with no verdict, one digit of the last value of a row."""
    def plant(tree):
        text = tree.read(name)
        first = text.index(" %s[] = {\n" % table)
        last = text.index("\n};\n", first)
        rows = text[first:last]
        new, count = re.subn(r", ([01])\},(?=\n|$)", lambda one: ", %d}," % (one.group(1) == "0"), rows)
        if count == 0:
            new = re.sub(r'"([0-9a-f])([0-9a-f]*)"\},(?=\n|$)', lambda one: '"%x%s"},' % (int(one.group(1), 16) ^ 1, one.group(2)), rows, count=1)
        assert new != rows, table
        return name, text[:first] + new + text[last:]
    return plant


OBJECTS = "tools/dev_env/objects.py"
REGRESS = "tools/dev_env/regress.py"
DEFECTS = "tools/dev_env/regress.txt"
FROM_NO_ADDRESS = "an ICMPv4 message from no address gets an answer"
NO_ADDRESS = "-    if (io->dst == 0u)\n+    if (EMBED_FALSE)\n"
# The tools whose functions go empty in turn: the command on a build, and the functions that no defect here can show.
EMPTIED = {
    "objects": (OBJECTS, lambda tree: [sys.executable, OBJECTS, tree.build], ()),
    # The search names cases and judges nothing, and test/tools_test.py has the functions that read the register.
    "regress": (REGRESS, lambda tree: [sys.executable, REGRESS, "measure", tree.build, "--only", FROM_NO_ADDRESS],
                ("whole", "finders", "parts", "planted", "suites", "faults")),
}


def functions_of(tree, name):
    return [one.name for one in ast.parse(tree.read(name)).body if isinstance(one, ast.FunctionDef) and one.name != "main"]


def emptied(tree, name, function):
    source = tree.read(name)
    lines = source.split("\n")
    for node in ast.parse(source).body:
        if isinstance(node, ast.FunctionDef) and node.name == function:
            return "\n".join(lines[:node.body[0].lineno - 1] + ["    return None"] + lines[node.body[-1].end_lineno:])
    raise KeyError(function)


def with_empty(tree, tool, function, says):
    """Whether a tool with one empty function still fails and says what it must. With no @p says, whether it passes."""
    name, command, _ = EMPTIED[tool]
    whole = tree.read(name)
    try:
        tree.write(name, emptied(tree, name, function))
        code, said = tree.run(command(tree))
    finally:
        tree.write(name, whole)
    return code == 0 if says is None else code != 0 and re.search(says, said) is not None


def seeds(tree, corpus):
    folder = os.path.join(tree.root, "build", corpus)
    names = sorted(os.listdir(folder)) if os.path.isdir(folder) else []
    # A name with an m is a changed copy of a seed. The seeds are enough here, because each parser has one.
    names = [name for name in names if name.endswith(".bin") and not name.startswith("m")]
    return ["build/%s/%s" % (corpus, name) for name in (names if corpus == "message_corpus" else names[:40])]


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
    if not defects:
        parser.error("%s has no defect to put into this tree" % args.job)
    # The runner of the suite can differ from the committed one in a copy, so that job starts with its defect.
    code, said = tree.run(*steps) if args.job not in ("coverage", "conditions", "marks", "runners") else (0, "")
    if code != 0:
        print("%s: it fails with no defect:\n%s" % (args.job, "\n".join(said.splitlines()[-20:])))
        return 1
    bad = 0
    # A function of the tool that goes empty must show: on the clean library, or as a defect that it does not find.
    name, _, skipped = EMPTIED.get(args.job, (None, None, ()))
    parts = [one for one in functions_of(tree, name) if one not in skipped] if name else []
    unseen = {one for one in parts if with_empty(tree, args.job, one, None)}
    for text, plant, says in defects:
        name, planted = plant(tree)
        before = tree.read(name)
        runner = os.path.join(os.path.dirname(name), "unity_runner.c")
        kept = tree.read(runner) if name == CASES else None
        try:
            tree.write(name, planted)
            code, said = tree.run(*steps)
            unseen = {one for one in unseen if with_empty(tree, args.job, one, says)}
        finally:
            tree.write(name, before)
            if kept is not None:
                tree.write(runner, kept)
        found = code == says if isinstance(says, int) else code != 0 and re.search(says, said, re.M) is not None
        bad += not found
        print("%-10s %s: %s" % (args.job, text, "it stops" if found else "IT DOES NOT SAY SO"))
        if not found:
            print("    exit %d\n    %s" % (code, "\n    ".join(said.splitlines()[-12:])))
    for one in sorted(unseen):
        print("%s: %s is empty, and each defect still shows" % (EMPTIED[args.job][0], one))
    return 1 if bad or unseen else 0


if __name__ == "__main__":
    sys.exit(main())
