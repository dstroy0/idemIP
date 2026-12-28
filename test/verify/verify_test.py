#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The cases of test/verify/verify.py that need no compiler. test/build_proof.py verify has the ones with a planted defect.

    python test/verify/verify_test.py
"""
import collections
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import verify  # noqa: E402  the folder goes on the path first


class Behavior(unittest.TestCase):
    TEXT = ["input a/b/one.bin", "step 00000001", "frame ab", "input a/b/two.bin", "step 00000000", "frame cd"]

    def test_the_same_text_has_no_difference(self):
        self.assertIsNone(verify.first_difference(self.TEXT, list(self.TEXT)))

    def test_a_difference_names_its_input_and_its_step(self):
        other = self.TEXT[:5] + ["frame ce"]
        self.assertEqual(verify.first_difference(self.TEXT, other), ("two.bin", "step 00000000", "frame cd", "frame ce"))

    def test_the_emulator_of_a_build(self):
        self.assertEqual(verify.emulator_of("A:STRING=1\nCMAKE_CROSSCOMPILING_EMULATOR:UNINITIALIZED=qemu-ppc-static\n"), ["qemu-ppc-static"])
        self.assertEqual(verify.emulator_of("CMAKE_CROSSCOMPILING_EMULATOR:STRING=qemu-arm;-L;/usr/arm\n"), ["qemu-arm", "-L", "/usr/arm"])
        self.assertEqual(verify.emulator_of("CMAKE_CROSSCOMPILING_EMULATOR:STRING=\nB:STRING=2\n"), [])

    def test_a_text_that_ends_early_or_late_differs(self):
        self.assertEqual(verify.first_difference(self.TEXT, self.TEXT[:-1])[2:], ("frame cd", ""))
        self.assertEqual(verify.first_difference(self.TEXT, self.TEXT + ["frame ef"])[2:], ("", "frame ef"))
        self.assertIsNotNone(verify.first_difference(self.TEXT, ["exit: the build has no fuzz_replay"]))


class Instructions(unittest.TestCase):
    def test_an_address_goes_and_a_constant_stays(self):
        self.assertEqual(verify.without_places("\tjmp\t0x1f0 <frame_check+0x20>"), "jmp #")
        self.assertEqual(verify.without_places("\tleaq\t0x1234(%rip), %rax  # 0x5000 <table>"), "leaq #(%rip), %rax")
        self.assertNotEqual(verify.without_places("\tmovl\t$0x40, %eax"), verify.without_places("\tmovl\t$0x41, %eax"))
        self.assertNotEqual(verify.without_places("\tmovl\t0x8(%rdi), %eax"), verify.without_places("\tmovl\t0xc(%rdi), %eax"))

    def test_alignment_is_no_instruction(self):
        for one in ("nop", "nopw %cs:(%rax,%rax)", "nopl (%rax)", "int3", "xchgw %ax, %ax", "data16 nopw %cs:(%rax,%rax)"):
            self.assertTrue(verify.is_filler(one), one)
        for one in ("retq", "notl %eax", "xchgw %ax, %dx", "int $0x80"):
            self.assertFalse(verify.is_filler(one), one)

    def test_a_copy_of_a_function_has_its_name(self):
        for one in ("frame_check.constprop.0", "frame_check.isra.0", "frame_check.part.1.cold", "frame_check.llvm.1234", "frame_check"):
            self.assertEqual(verify.plain_name(one), "frame_check")


class Clauses(unittest.TestCase):
    """main calls check, and check calls small. The third function is in no build."""

    CALLS = {"small": {"check"}, "check": {"main"}, "gone": {"main"}}
    DEFINED = {"main", "check", "small"}

    def state(self, functions, *names):
        return verify.state_of(names, "gcc", functions, {"": (self.DEFINED, self.CALLS)})

    def test_a_function_with_instructions(self):
        self.assertEqual(self.state({"small": [("small", "retq")] * 3}, "small"), "3")

    def test_a_folded_function_goes_to_the_nearest_caller_with_instructions(self):
        self.assertEqual(self.state({"check": [("check", "retq")], "main": [("main", "retq")]}, "small"), "in check")
        self.assertEqual(self.state({"main": [("main", "retq")]}, "small"), "in main")

    def test_a_function_that_the_configuration_does_not_have(self):
        self.assertEqual(self.state({"main": [("main", "retq")]}, "gone"), "")

    def test_a_function_whose_callers_have_nothing(self):
        self.assertEqual(self.state({}, "small"), "")

    def test_callers_in_a_circle_end(self):
        self.assertEqual(verify.holders("a", {}, {"a": {"b"}, "b": {"a"}}), [])

    def test_a_clause_passes_with_one_whole_group(self):
        front = {"": (set(), {}), "-older": (set(), {})}
        some = {"small": [("small", "retq")]}
        clauses = [("RFC1-2-MUST-1", "text", ["small"])]
        self.assertEqual(verify.clause_problems(clauses, {"gcc": {}, "clang": {}, "gcc-older": some}, front), [])
        self.assertEqual(verify.clause_problems(clauses, {"gcc": some, "clang": {}, "gcc-older": {}}, front),
                         ["RFC1-2-MUST-1: small has no code in clang gcc-older"])


class FrontEnd(unittest.TestCase):
    TEXT = """define dso_local i32 @main() #0 {
  %1 = call i32 @check(i32 1)
}

define internal i32 @check(i32 %0) #0 {
  ret i32 %0
}

declare i32 @outside(i32)
"""

    def test_what_a_module_defines_and_who_calls_it(self):
        defined, users = verify.front_end(self.TEXT)
        self.assertEqual(defined, {"main", "check"})
        self.assertEqual(users["check"], {"main"})
        self.assertEqual(users["main"], set())

    def test_the_ir_of_one_function(self):
        self.assertIn("ret i32 %0", verify.ir_function(self.TEXT, "check"))
        self.assertEqual(verify.ir_function(self.TEXT, "outside"), "")


class Lines(unittest.TestCase):
    def test_each_line_of_the_source_has_its_function(self):
        by_line = verify.functions_by_line()
        names = collections.Counter(by_line.values())
        self.assertGreater(len(names), 1000)
        self.assertGreater(names["idemip_ip4_verify"], 3)


if __name__ == "__main__":
    unittest.main()
