#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The cases of test/verify/verify.py that need no compiler. test/build_proof.py verify has the ones with a planted defect.

    python test/verify/verify_test.py
"""
import collections
import contextlib
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import units  # noqa: E402  the folder goes on the path first
import verify  # noqa: E402

ROOT = verify.ROOT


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


class Units(unittest.TestCase):
    """Two units of one folder, and one of a folder in a folder."""

    PATHS = {"tcp_in": "src/tcp/tcp_in.c", "tcp_out": "src/tcp/tcp_out.c", "lms": "src/crypto/pqc/lms.c", "sha256": "src/sha256.c"}

    def written(self, listings, sources=None, with_ghidra=False, named=True):
        """(what is wrong, the text of each file) of the unit tcp_in."""
        with tempfile.TemporaryDirectory() as out, contextlib.redirect_stdout(io.StringIO()):
            wrong = units.write(out, ["tcp_in"], self.PATHS, listings, sources or {}, with_ghidra, named)
            folder, texts = os.path.join(out, "units", "tcp_in"), {}
            for name in os.listdir(folder):
                if os.path.isfile(os.path.join(folder, name)):
                    with open(os.path.join(folder, name), encoding="utf-8") as handle:
                        texts[name] = handle.read()
        return wrong, texts

    def test_the_tree_has_each_unit_one_time(self):
        found = units.units_of()
        self.assertGreater(len(found), 100)
        self.assertEqual(found["tcp_out"], "src/tcp/tcp_out.c")

    def test_two_units_with_one_name_stop_the_run(self):
        with tempfile.TemporaryDirectory() as root:
            for folder in ("a", "b"):
                os.makedirs(os.path.join(root, "src", folder))
                with open(os.path.join(root, "src", folder, "one.c"), "w", encoding="utf-8"):
                    pass
            self.assertRaises(SystemExit, units.units_of, root)

    def test_a_name_and_a_tag_choose(self):
        self.assertEqual(units.chosen(["sha256"], ["tcp"], self.PATHS), ["sha256", "tcp_in", "tcp_out"])
        self.assertEqual(units.chosen(None, ["crypto"], self.PATHS), ["lms"])
        self.assertEqual(units.chosen(None, ["pqc"], self.PATHS), ["lms"])
        self.assertEqual(units.chosen(None, None, self.PATHS), sorted(self.PATHS))

    def test_a_name_that_is_no_unit_stops_the_run(self):
        self.assertRaises(SystemExit, units.chosen, ["tcp"], None, self.PATHS)
        self.assertRaises(SystemExit, units.chosen, None, ["tcp_in"], self.PATHS)

    def test_the_functions_of_an_image_go_to_their_units(self):
        owners = units.owners_of({"src/tcp/tcp_in.c": {"take": [], "same": []}, "src/tcp/tcp_out.c": {"send": [], "same": []}}, self.PATHS)
        found = units.of_image({"take": ["ret"], "send.constprop.0": ["nop", "ret"], "same": ["ret"], "other": ["ret"]}, owners, verify.plain_name)
        self.assertEqual({one: sorted(rows) for one, rows in found.items()}, {"tcp_in": ["same", "take"], "tcp_out": ["same", "send.constprop.0"]})

    def test_the_table_has_the_count_of_each_build(self):
        wrong, texts = self.written({"gcc": {"tcp_in": {"take": ["push", "ret"], "small": ["ret"]}}, "clang": {"tcp_in": {"take": ["ret"]}}})
        self.assertEqual(wrong, [])
        self.assertEqual(texts["functions.tsv"], "function\tgcc\tclang\nsmall\t1\t\ntake\t2\t1\n")
        self.assertEqual(texts["gcc.dis"], "small: 1 instructions\n    ret\n\ntake: 2 instructions\n    push\n    ret\n\n")

    def test_a_unit_with_no_machine_code_is_wrong(self):
        self.assertEqual(self.written({"gcc": {"tcp_in": {}}, "clang": {}})[0], ["tcp_in: no build has machine code of it"])

    def test_a_unit_that_no_build_compiles_is_wrong_for_a_person_who_names_it_alone(self):
        nothing = {"clang": {"tcp_in": {}}}
        self.assertEqual(self.written(nothing, None, False, False)[0], [])
        compiled = {"clang": {"src/tcp/tcp_in.c": (__file__, ["clang", "-o", "x"], ROOT)}}
        self.assertEqual(self.written(nothing, compiled, False, False)[0], ["tcp_in: no build has machine code of it"])

    def test_a_compiler_that_gives_no_gimple_is_wrong(self):
        sources = {"gcc": {"src/tcp/tcp_in.c": (__file__, [sys.executable, "-c", "pass", "-o", "x"], ROOT)}}
        wrong, _ = self.written({"gcc": {"tcp_in": {"take": ["ret"]}}}, sources)
        self.assertEqual(len(wrong), 1)
        self.assertIn("tcp_in in gcc: GCC gives no GIMPLE", wrong[0])

    def test_a_run_that_needs_ghidra_and_has_none_stops(self):
        with mock.patch.object(units, "headless", return_value=None):
            self.assertRaises(SystemExit, self.written, {"gcc": {"tcp_in": {"take": ["ret"]}}}, None, True)

    def test_an_object_that_ghidra_does_not_read_is_wrong(self):
        with tempfile.TemporaryDirectory() as out:
            wrong, counts = units.decompiled(sys.executable, __file__, os.path.join(out, "one"))
        self.assertIn("Ghidra gives no function", wrong)
        self.assertEqual(counts, {})

    def test_the_counts_of_ghidra(self):
        with tempfile.TemporaryDirectory() as out:
            path = os.path.join(out, "functions.tsv")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("function\tentry\tbytes\tinstructions\tcalls\ntake\t00100000\t9\t3\tsmall\n")
            self.assertEqual(units.counts_in(path), {"take": 3})

    def test_the_machine_of_an_object(self):
        with tempfile.TemporaryDirectory() as out:
            path = os.path.join(out, "one.o")
            for order, octets, want in ((1, b"\x3e\x00", 62), (2, b"\x00\x16", units.EM_S390)):
                with open(path, "wb") as handle:
                    handle.write(b"\x7fELF\x02" + bytes([order]) + bytes(12) + octets)
                self.assertEqual(units.machine_of(path), want)
        self.assertEqual(units.machine_of(__file__), 0)


if __name__ == "__main__":
    unittest.main()
