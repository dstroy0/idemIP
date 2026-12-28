#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The cases of tools/dev_env/coupling.py: which values are places, and what the comparison with the register says."""
import contextlib
import io
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "tools", "dev_env"))
import coupling  # noqa: E402

OTHER = """typedef struct
{
    embed_u32 now_ms;
    const embed_u8 *addr;
} OtherArgs;
typedef struct
{
    OtherArgs args;
    embed_u32 left;
    embed_u8 mac[6];
} OtherIo;
#define IDEMIP_OTHER_IO(w) ((OtherIo *)(void *)((w) + 0u))
"""
OWN = "typedef struct\n{\n    embed_u32 count;\n} UnitIo;\n#define IDEMIP_UNIT_IO(w) ((UnitIo *)(void *)((w) + 0u))\n"


def found(body, head="static void go(embed_u8 *work)"):
    files = {"src/a/other.h": OTHER, "src/b/unit.h": OWN, "src/b/unit.c": "\n%s\n{\n%s}\n" % (head, body)}
    return [(one.kind, one.text) for one in coupling.places(files)]


class Places(unittest.TestCase):
    def test_a_literal_gives_each_member(self):
        self.assertEqual(found("    take((OtherArgs){.now_ms = now(1u, 2u), .addr = work});\n"), [("gives", "now(1u, 2u)"), ("gives", "work")])

    def test_a_member_of_a_member_in_a_literal(self):
        self.assertEqual(found("    take((OtherIo){.args = {.now_ms = 3u}, .left = 4u});\n"), [("gives", "3u"), ("gives", "4u")])

    def test_a_member_behind_a_choice_of_the_preprocessor(self):
        self.assertEqual(found("    take((OtherArgs){.now_ms = 1u,\n#if IDEMIP_X\n                      .addr = work,\n#endif\n    });\n"),
                         [("gives", "1u"), ("gives", "work")])

    def test_a_pointer_to_the_block_of_another_unit(self):
        self.assertEqual(found("    OtherIo *const io = IDEMIP_OTHER_IO(work);\n    io->args.now_ms = 5u;\n    use(io->left);\n"),
                         [("gives", "5u"), ("reads", "io->left")])

    def test_a_value_of_a_type_of_another_unit(self):
        self.assertEqual(found("    const OtherIo got = other(work);\n    use(got.left);\n"), [("reads", "got.left")])

    def test_a_block_with_no_name(self):
        self.assertEqual(found("    IDEMIP_OTHER_IO(at(work))->left = 1u;\n    use(IDEMIP_OTHER_IO(work)->left);\n"),
                         [("gives", "1u"), ("reads", "IDEMIP_OTHER_IO(work)->left")])

    def test_a_parameter(self):
        self.assertEqual(found("    use(args->now_ms);\n", "static void go(const OtherArgs *args)"), [("reads", "args->now_ms")])

    def test_the_block_of_the_unit_itself_is_no_place(self):
        self.assertEqual(found("    UnitIo *const io = IDEMIP_UNIT_IO(work);\n    io->count = 1u;\n    use(io->count);\n"), [])

    def test_what_reads_no_value_is_no_place(self):
        self.assertEqual(found("    OtherIo *const io = IDEMIP_OTHER_IO(work);\n    use(EMBED_SIZEOF(io->mac), &io->left);\n    io->left++;\n"
                               "    io->left += 2u;\n"), [])

    def test_a_table_of_the_unit_is_no_place(self):
        self.assertEqual(found("    static const OtherArgs fixed = (OtherArgs){.now_ms = 1u};\n"), [])

    def test_a_literal_is_the_places_of_its_members(self):
        self.assertEqual(found("    OtherIo *const io = IDEMIP_OTHER_IO(work);\n    io->args = (OtherArgs){.now_ms = 1u};\n"), [("gives", "1u")])

    def test_a_value_that_goes_from_one_unit_to_another_one(self):
        # Two places can have one expression. Their order is always the same, because two copies of the tree have one numbering.
        for _ in range(20):
            self.assertEqual(found("    IDEMIP_OTHER_IO(work)->left = got->left;\n", "static void go(embed_u8 *work, const OtherIo *got)"),
                             [("gives", "got->left"), ("reads", "got->left")])

    def test_the_same_text_two_times_is_two_places(self):
        files = {"src/a/other.h": OTHER, "src/b/unit.c": "\nstatic void go(const OtherIo *io)\n{\n    use(io->left, io->left);\n}\n"}
        self.assertEqual([one.ordinal for one in coupling.places(files)], [1, 2])


class Plant(unittest.TestCase):
    def test_each_place_gets_its_number_and_the_rest_stays(self):
        with tempfile.TemporaryDirectory() as folder:
            for name, text in (("other.h", OTHER), ("unit.c", "\nstatic void go(const OtherIo *io)\n{\n    use(io->left); // io->left\n}\n")):
                os.makedirs(os.path.join(folder, "src"), exist_ok=True)
                with open(os.path.join(folder, "src", name), "w", encoding="utf-8", newline="\n") as handle:
                    handle.write(text)
            before, coupling.ROOT = coupling.ROOT, folder
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(coupling.plant(), 0)
                    self.assertEqual(coupling.plant(), 1)
            finally:
                coupling.ROOT = before
            with open(os.path.join(folder, "src", "unit.c"), encoding="utf-8") as handle:
                self.assertEqual(handle.read(), coupling.HOOK + "\nstatic void go(const OtherIo *io)\n{\n    use(COUPLING(0u, io->left)); // io->left\n}\n")


class Runs(unittest.TestCase):
    def shows(self, *codes):
        suite, left = object.__new__(coupling.Suite), list(codes)
        suite.seconds, suite.values, suite.run = 0.0, 5, lambda more, limit: left.pop(0)
        return suite.shows(1)

    def test_a_case_that_fails_shows_the_fault(self):
        self.assertTrue(self.shows(0, 0, 1))
        self.assertTrue(self.shows(-11, 0, 0))

    def test_a_run_that_reaches_its_limit_shows_nothing(self):
        self.assertFalse(self.shows(None, None, None))
        self.assertFalse(self.shows(0, None, 0))
        self.assertFalse(self.shows(97, 0, 97))
        self.assertTrue(self.shows(None, 1, 0))


class Register(unittest.TestCase):
    ORDER = [["src/unit.c", "go", "reads", "1", "io->a | io->b", "7"], ["src/unit.c", "go", "gives", "1", "now", "9"]]
    FIRST = "src/unit.c | go | reads | 1 | io->a | io->b"

    def said(self, shown, entered, text):
        return coupling.compare(self.ORDER, shown, entered, coupling.read_register(text))

    def test_each_value_is_shown(self):
        self.assertEqual(self.said({0, 1}, {0, 1}, "# a comment\n"), [])

    def test_a_value_that_no_suite_shows(self):
        self.assertEqual(self.said({1}, {0, 1}, ""), ["src/unit.c:7 go: it reads io->a | io->b: no suite shows a fault of the value"])

    def test_a_value_that_no_suite_takes(self):
        self.assertIn("no suite takes the value there", self.said({1}, {1}, "")[0])

    def test_a_line_with_a_reason(self):
        self.assertEqual(self.said({1}, {0, 1}, self.FIRST + " | the call behind it writes the value again\n"), [])

    def test_a_line_with_no_reason(self):
        for text in ("", "open"):
            self.assertIn("the register has no reason", self.said({1}, {0, 1}, self.FIRST + " | " + text + "\n")[0])

    def test_a_line_for_a_value_that_a_suite_shows(self):
        self.assertIn("a suite shows it, and the register has it", self.said({0, 1}, {0, 1}, self.FIRST + " | a reason\n")[0])

    def test_a_line_for_no_value(self):
        self.assertEqual(self.said({0, 1}, {0, 1}, "src/gone.c | go | reads | 1 | x | open\n"),
                         ["src/gone.c | go | reads | 1 | x: src/ has no such value"])


if __name__ == "__main__":
    unittest.main()
