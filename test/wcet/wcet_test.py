#!/usr/bin/env python3
# idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The cases of the tools behind docs/wcet.md: the parser, the formulas, the counters and the comparison of the times."""
import contextlib
import io
import os
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(ROOT, "tools", "dev_env"), HERE]

import run  # noqa: E402
import wcet  # noqa: E402
import wcet_code  # noqa: E402
import wcet_count  # noqa: E402
import wrap  # noqa: E402

HEADER = """
#define IDEMIP_ROWS 6u
#define IDEMIP_WIDE ((EMBED_WORD_BITS == 16) ? 2u : 5u)
#define IDEMIP_TWICE(x) ((x) * 2u)
EMBED_TABLE_STORAGE UnitNs Unit EMBED_UNUSED = {.go = idemip_unit_go, .leaf = idemip_unit_leaf};
"""
SOURCE = """
static embed_u32 inner(embed_u32 n)
{
    embed_u32 sum = 0u;
    for (embed_u32 i = 0u; i < IDEMIP_WIDE; i++)
    {
        sum += i; // for (;;) in a comment is no loop
    }
    return sum;
}
void idemip_unit_leaf(embed_u8 *work)
{
    (void)inner(1u);
}
void idemip_unit_go(embed_u8 *work)
{
    for (embed_u8 row = 0u; row < (embed_u8)IDEMIP_ROWS; row++)
    {
        while (work[row] != 0u)
        {
            (void)inner(row);
        }
    }
    Unit.leaf(work);
    drv->send(work);
}
"""


class Tree(unittest.TestCase):
    """A tree with one unit, and the register that the case gives."""

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = self.folder.name
        os.makedirs(os.path.join(self.root, "src"))
        os.makedirs(os.path.join(self.root, "tools", "dev_env"))
        self.put("src/unit.h", HEADER)
        self.put("src/unit.c", SOURCE)

    def put(self, name, text):
        with open(os.path.join(self.root, name), "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)

    def costs(self, line):
        self.put(wcet.REGISTER, "[src/unit.c]\n%s\n" % line)
        code = wcet_code.Code(self.root)
        tops, bad = wcet.ceilings(code, self.root)
        self.assertEqual(bad, [])
        return wcet.Costs(code, tops)


class Heads(unittest.TestCase):
    def ceiling(self, head, body="{ }"):
        return wcet_code.head_ceiling("for", head, body)

    def test_a_counter_below_a_constant(self):
        self.assertEqual(self.ceiling("embed_u8 i = 0u; i < (embed_u8)IDEMIP_ROWS; i++"), "IDEMIP_ROWS")
        self.assertEqual(self.ceiling("embed_u8 i = 0u; i < IDEMIP_ROWS && open; i++"), "IDEMIP_ROWS")
        self.assertEqual(self.ceiling("embed_u8 i = 1u; i <= 4u; i++"), "4 + 1")

    def test_what_gives_no_ceiling(self):
        for head in ("embed_u8 i = 0u; i < count; i++", "embed_u8 i = first; i < IDEMIP_ROWS; i++", "embed_u8 i = 0u; i != IDEMIP_X_NONE; i++",
                     "embed_u8 i = 0u; i < IDEMIP_X_NONE; i++", "embed_u8 i = 0u; i < IDEMIP_ROWS || open; i++", ";;",
                     "embed_u8 i = 0u; i < IDEMIP_ROWS; i += step", "embed_u8 i = 0u; IDEMIP_ROWS > i; i++"):
            self.assertEqual(self.ceiling(head), "", head)

    def test_a_body_that_changes_its_counter(self):
        for body in ("{ i--; }", "{ i = 0u; }", "{ i -= 2u; }", "{ take(&i); }", "{ --i; }"):
            self.assertEqual(self.ceiling("embed_u8 i = 0u; i < 4u; i++", body), "", body)
        self.assertEqual(self.ceiling("embed_u8 i = 0u; i < 4u; i++", "{ if (i == 2u) { row[i] = 1u; } }"), "4")


class Parsed(Tree):
    def test_the_loops_the_calls_and_the_pointers(self):
        code = wcet_code.Code(self.root)
        self.assertEqual([one.head[:5] for one in code.all_loops()], ["for e", "for e", "while"])
        go = code.functions[("src/unit.c", "idemip_unit_go")][0]
        self.assertEqual([key[1] for _, key in code.calls(go)], ["inner", "idemip_unit_leaf"])
        self.assertEqual([name for _, name in code.pointers(go)], ["send"])

    def test_a_do_loop_and_the_arm_of_an_accelerator(self):
        self.put("src/unit.c", "void idemip_unit_go(embed_u8 *work)\n{\n    do\n    {\n        work++;\n    } while (*work != 0u);\n}\n"
                               "#if IDEMIP_SHA_ENGINE\nstatic void other(void)\n{\n    while (1)\n    {\n    }\n}\n#endif\n"
                               "void idemip_unit_leaf(embed_u8 *work)\n{\n}\n")
        heads = [one.head for one in wcet_code.Code(self.root).all_loops()]
        self.assertEqual(heads, ["do *work != 0u"])

    def test_a_loop_with_no_brace_is_an_error(self):
        self.put("src/unit.c", "void idemip_unit_go(embed_u8 *work)\n{\n    while (*work) work++;\n    {\n    }\n}\n")
        with self.assertRaises(ValueError):
            wcet_code.Code(self.root)


class Formulas(Tree):
    LINE = "idemip_unit_go | while work[row] != 0u | %s"

    def go(self, line):
        costs = self.costs(self.LINE % line)
        return costs, costs.of(("src/unit.c", "idemip_unit_go"))

    def test_a_loop_in_a_loop(self):
        # 6 rows, 6 * 3 turns of the while, 6 * 3 * 5 turns of inner, and 5 turns of the leaf.
        costs, cost = self.go("constant | 3 | why")
        self.assertEqual(cost.turns, 6 + 18 + 90 + 5)
        self.assertEqual(wcet.formula_text(costs, cost), "3 * IDEMIP_ROWS * IDEMIP_WIDE + 4 * IDEMIP_ROWS + IDEMIP_WIDE")
        self.assertEqual(cost.path, ("idemip_unit_go", "inner"))
        self.assertEqual(cost.outside, {"idemip_unit_go"})
        self.assertEqual(set(cost.ceilings), {("define", "IDEMIP_ROWS"), ("define", "IDEMIP_WIDE"), ("constant", "3")})

    def test_a_ceiling_over_the_whole_call(self):
        self.assertEqual(self.go("packet | all n / 2 : work[0] | why")[1].turns, 6 + 750 + 750 * 5 + 5)

    def test_a_loop_of_arms_makes_its_calls_one_time(self):
        self.assertEqual(self.go("constant | once 3 | why")[1].turns, 6 + 18 + 6 * 5 + 5)

    def test_the_value_of_a_macro_with_an_argument(self):
        self.assertEqual(self.go("define | IDEMIP_TWICE(IDEMIP_ROWS) - 1")[1].turns, 6 + 66 + 330 + 5)

    def test_a_call_that_gives_its_octets(self):
        self.put("src/unit.c", "void idemip_bytes_eq(const embed_u8 *a, const embed_u8 *b, embed_word n)\n{\n    while (n != 0u)\n    {\n        n--;\n    }\n}\n"
                               "void idemip_unit_go(embed_u8 *work)\n{\n    idemip_bytes_eq(work, take(work, 1u), IDEMIP_ROWS);\n}\n"
                               "void idemip_unit_leaf(embed_u8 *work)\n{\n    idemip_bytes_eq(work, work, work[0]);\n}\n")
        costs = self.costs("idemip_bytes_eq | while n != 0u | caller | n : n | why")
        cost = costs.of(("src/unit.c", "idemip_unit_go"))
        self.assertEqual((cost.turns, list(cost.ceilings)), (6, [("define", "IDEMIP_ROWS")]))
        self.assertEqual(costs.of(("src/unit.c", "idemip_unit_leaf")).turns, wcet.OCTETS)

    def test_a_function_that_goes_to_a_macro_by_its_name(self):
        self.put("src/unit.c", SOURCE.replace("(void)inner(1u);", "EMBED_CALL(inner, Cfg, .n = 1u);"))
        self.assertEqual(self.go("constant | 3 | why")[1].turns, 6 + 18 + 90 + 5)

    def test_the_largest_terms_alone(self):
        costs, cost = self.go("constant | 3 | why")
        self.assertEqual(wcet.formula_text(costs, cost, 1), "3 * IDEMIP_ROWS * IDEMIP_WIDE + 2 terms")


class Times(Tree):
    def folder_of(self, rows):
        folder = os.path.join(self.root, "times")
        os.makedirs(os.path.join(folder, "out"), exist_ok=True)
        with open(os.path.join(folder, "names.txt"), "w", encoding="utf-8") as handle:
            handle.write("idemip_unit_go\nidemip_unit_leaf\n")
        for name, some in rows.items():
            with open(os.path.join(folder, "out", name + ".rows"), "wb") as handle:
                for entry, ns, case in some:
                    handle.write(struct.pack("III116s", entry, 1, ns, case))
        return folder

    def test_the_worst_time_over_the_programs(self):
        found = wcet.times_of(self.folder_of({"test_a": [(0, 40, b"one")], "test_b": [(0, 90, b"two"), (1, 7, b"")]}))
        self.assertEqual(found, {"idemip_unit_go": (90, "test_b.two"), "idemip_unit_leaf": (7, "test_b")})

    def test_a_call_from_another_unit(self):
        found = wcet.times_of(self.folder_of({"test_a": [(0, 40, b"one")], "test_a@nested": [(0, 90, b"two")]}))
        self.assertEqual(found, {"idemip_unit_go": (90, "test_a.two (inside)")})

    def program(self, code):
        """A program that writes its rows as a suite does. @p code gives the first word of the rows."""
        self.put("program.py", "import os, struct\nname = os.environ['IDEMIP_WCET_OUT'] + '.rows'\n%s\n"
                               "open(name, 'wb').write(struct.pack('III116s', word, 1, 5, b'one'))\n" % code)
        folder = os.path.join(self.root, "out")
        os.makedirs(folder, exist_ok=True)
        return run.one(("test_a", [sys.executable, os.path.join(self.root, "program.py")]), 2, "IDEMIP_WCET_OUT", folder, "")

    def test_a_program_whose_calls_differ(self):
        self.assertEqual(self.program("word = 0"), "")
        self.assertIn("its calls differ", self.program("word = 0xFFFFFFFF"))
        self.assertIn("exit 3", self.program("raise SystemExit(3)"))

    def against(self, have, ns):
        rows = [{"entry": "Unit.go", "function": "idemip_unit_go"}]
        found = {"idemip_unit_go": (ns, "test_a.one")} if ns is not None else {"other": (1, "x")}
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = wcet.against(rows, {"Unit.go": {"worst_ns": have}}, found, 10)
        return code, out.getvalue()

    def test_a_time_out_of_its_factor(self):
        self.assertEqual(self.against("5000", 49000)[0], 0)
        self.assertIn("Unit.go took 51000 ns", self.against("5000", 51000)[1])
        # A short call has more of the clock in it, so the table counts it as a microsecond.
        self.assertEqual(self.against("40", 9000)[0], 0)
        self.assertEqual(self.against("40", 11000)[0], 1)

    def test_an_entry_that_lost_its_time(self):
        self.assertIn("no program calls it", self.against("5000", None)[1])
        self.assertIn("has no time in", self.against("-", 10)[1])


class Counters(Tree):
    def test_the_counters_of_a_copy(self):
        self.put(wcet.REGISTER, "[src/unit.c]\nidemip_unit_go | while work[row] != 0u | packet | all n / 2 : work[0] | why\n")
        code = wcet_code.Code(self.root)
        tops, _ = wcet.ceilings(code, self.root)
        before, wcet.ROOT = wcet.ROOT, self.root
        self.addCleanup(setattr, wcet, "ROOT", before)
        texts, order = wcet_count.planted(code, tops)
        text = texts["src/unit.c"]
        self.assertEqual(len(order), 3)
        self.assertTrue(text.startswith('#include "test/wcet/wcet_turns.h"\n'))
        self.assertEqual(text.count("wcet_turn("), 3)
        self.assertEqual(text.count("{"), text.count("}"))
        # The count of an `all` loop starts with the function, and its ceiling with the loop.
        head = text[text.index("void idemip_unit_go"):]
        self.assertLess(head.index("embed_u64 wcet_turns_2 = 0u;"), head.index("for (embed_u8 row"))
        self.assertLess(head.index("for (embed_u8 row"), head.index("const embed_u64 wcet_n_2 = (embed_u64)(work[0]);"))

    def read(self, *files):
        os.makedirs(os.path.join(self.root, "build"), exist_ok=True)
        self.put("build/wcet_loops.tsv", "src/unit.c\tinner\t5\tfor x\tdefine\tIDEMIP_WIDE\nsrc/unit.c\tgo\t9\twhile y\tpacket\tn\n")
        folders = []
        for number, text in enumerate(files):
            folders.append(os.path.join(self.root, "turns%d" % number))
            os.makedirs(folders[-1], exist_ok=True)
            if text is not None:
                self.put("turns%d/test_a.turns" % number, text)
        before, wcet.ROOT = wcet.ROOT, self.root
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                code = wcet_count.read(folders)
        finally:
            wcet.ROOT = before
        return code, out.getvalue()

    def test_a_loop_over_its_ceiling(self):
        code, said = self.read("0 6 5\n1 2 2\n")
        self.assertEqual(code, 1)
        self.assertIn("src/unit.c:5 inner: 6 turns in test_a.turns, and the ceiling is 5", said)

    def test_a_loop_that_no_program_enters(self):
        self.assertIn("src/unit.c:9 go: no program enters the loop", self.read("0 5 5\n")[1])
        self.assertEqual(self.read("0 5 5\n", "1 2 2\n")[0], 0)

    def test_no_program_at_all(self):
        self.assertEqual(self.read(None)[0], 1)


class Programs(unittest.TestCase):
    def test_the_programs_are_the_ones_of_the_build(self):
        listing = '{"tests": [{"name": "test_b", "command": ["/b/test_b"]}, {"name": "test_a", "command": ["/b/test_a"]}, ' \
                  '{"name": "test_aes_engine", "command": ["/b/x"]}, {"name": "fuzz_corpus", "command": ["cmake"]}, {"name": "test_c"}]}'
        self.assertEqual(run.suites_of(listing), [("test_a", ["/b/test_a"]), ("test_b", ["/b/test_b"])])


class Stubs(unittest.TestCase):
    def test_the_entries_of_a_listing(self):
        listing = "checksum.o:\n0000 T idemip_cksum\n0010 t cksum_accum\n0020 D idemip_table\n     U mmgr_memor_cpy\n0030 T other\n"
        self.assertEqual(wrap.entries(listing), ["idemip_cksum"])

    def test_the_entries_of_a_unit(self):
        with tempfile.TemporaryDirectory() as folder:
            with open(os.path.join(folder, "unit.h"), "w", encoding="utf-8") as handle:
                handle.write("void idemip_unit_go(embed_u8 *work);\nuint16_t idemip_read(const embed_u8 *h);\nvoid idemip_set(embed_u8 *h, embed_u16 a);\n")
            self.assertEqual(wrap.units(folder), {"idemip_unit_go"})


if __name__ == "__main__":
    unittest.main()
