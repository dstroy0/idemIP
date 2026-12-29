#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The cases of the tools behind docs/wcet.md: the parser, the formulas, the counters and the comparison of the times."""
import contextlib
import io
import os
import re
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(ROOT, "tools", "dev_env"), HERE]

import run  # noqa: E402
import wcet  # noqa: E402
import wcet_arms  # noqa: E402
import wcet_code  # noqa: E402
import wcet_count  # noqa: E402
import wcet_length  # noqa: E402
import wcet_spans  # noqa: E402
import wrap  # noqa: E402

HEADER = """
#define IDEMIP_ROWS 6u
#define IDEMIP_MESSAGE_BYTES 1600u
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
        os.makedirs(os.path.dirname(os.path.join(self.root, name)), exist_ok=True)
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
        # The length is no parameter, so it is of one message.
        self.assertEqual(self.go("packet | all n / 2 : work[0] | why")[1].turns, 6 + 800 + 800 * 5 + 5)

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
        self.assertEqual(costs.of(("src/unit.c", "idemip_unit_leaf")).turns, 1600)

    def test_a_function_that_goes_to_a_macro_by_its_name(self):
        self.put("src/unit.c", SOURCE.replace("(void)inner(1u);", "EMBED_CALL(inner, Cfg, .n = 1u);"))
        self.assertEqual(self.go("constant | 3 | why")[1].turns, 6 + 18 + 90 + 5)

    def test_the_largest_terms_alone(self):
        costs, cost = self.go("constant | 3 | why")
        self.assertEqual(wcet.formula_text(costs, cost, 1), "3 * IDEMIP_ROWS * IDEMIP_WIDE + 2 terms")


TAKE = "static void take(const Ctx *c)\n{\n    while (c->len != 0u)\n    {\n        step(c);\n    }\n}\n"
LINE = "take | while c->len != 0u | caller | n / 4 : c->len | why"


class Followed(Tree):
    """A length goes from the call to the loop that it bounds."""

    def unit(self, body, head="embed_u8 *work", take=TAKE):
        self.put("src/unit.c", take + "void idemip_unit_go(%s)\n{\n%s}\nvoid idemip_unit_leaf(embed_u8 *work)\n{\n}\n" % (head, body))

    def turns(self, *lines):
        return self.costs("\n".join(lines or (LINE,))).of(("src/unit.c", "idemip_unit_go")).turns

    def test_the_forms_of_a_call(self):
        for call in ("take(&(Ctx){.len = 40u});", "take(&(const Ctx){.work = pair(work, 1u), .len = 40u});",
                     "EMBED_CALL(take, Ctx, .work = work, .len = 40u);"):
            self.unit("    %s\n" % call)
            self.assertEqual(self.turns(), 10, call)
        # A member that the call does not name is 0.
        self.unit("    take(&(Ctx){.work = work});\n")
        self.assertEqual(self.turns(), 0)

    def test_the_octets_of_an_array_of_the_file(self):
        self.unit("    embed_u8 text[IDEMIP_ROWS * 4u];\n    EMBED_CALL(take, Ctx, .len = EMBED_SIZEOF(text));\n")
        self.assertEqual(self.turns(), 6)

    def test_a_length_that_is_a_part_of_a_message(self):
        for call in ("take(ctx);", "take(&ctx);", "take(&(Ctx){.len = work[0]});"):
            self.unit("    %s\n" % call)
            self.assertEqual(self.turns(), 400, call)

    def test_a_length_that_the_register_has(self):
        self.unit("    take(&(Ctx){.len = work[0]});\n")
        self.assertEqual(self.turns(LINE, "idemip_unit_go | size take work[0] | define | IDEMIP_ROWS * 2 | why"), 3)

    def test_a_length_from_a_first_octet_to_a_last_one(self):
        self.unit("    EMBED_CALL(take, Ctx, .first = 8u, .len = work[0]);\n")
        line = "take | while c->len != 0u | caller | n / 4 : c->len - c->first | why"
        self.assertEqual(self.turns(line, "idemip_unit_go | size take (work[0]) - (8u) | constant | 12 | why"), 3)

    def test_the_parts_of_a_message_have_its_octets_together(self):
        body = "    for (embed_u32 i = 0u; i < IDEMIP_ROWS; i++)\n    {\n        take(&(Ctx){.len = work[i]});\n    }\n"
        self.unit(body)
        self.assertEqual(self.turns(), 6 + 6 * 400)
        self.assertEqual(self.turns(LINE, "idemip_unit_go | size take work[i] | packet | parts n : work[9] | why"), 6 + 400)

    def test_a_parameter_that_grows_is_no_length_of_the_call(self):
        names = {"len": ("len -= 1u;", True), "more": ("more += 1u;", False), "less": ("less--;", True), "set": ("set = 9u;", False)}
        for name, (text, whole) in names.items():
            one = wcet_code.Function("src/unit.c", "f", "const embed_u8 *data, embed_word %s" % name, 0, len(text), text)
            self.assertEqual(wcet_length.carried(one, name), wcet_length.Carried(1, "", "1") if whole else None, name)
        one = wcet_code.Function("src/unit.c", "f", "const Ctx *c", 0, 0, "")
        self.assertEqual(wcet_length.carried(one, "(embed_word)c->blocks * IDEMIP_ROWS"), wcet_length.Carried(0, "blocks", "IDEMIP_ROWS"))
        self.assertIsNone(wcet_length.carried(one, "c->len + 1u"))

    def test_a_macro_that_hides_a_call_with_a_length(self):
        self.unit("    HIDDEN(work);\n", take="#define HIDDEN(w) take((w))\n" + TAKE)
        with self.assertRaisesRegex(ValueError, "a macro in idemip_unit_go hides a call of take"):
            self.turns()


class Definitions(Tree):
    """A name with more than one definition: the text does not say which one a build takes, so the dearest one counts."""

    def test_a_define_with_a_value_for_each_arm(self):
        for one, other in (("7u", "0u"), ("0u", "7u")):
            self.put("src/unit.h", HEADER + "#if IDEMIP_ENABLE_X\n#define IDEMIP_SLOTS %s\n#else\n#define IDEMIP_SLOTS %s\n#endif\n" % (one, other))
            costs = self.costs("idemip_unit_go | while work[row] != 0u | define | IDEMIP_SLOTS")
            self.assertEqual(costs.values.of("IDEMIP_SLOTS", "src/unit.c"), 7)

    def test_a_macro_that_calls_in_one_arm_alone(self):
        self.put("src/unit.c", SOURCE.replace("(void)inner(1u);", "STEP();") +
                 "#if IDEMIP_ENABLE_X\n#define STEP() inner(1u)\n#else\n#define STEP() 0\n#endif\n")
        costs = self.costs("idemip_unit_go | while work[row] != 0u | constant | 3 | why")
        self.assertEqual(costs.of(("src/unit.c", "idemip_unit_leaf")).turns, 5)

    def test_a_function_of_two_files(self):
        self.put("src/unit_off.c", "void idemip_unit_leaf(embed_u8 *work)\n{\n    (void)work;\n}\n")
        self.put("src/a_unit_off.c", "void idemip_unit_leaf(embed_u8 *work)\n{\n    (void)work;\n}\n")
        costs = self.costs("idemip_unit_go | while work[row] != 0u | constant | 3 | why")
        self.assertEqual(costs.of(costs.code.place("", "idemip_unit_leaf")).turns, 5)


class Arms(unittest.TestCase):
    """The sum along the structure. The cost of a call is its letter."""

    def cost(self, body):
        text = "{\n%s\n}" % body
        costs = [(match.start(), {(match.group(1),): int(match.group(2) or 1)}) for match in re.finditer(r"\b([a-h])(\d*)\(\)", text)]
        out = wcet_arms.Sum(text, costs).of(1, len(text) - 1)
        return " ".join("%s%d" % (names[0], times) for names, times in sorted(out.items()))

    def test_the_arms_of_an_if(self):
        self.assertEqual(self.cost("if (a()) { b2(); } else { b3(); c(); } d();"), "a1 b3 c1 d1")
        self.assertEqual(self.cost("if (a()) { b(); } else if (c()) { b(); } else { b(); } b();"), "a1 b2 c1")
        self.assertEqual(self.cost("if (a()) { b(); } b();"), "a1 b2")

    def test_an_arm_that_leaves(self):
        self.assertEqual(self.cost("if (a()) { b(); return c(); } b2(); d();"), "a1 b2 c1 d1")
        self.assertEqual(self.cost("while (a()) { if (x) { b(); break; } if (y) { c(); continue; } b(); } b();"), "a1 b2 c1")
        # A return that a build can leave out ends nothing.
        self.assertEqual(self.cost("if (a()) { b();\n#if X\n return c();\n#endif\n } b2(); d();"), "a1 b3 c1 d1")

    def test_the_arms_of_a_build(self):
        self.assertEqual(self.cost("a();\n#if X\n if (x) { b(); return; }\n#else\n b();\n#endif\n c();"), "a1 b1 c1")
        self.assertEqual(self.cost("if (x) { a(); }\n#if X\n else if (y) { a(); }\n#endif\n else { b(); }"), "a1 b1")

    def test_a_switch(self):
        self.assertEqual(self.cost("switch (a()) { case 1: case 2: b2(); break; case 3: b(); default: c(); } d();"), "a1 b2 c1 d1")

    def test_a_loop_and_a_block(self):
        self.assertEqual(self.cost("do { a(); } while (b()); { c(); } for (d(); e(); f()) { g(); } h((T){.x = 1, .y = 2});".replace("h(", "h() + k(")),
                         "a1 b1 c1 d1 e1 f1 g1 h1")

    def test_a_form_that_is_not_read(self):
        for body in ("if (x) a();", "else { a(); }", "while (x) a();", "a()"):
            with self.assertRaises(wcet_arms.Irregular):
                self.cost(body)

    def test_a_product_with_a_minus(self):
        self.assertEqual(wcet_arms.larger({("a",): -2, ("b",): 1}, {("b",): 3}), {("b",): 3})


class Spans(Tree):
    """A call of a span function of MMgr has the turns of the model, and a size that a compiler alone has comes from the table."""
    LINE = "[src/unit.c]\nidemip_unit_go | while more() | constant | 2 | why\n"

    def go(self, call, *rows):
        self.put("src/unit.c", "void idemip_unit_go(embed_u8 *work)\n{\n    while (more())\n    {\n        %s;\n    }\n}\n"
                               "void idemip_unit_leaf(embed_u8 *work)\n{\n}\n" % call)
        self.put(wcet.REGISTER, self.LINE)
        self.put(wcet_spans.SIZES, wcet_spans.sizes_text(rows))
        code = wcet_code.Code(self.root)
        tops, bad = wcet.ceilings(code, self.root)
        return bad or wcet.Costs(code, tops).of(("src/unit.c", "idemip_unit_go")).turns

    def test_a_span_of_a_constant_size(self):
        # Two turns, each with 40 / 4 words and 2 * 4 octets at the ends.
        for call in ("mmgr_buf_zero(work, 40u)", "EMBED_CALL(memor.cpy, MemoriaCfg, .dst = work, .src = row, .bytes = 40u)",
                     "EMBED_CALL(proxim.read, ProximusCfg, .dst = work, .at = row, .size = 40u)"):
            self.assertEqual(self.go(call), 2 + 2 * 18, call)
        self.assertEqual(self.go("(void)EMBED_CALL(memor.cmp, MemoriaCfg, .src = work, .other = row, .bytes = 40u)"), 2 + 2 * 42)
        self.assertEqual(self.go("(void)EMBED_CALL(anularis.init, AnularisCfg, .ring = work)"), 2 + 2 * (8 * 32 + 32))

    def test_the_size_of_an_object(self):
        call, head = "mmgr_buf_zero(io, EMBED_SIZEOF(*io))", "size mmgr_buf_zero EMBED_SIZEOF(*io)"
        self.assertIn("has no size of EMBED_SIZEOF(*io)", self.go(call)[0])
        self.assertEqual(self.go(call, ("src/unit.c", "idemip_unit_go", head, "80")), 2 + 2 * 28)
        self.assertIn("and no call gives it", self.go("mmgr_buf_zero(io, 4u)", ("src/unit.c", "idemip_unit_go", head, "80"))[0])

    def test_the_build_that_measures_takes_a_row_that_no_call_uses(self):
        stale = ("src/unit.c", "idemip_unit_go", "size mmgr_buf_zero EMBED_SIZEOF(*io)", "80")
        self.assertIn("and no call gives it", self.go("mmgr_buf_zero(io, 4u)", stale)[0])
        self.assertEqual(wcet.ceilings(wcet_code.Code(self.root), self.root, unknown="1")[1], [])

    def test_what_a_compiler_alone_has(self):
        for text, one in (("EMBED_SIZEOF(io->ctl)", True), ("(embed_word)IDEMIP_A - EMBED_SIZEOF(Row)", True), ("ROW_BYTES * 2u", True),
                          ("len - EMBED_SIZEOF(Row)", False), ("held->len", False)):
            self.assertEqual(wcet_spans.is_object(text), one, text)

    def test_the_counters_of_mmgr(self):
        for name in ("memoria_operor/memoria_operor", "proximus_operor/proximus_operor", "locus_carcerum/locus_carcerum",
                     "cellularum_laboro/cellularum_laboro", "memoria_anularis/memoria_anularis"):
            self.put("deps/mmgr/src/%s.c" % name, "static void one(void)\n{\n    do\n    {\n        step();\n    } while (more());\n}\n")
        texts, count = wcet_spans.planted(self.root)
        self.assertEqual(count, 5)
        for path, text in texts.items():
            self.assertEqual(text.count("{ g_wcet_mmgr++; "), 1, path)
            self.assertEqual(text.startswith("extern unsigned long long g_wcet_mmgr;\nunsigned long long g_wcet_mmgr;\n"), "memoria_operor" in path)

    def test_the_lines_that_nothing_reaches(self):
        self.assertEqual(wcet_count.marked("a\nb // GCOVR_EXCL_LINE\n// GCOVR_EXCL_START\nc\n// GCOVR_EXCL_STOP\nd\n"), {2, 3, 4, 5})

    def test_a_size_that_is_another_one(self):
        self.put(wcet_spans.SIZES, wcet_spans.sizes_text([("src/unit.c", "go", "size a EMBED_SIZEOF(b)", "80")]))
        before, wcet.ROOT = wcet.ROOT, self.root
        self.addCleanup(setattr, wcet, "ROOT", before)
        order = [["src/unit.c", "go", "9", "size a EMBED_SIZEOF(b)", wcet_spans.KIND, "80"]]
        self.assertEqual(wcet_count.sizes_of(order, {0: 81})[1], [])
        self.assertIn("has 88 octets, and tools/dev_env/wcet_sizes.tsv has 80", wcet_count.sizes_of(order, {0: 89})[1][0])


class Octets(Tree):
    """Calls in a loop that each take a part of one message, with no argument that has the length."""

    def test_the_parts_have_the_octets_of_one_message(self):
        self.put("src/unit.c", "static void part(Ctx *c)\n{\n    mmgr_buf_zero(c->out, 8u);\n    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = c->out, .bytes = c->state.left);\n}\n"
                               "void idemip_unit_go(embed_u8 *work)\n{\n    while (more())\n    {\n        part(work);\n    }\n}\n"
                               "void idemip_unit_leaf(embed_u8 *work)\n{\n}\n")
        line, octets = "idemip_unit_go | while more() | constant | 5 | why", "\nidemip_unit_go | octets part | define | IDEMIP_MESSAGE_BYTES | why"
        go = ("src/unit.c", "idemip_unit_go")
        # 5 turns. A fill of 8 octets has 10, and a copy of 1600 octets has 400 and the 8 at its ends.
        self.assertEqual(self.costs(line).of(go).turns, 5 + 5 * (10 + 408))
        self.assertEqual(self.costs(line + octets).of(go).turns, 5 + 5 * (10 + 8) + 400)
        code = wcet_code.Code(self.root)
        tops, bad = wcet.ceilings(code, self.root)
        self.assertEqual(bad, [])
        before, wcet.ROOT = wcet.ROOT, self.root
        self.addCleanup(setattr, wcet, "ROOT", before)
        text = wcet_count.planted(code, tops, {})[0]["src/unit.c"]
        self.assertIn("void idemip_unit_go(embed_u8 *work)\n{ WCET_MOST(0, (embed_u64)(IDEMIP_MESSAGE_BYTES)); ", text)
        self.assertEqual(text.count("wcet_octets(0u, "), 1)

    def test_a_line_for_a_function_that_is_not_called(self):
        self.put(wcet.REGISTER, "[src/unit.c]\nidemip_unit_go | while work[row] != 0u | constant | 3 | why\nidemip_unit_go | octets gone | define | IDEMIP_ROWS | why\n")
        self.assertIn("idemip_unit_go has no such loop: octets gone", wcet.ceilings(wcet_code.Code(self.root), self.root)[1][0])


class Limits(Tree):
    def test_a_function_that_is_reached_so_many_times(self):
        self.put("src/unit.c", "static void deep(void)\n{\n    for (embed_u32 i = 0u; i < 100u; i++)\n    {\n        step();\n    }\n}\n"
                               "static void row(void)\n{\n    deep();\n}\n"
                               "void idemip_unit_go(embed_u8 *work)\n{\n    while (more())\n    {\n        row();\n    }\n}\n"
                               "void idemip_unit_leaf(embed_u8 *work)\n{\n    idemip_unit_go(work);\n}\n")
        line, limit = "idemip_unit_go | while more() | constant | 10 | why", "\nidemip_unit_go | most deep | define | IDEMIP_ROWS / 2 | why"
        self.assertEqual(self.costs(line).of(("src/unit.c", "idemip_unit_leaf")).turns, 10 + 10 * 100)
        costs = self.costs(line + limit)
        self.assertEqual(costs.of(("src/unit.c", "idemip_unit_leaf")).turns, 10 + 3 * 100)
        self.put(wcet.REGISTER, "[src/unit.c]\n%s\n" % (line + limit))
        code = wcet_code.Code(self.root)
        tops, _ = wcet.ceilings(code, self.root)
        before, wcet.ROOT = wcet.ROOT, self.root
        self.addCleanup(setattr, wcet, "ROOT", before)
        text = wcet_count.planted(code, tops, wcet_count.bounds(code, tops, wcet.rows_of(self.root)[0]))[0]["src/unit.c"]
        self.assertIn("static void deep(void)\n{ wcet_most(0u); ", text)
        self.assertIn("void idemip_unit_go(embed_u8 *work)\n{ WCET_ENTRY(1u, 310ULL, EMBED_FALSE);  WCET_MOST(0, (embed_u64)(IDEMIP_ROWS / 2)); ", text)

    def test_a_limit_for_a_function_that_nothing_reaches(self):
        self.put(wcet.REGISTER, "[src/unit.c]\nidemip_unit_go | while work[row] != 0u | constant | 3 | why\nidemip_unit_leaf | most gone | constant | 3 | why\n")
        self.assertIn("idemip_unit_leaf has no such loop: most gone", wcet.ceilings(wcet_code.Code(self.root), self.root)[1][0])


class Shared(Tree):
    """A loop around calls whose loops have their turns in common."""
    LINES = "leaf | while going() | define | IDEMIP_ROWS / 2 | why\nidemip_unit_go | while more() | constant | 10 | why"
    SHARE = "\nidemip_unit_go | share | define | IDEMIP_ROWS / 2 : 4 | why"

    def setUp(self):
        super().setUp()
        self.put("src/unit.c", "static void leaf(void)\n{\n    while (going())\n    {\n        step();\n    }\n}\n"
                               "static void row(void)\n{\n    for (embed_u32 i = 0u; i < 4u; i++)\n    {\n        leaf();\n    }\n}\n"
                               "void idemip_unit_go(embed_u8 *work)\n{\n    while (more())\n    {\n        row();\n    }\n}\n"
                               "void idemip_unit_leaf(embed_u8 *work)\n{\n}\n")

    def test_the_turns_in_common_are_not_a_product(self):
        go = ("src/unit.c", "idemip_unit_go")
        # 10 turns, each with 4 rows and 4 leaves of 3 turns. Together the leaves have 4 * 3.
        self.assertEqual(self.costs(self.LINES).of(go).turns, 10 + 10 * (4 + 12))
        self.assertEqual(self.costs(self.LINES + self.SHARE).of(go).turns, 10 + 10 * 4 + 12)

    def test_the_counters_of_a_share(self):
        self.put(wcet.REGISTER, "[src/unit.c]\n%s\n" % (self.LINES + self.SHARE))
        code = wcet_code.Code(self.root)
        tops, bad = wcet.ceilings(code, self.root)
        self.assertEqual(bad, [])
        before, wcet.ROOT = wcet.ROOT, self.root
        self.addCleanup(setattr, wcet, "ROOT", before)
        texts, order = wcet_count.planted(code, tops, {})
        text = texts["src/unit.c"]
        self.assertEqual(order[0].head, "share")
        self.assertIn("void idemip_unit_go(embed_u8 *work)\n{ WCET_SHARE(0u); ", text)
        self.assertEqual(text.count("wcet_shared(0u, (embed_u64)(4) * (embed_u64)(IDEMIP_ROWS / 2)); "), 1)

    # The leaf goes over what the call before it left of one message.
    MESSAGE = ("static void leaf(embed_word left)\n{\n    while (left != 0u)\n    {\n        left = step(left);\n    }\n}\n"
               "void idemip_unit_go(embed_u8 *work, embed_word len)\n{\n    while (more())\n    {\n        leaf(len - at());\n    }\n}\n"
               "void idemip_unit_leaf(embed_u8 *work)\n{\n}\n")
    PARTS = "leaf | while left != 0u | packet | n / 4 : left | why\nidemip_unit_go | while more() | constant | 10 | why"

    def test_the_turns_of_one_message_are_not_a_product(self):
        self.put("src/unit.c", self.MESSAGE)
        go, share = ("src/unit.c", "idemip_unit_go"), "\nidemip_unit_go | share | packet | n / 4 : 1 @ len | why"
        # 10 turns, each with a leaf of 400 turns for a message of 1600 octets. Together the leaves have 400.
        self.assertEqual(self.costs(self.PARTS).of(go).turns, 10 + 10 * 400)
        self.assertEqual(self.costs(self.PARTS + share).of(go).turns, 10 + 400)
        code = wcet_code.Code(self.root)
        tops, bad = wcet.ceilings(code, self.root)
        self.assertEqual(bad, [])
        before, wcet.ROOT = wcet.ROOT, self.root
        self.addCleanup(setattr, wcet, "ROOT", before)
        text = wcet_count.planted(code, tops, {})[0]["src/unit.c"]
        self.assertIn("WCET_MOST(0, (embed_u64)(1) * (embed_u64)(((embed_u64)(len)) / 4)); ", text)
        self.assertEqual(text.count("wcet_most(0u); "), 1)

    def test_a_share_of_a_message_has_the_length(self):
        self.put("src/unit.c", self.MESSAGE)
        for value in ("n / 4 : 1", "IDEMIP_ROWS / 2 : 1 @ len"):
            self.put(wcet.REGISTER, "[src/unit.c]\n%s\nidemip_unit_go | share | packet | %s | why\n" % (self.PARTS, value))
            self.assertIn("a quotient of `n` with no length, or a length with no `n`", wcet.ceilings(wcet_code.Code(self.root), self.root)[1][0])

    def test_a_share_of_a_sum(self):
        # A term of the bound has factors and no sum, so a line with a sum changes no bound.
        self.put(wcet.REGISTER, "[src/unit.c]\nleaf | while going() | define | IDEMIP_ROWS / 2 + 1 | why\nidemip_unit_go | while more() | constant | 10 | why"
                                "\nidemip_unit_go | share | define | IDEMIP_ROWS / 2 + 1 : 4 | why\n")
        self.assertIn("shares a sum", wcet.ceilings(wcet_code.Code(self.root), self.root)[1][0])

    def test_a_share_with_no_such_loop(self):
        self.put(wcet.REGISTER, "[src/unit.c]\n%s\nidemip_unit_go | share | define | IDEMIP_ROWS / 3 : 4 | why\n" % self.LINES)
        self.assertIn("reaches no loop with the ceiling that it shares", wcet.ceilings(wcet_code.Code(self.root), self.root)[1][0])


class Streams(Tree):
    """An entry that takes a text of any length has the turns with none, and the turns of a chunk."""
    LOOP = "idemip_unit_go | while len != 0u | caller | n / 8 + 2 : len | why"

    def rows(self, inner, *lines):
        self.put("src/unit.h", HEADER.split("EMBED_TABLE")[0])
        self.put("src/crypto/unit.h", "EMBED_TABLE_STORAGE UnitNs Unit EMBED_UNUSED = {.go = idemip_unit_go};\n")
        self.put("src/unit.c", "")
        self.put("src/crypto/unit.c", "static void inner(embed_word n)\n{\n    while (n != 0u)\n    {\n        n--;\n    }\n}\n"
                 "void idemip_unit_go(embed_u8 *work, embed_word len)\n{\n    while (len != 0u)\n    {\n        inner(%s);\n        len--;\n    }\n}\n" % inner)
        self.put(wcet.REGISTER, "[src/crypto/unit.c]\ninner | while n != 0u | caller | n : n | why\n" + "\n".join((self.LOOP,) + lines) + "\n")
        return wcet.rows_of(self.root)

    def test_the_turns_of_a_chunk(self):
        rows, bad = self.rows("4u", "idemip_unit_go | stream | caller | 16 | why")
        self.assertEqual(bad, [])
        # Two turns with no octet and two for a chunk of 16, each with the four turns of the call.
        self.assertEqual((rows[0]["turns"], rows[0]["chunk"], rows[0]["chunk_turns"]), ("10", "16", "10"))

    def test_the_bound_holds_between_two_chunks(self):
        self.rows("4u", "idemip_unit_go | stream | caller | 12 | why")
        code = wcet_code.Code(self.root)
        tops, _ = wcet.ceilings(code, self.root)
        costs = wcet.Costs(code, tops)
        cost = costs.of(("src/crypto/unit.c", "idemip_unit_go"))
        fixed, each = costs.stream(cost, "12", "src/crypto/unit.c")
        for octets in range(0, 200):
            have = costs.with_length(cost, str(octets), "src/crypto/unit.c").turns
            self.assertLessEqual(have, fixed + each * -(-octets // 12), octets)

    def test_a_stream_with_no_chunk(self):
        self.assertIn("it has no line with `stream`", self.rows("4u")[1][0])

    def test_a_length_of_a_stream_with_no_ceiling(self):
        self.assertIn("the length that inner gets has no ceiling: work[0]", self.rows("work[0]", "idemip_unit_go | stream | caller | 16 | why")[1][0])

    def test_a_cost_with_a_square(self):
        self.assertIn("its turns have a square of it", self.rows("len", "idemip_unit_go | stream | caller | 16 | why")[1][0])

    def test_a_line_of_a_stream_with_no_length(self):
        self.LOOP = "idemip_unit_go | while len != 0u | constant | 3 | why"
        self.assertIn("has a line with `stream`, and no length", self.rows("4u", "idemip_unit_go | stream | caller | 16 | why")[1][0])


class Choices(unittest.TestCase):
    def test_a_choice_in_brackets(self):
        for text, value in (("(1 > 2) ? 3 : 4", 4), ("(((1) > (0)) ? ((2 > 3) ? 5 : 6) : 7) + 1", 7), ("0 ? 1 : 0 ? 2 : 3", 3)):
            self.assertEqual(eval(wcet.Values.python(text)), value, text)
        with self.assertRaises(ValueError):
            wcet.choice("a ? b")


class Table(Tree):
    def test_a_table_with_other_columns_keeps_its_times(self):
        self.put(wcet.TSV, "# one\nentry\tturns\tworst_ns\tcase\nUnit.go\t5\t90\ttest_a.one\n")
        have = wcet.read_tsv(self.root)["Unit.go"]
        self.assertEqual((have["worst_ns"], have["case"]), ("90", "test_a.one"))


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

    def test_the_chunks_of_the_program_are_the_ones_of_the_register(self):
        folder = self.folder_of({"test_a": [(0, 40, b"one")]})
        rows = [{"entry": "Unit.go", "function": "idemip_unit_go", "file": "src/unit.c", "chunk": "IDEMIP_ROWS"},
                {"entry": "Unit.leaf", "function": "idemip_unit_leaf", "file": "src/unit.c", "chunk": "-"}]
        self.assertEqual(wcet.chunks_of(folder, rows, self.root), {})
        self.put("times/chunks.txt", "idemip_unit_go 6 90 12\n")
        self.assertEqual(wcet.chunks_of(folder, rows, self.root), {"idemip_unit_go": (90, 12)})
        for line in ("idemip_unit_go 7 90 12", "idemip_unit_leaf 6 90 12"):
            self.put("times/chunks.txt", line + "\n")
            with self.assertRaisesRegex(ValueError, "the register has"):
                wcet.chunks_of(folder, rows, self.root)

    def test_a_chunk_out_of_its_time(self):
        rows = [{"entry": "Unit.go", "function": "idemip_unit_go"}]

        def slower(have, chunks):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = wcet.slower(rows, {"Unit.go": have}, chunks, 10)
            return code, out.getvalue()

        have = {"chunk_ns": "900", "jitter_ns": "200"}
        self.assertEqual(slower(have, {"idemip_unit_go": (9000, 1900)})[0], 0)
        self.assertIn("Unit.go took 11100 ns for a chunk", slower(have, {"idemip_unit_go": (9000, 2100)})[1])
        self.assertIn("no program measures it", slower(have, {})[1])
        self.assertIn("has no time of a chunk", slower({}, {"idemip_unit_go": (1, 1)})[1])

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
        texts, order = wcet_count.planted(code, tops, {})
        text = texts["src/unit.c"]
        self.assertEqual(len(order), 3)
        self.assertTrue(text.startswith('#include "test/wcet/wcet_turns.h"\n'))
        self.assertEqual(text.count("wcet_turn("), 3)
        self.assertEqual(text.count("{"), text.count("}"))
        # The count of an `all` loop starts with the function, and its ceiling with the loop.
        head = text[text.index("void idemip_unit_go"):]
        self.assertLess(head.index("embed_u64 wcet_turns_2 = 0u;"), head.index("for (embed_u8 row"))
        self.assertLess(head.index("for (embed_u8 row"), head.index("const embed_u64 wcet_n_2 = (embed_u64)(work[0]);"))

    def test_the_counters_of_the_lengths(self):
        self.put("src/unit.c", TAKE + "void idemip_unit_go(embed_u8 *work)\n{\n    take(ctx);\n    take(&(Ctx){.len = work[0]});\n}\n"
                                      "void idemip_unit_leaf(embed_u8 *work)\n{\n}\n")
        self.put(wcet.REGISTER, "[src/unit.c]\n%s\nidemip_unit_go | size take work[0] | packet | parts n / 2 : work[9] | why\n" % LINE)
        code = wcet_code.Code(self.root)
        tops, bad = wcet.ceilings(code, self.root)
        self.assertEqual(bad, [])
        before, wcet.ROOT = wcet.ROOT, self.root
        self.addCleanup(setattr, wcet, "ROOT", before)
        text = wcet_count.planted(code, tops, {})[0]["src/unit.c"]
        # A member of what a pointer points at, which can be null, and one of the parts of a text.
        self.assertIn("take( (wcet_size(1u, (embed_u64)(IDEMIP_MESSAGE_BYTES), (embed_word)((((ctx) ? (ctx->len) : 0u)) * (1))), ctx));", text)
        self.assertIn(".len =  (wcet_part(2u, (embed_u64)(((embed_u64)(work[9])) / 2), (embed_word)((work[0]) * (1)), &wcet_parts_2), work[0])", text)
        self.assertEqual(text.count("embed_u64 wcet_parts_2 = 0u;"), 1)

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
