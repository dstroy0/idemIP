#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The cases of tools/dev_env/tracematrix.py: what a clause is, what a link is, and what fails the gate.

    python test/tracematrix_test.py
"""
import concurrent.futures
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools", "dev_env"))
import rfc  # noqa: E402
import tracecode  # noqa: E402
import tracecover  # noqa: E402
import tracedoc  # noqa: E402
import tracematrix as tm  # noqa: E402
import tracemutate  # noqa: E402

DOCUMENT = """
RFC 9999                         Example                      May 2020

Table of Contents

   1.  Introduction
   2.  Rules
     2.1.  Sender

1.  Introduction

   The key words "MUST", "MUST NOT" and "SHOULD" are to be interpreted as
   described in BCP 14.

2.  Rules

   A host MUST discard a frame that has a bad checksum.  A host
   SHOULD count each frame that it discards.

2.1.  Sender

   This sentence has no rule.  A sender MUST NOT (MUST-7) send a frame
   to the null address.

Appendix A.  Notes

   An implementation MUST write a note.
"""

SOURCE = """// RFC 9999 sec 2: "A host MUST discard a frame that has a bad checksum."
int frame_check(int sum)
{
    return sum == 0;
}
"""

TEST = """// RFC 9999 sec 2: "A host MUST discard a frame that has a bad checksum".
void test_a_bad_checksum_is_discarded(void)
{
    // MUST-7 of RFC 9999 sec 2.1.
    call();
}

void test_with_no_document(void)
{
}
"""

CHECKSUM = "RFC9999-2-MUST-1"
COUNT = "RFC9999-2-SHOULD-1"
NULL_ADDRESS = "RFC9999-2.1-MUST-1"
NOTE = "RFC9999-A-MUST-1"


def files(source=SOURCE, test=TEST, more=()):
    return [("src/unit.c", source), ("test/unit/test_unit.c", test)] + list(more)


def rows_of(source=SOURCE, test=TEST, more=(), documents=None):
    return tm.Matrix(documents or {"9999": DOCUMENT}, files(source, test, more), tm.Register()).rows


class Clauses(unittest.TestCase):
    def setUp(self):
        self.found = tm.clauses("9999", DOCUMENT)

    def test_each_normative_keyword_is_one_clause(self):
        self.assertEqual([c.ident for c in self.found], [CHECKSUM, COUNT, NULL_ADDRESS, NOTE])

    def test_the_level_and_the_label_of_the_document_stay(self):
        self.assertEqual([c.level for c in self.found], ["MUST", "SHOULD", "MUST", "MUST"])
        self.assertEqual(self.found[2].labels, ("MUST-7",))

    def test_a_sentence_with_two_keywords_is_two_clauses_with_a_label_each(self):
        text = "1.  Rules\n\n   The sender MUST write it (MUST-2) and the receiver MUST read it (MUST-\n   3).\n"
        found = tm.clauses("9999", text)
        self.assertEqual([c.ident for c in found], ["RFC9999-1-MUST-1", "RFC9999-1-MUST-2"])
        self.assertEqual([c.labels for c in found], [("MUST-2",), ("MUST-3",)])
        self.assertNotEqual(found[0].digest, found[1].digest)

    def test_a_document_with_no_capital_keyword_has_its_rules_in_small_letters(self):
        text = "1.  Rules\n\n   A node must drop the packet.  A node may log it.\n"
        self.assertEqual([c.ident for c in tm.clauses("9998", text)], ["RFC9998-1-MUST-1"])

    def test_the_item_of_a_list_is_no_heading(self):
        text = "1.  Rules\n\n   Do this:\n\n   1.  Rules of the list.\n\n   2.  Then\n       stop.\n\nA.  is a letter\n\n2.  Next\n\n"
        self.assertEqual([n for n, _ in tm.sections(text)], ["0", "1", "2"])

    def test_a_number_at_the_end_of_a_sentence_is_no_heading(self):
        text = "1.  Rules\n\n1.1.  First\n\n   Do the procedure of Section\n           1.2.1.\n\n1.2.  Second\n\n   Text.\n\n"
        self.assertEqual([n for n, _ in tm.sections(text)], ["0", "1", "1.1", "1.2"])

    def test_the_contents_give_no_section(self):
        self.assertEqual(tm.section_names(DOCUMENT), {"0", "1", "2", "2.1", "A"})


class Items(unittest.TestCase):
    """The reader of C, which gives each hash its text."""

    def names(self, text):
        return [(i.kind, i.name, i.first, i.last) for i in tracecode.items(text)]

    def test_a_function_goes_to_its_own_closing_brace(self):
        text = "static int f(int a)\n{\n    const T x = (T){.a = a,\n                    .b = 1};\n    return x.a;\n}\nint g;\n"
        self.assertEqual(self.names(text), [("function", "f", 1, 6), ("data", "g", 7, 7)])

    def test_each_kind_has_its_name(self):
        text = (
            "#define ONE 1\nEMBED_BEGIN_DECLS\nint h(void);\ntypedef struct\n{\n    int a;\n} S;\n"
            "static const embed_u8 t[2] = {1, 2};\nEMBED_TABLE_STORAGE XNs X EMBED_UNUSED = {\n    .f = h,\n};\n"
            "EMBED_STATIC_ASSERT(EMBED_SIZEOF(S) == 4u, \"a (b\");\n"
        )
        self.assertEqual(
            [(kind, name) for kind, name, _, _ in self.names(text)],
            [("macro", "ONE"), ("prototype", "h"), ("type", ""), ("data", "t"), ("data", "X"), ("assert", "")],
        )

    def test_a_brace_or_a_comment_mark_in_a_string_is_text(self):
        text = "static void f(void)\n{\n    puts(\"} // {\");\n    done();\n}\n"
        self.assertEqual(self.names(text), [("function", "f", 1, 5)])
        self.assertIn('"} // {"', tracecode.items(text)[0].text)


class CodeLinks(unittest.TestCase):
    def test_a_comment_above_a_function_or_in_it_links_the_function(self):
        self.assertEqual(rows_of()[CHECKSUM].code, ["src/unit.c:frame_check"])
        inside = "int frame_check(int sum)\n{\n    // RFC 9999 MUST-7\n    return sum;\n}\n"
        self.assertEqual(rows_of(source=inside)[NULL_ADDRESS].code, ["src/unit.c:frame_check"])

    def test_a_comment_on_a_type_is_no_implementation(self):
        source = SOURCE.replace("int frame_check(int sum)\n{\n    return sum == 0;\n}\n", "typedef struct\n{\n    int sum;\n} Frame;\n")
        self.assertEqual(rows_of(source=source)[CHECKSUM].code, [])

    def test_a_comment_on_a_macro_links_the_macro(self):
        source = SOURCE.replace("int frame_check(int sum)\n{\n    return sum == 0;\n}\n", "#define FRAME_BAD(sum) \\\n    ((sum) != 0)\n")
        self.assertEqual(rows_of(source=source)[CHECKSUM].code, ["src/unit.c:FRAME_BAD"])

    def test_the_document_of_an_entry_links_the_function_of_the_entry(self):
        header = (
            "/**\n * @brief The unit.\n *\n * @var UnitNs::clear  makes it empty\n"
            " * @var UnitNs::check  RFC 9999 sec 2: \"A host MUST discard a frame that has a bad checksum.\"\n */\n"
            "typedef struct\n{\n    int (*const clear)(void);\n    int (*const check)(int sum);\n} UnitNs;\n\n"
            "int frame_check(int sum);\n\nEMBED_TABLE_STORAGE UnitNs Unit = {.clear = frame_clear, .check = frame_check};\n"
        )
        source = "int frame_check(int sum)\n{\n    return sum == 0;\n}\n"
        self.assertEqual(rows_of(source=source, more=[("src/unit.h", header)])[CHECKSUM].code, ["src/unit.c:frame_check"])


class Quotations(unittest.TestCase):
    """rfc.py --audit: a quotation is in a document that its own comment names."""

    TEXTS = {"9998": "The sender puts the length in each frame.", "9999": "The receiver reads the checksum of each frame."}
    HEAD = "/**\n * @file unit.c\n * @brief The frames of RFC 9998 and RFC 9999.\n */\n\n"

    def audit(self, text):
        with tempfile.TemporaryDirectory() as top:
            with open(os.path.join(top, "unit.c"), "w", encoding="utf-8") as handle:
                handle.write(self.HEAD + text)
            with mock.patch.object(rfc, "fetch", self.TEXTS.__getitem__), mock.patch.object(rfc, "exempt", dict), \
                    contextlib.redirect_stdout(io.StringIO()):
                return rfc.cmd_audit([top])

    def test_a_quotation_of_the_document_that_the_comment_names_passes(self):
        self.assertEqual(self.audit('// RFC 9999: "reads the checksum of each frame".\nint a;\n'), 0)

    def test_words_that_no_document_has_fail(self):
        self.assertEqual(self.audit('// RFC 9999: "reads the checksum of no frame".\nint a;\n'), 1)

    def test_a_quotation_of_another_document_than_the_comment_names_fails(self):
        self.assertEqual(self.audit('// RFC 9998: "reads the checksum of each frame".\nint a;\n'), 1)

    def test_a_comment_with_no_document_has_those_of_the_file(self):
        self.assertEqual(self.audit('// sec 2: "reads the checksum of each frame".\nint a;\n'), 0)

    def test_a_list_has_the_document_of_the_comment_above_it(self):
        members = 'typedef struct\n{\nint a; ///< "reads the checksum of each frame"\nint b; ///< the other one (RFC 9998)\n'
        self.assertEqual(self.audit("/** @brief The parts of RFC 9999. */\n" + members), 0)
        self.assertEqual(self.audit("/** @brief The parts. */\n" + members), 1)


class Links(unittest.TestCase):
    def test_a_quotation_and_a_label_link_the_case(self):
        rows = rows_of()
        self.assertEqual(rows[CHECKSUM].evidence, ["test_unit.test_a_bad_checksum_is_discarded"])
        self.assertEqual(rows[NULL_ADDRESS].evidence, ["test_unit.test_a_bad_checksum_is_discarded"])
        self.assertEqual(rows[COUNT].code, [])

    def test_a_quotation_links_the_clause_whose_keyword_it_has(self):
        text = "1.  Rules\n\n   The sender MUST write the length and the receiver MUST read the length.\n"
        case = '// RFC 9999 sec 1: "the receiver MUST read the length"\nvoid test_it(void)\n{\n}\n'
        rows = rows_of(test=case, documents={"9999": text})
        self.assertEqual([rows["RFC9999-1-MUST-%d" % n].evidence for n in (1, 2)], [[], ["test_unit.test_it"]])

    def test_a_quotation_of_another_document_is_no_link(self):
        self.assertEqual(rows_of(source=SOURCE.replace("9999", "9998"))[CHECKSUM].code, [])

    def test_a_sentence_of_two_documents_links_each_one_that_the_comment_names(self):
        rows = rows_of(
            source=SOURCE.replace("RFC 9999 sec 2", "RFC 9998 sec 2 and RFC 9999 sec 2"),
            documents={"9999": DOCUMENT, "9998": DOCUMENT},
        )
        self.assertEqual(rows[CHECKSUM].code, ["src/unit.c:frame_check"])
        self.assertEqual(rows[CHECKSUM.replace("9999", "9998")].code, ["src/unit.c:frame_check"])

    def test_a_theorem_is_evidence(self):
        proof = '/-- RFC 9999 sec 2.1 MUST-7. -/\ntheorem null_is_never_sent (n : Nat) : n = n := by\n  rfl\n\n/-- Nothing. -/\ntheorem loose : True := trivial\n'
        matrix = tm.Matrix({"9999": DOCUMENT}, files(more=[("theory/a/A.lean", proof)]), tm.Register())
        self.assertIn("lean:A.null_is_never_sent", matrix.rows[NULL_ADDRESS].evidence)
        self.assertIn("lean:A.loose", matrix.loose())

    def test_a_case_that_names_a_whole_document_goes_back_to_no_clause(self):
        matrix = tm.Matrix({"9999": DOCUMENT}, files(test="// RFC 9999\nvoid test_wide(void)\n{\n}\n"), tm.Register())
        self.assertEqual(matrix.loose(), ["test_unit.test_wide"])


class Gate(unittest.TestCase):
    def setUp(self):
        self.register = tm.Register()
        tm.Matrix({"9999": DOCUMENT}, files(), self.register).record()

    def problems(self, source=SOURCE, test=TEST):
        return "\n".join(tm.Matrix({"9999": DOCUMENT}, files(source, test), self.register).problems())

    def test_a_register_that_agrees_passes(self):
        self.assertEqual(self.problems(), "")

    def test_the_file_of_the_register_keeps_all_of_it(self):
        self.register.reasons["caller"][COUNT] = "the application counts"
        self.register.digests[COUNT] = "12345678"
        again = tm.read_register(tm.register_text(self.register))
        self.assertEqual(vars(again), vars(self.register))

    def test_a_clause_that_loses_its_link_fails(self):
        self.assertIn(CHECKSUM, self.problems(source="int check(void);\n"))

    def test_an_open_entry_that_has_its_links_now_fails(self):
        self.assertIn(NULL_ADDRESS, self.problems(source=SOURCE.replace("bad checksum.\"", "bad checksum.\" RFC 9999 MUST-7")))

    def test_an_entry_whose_text_changed_fails(self):
        self.register.open[COUNT] = "00000000"
        self.assertIn(COUNT, self.problems())

    def test_a_case_with_no_clause_fails(self):
        self.assertIn("test_unit.test_another", self.problems(test=TEST + "\nvoid test_another(void)\n{\n}\n"))

    def test_a_section_that_the_document_does_not_have_fails(self):
        self.assertIn("sec 7.3", self.problems(source=SOURCE + "int other(void); // RFC 9999 sec 7.3\n"))

    def test_a_decision_needs_its_reason(self):
        with self.assertRaises(SystemExit):
            tm.read_register("[caller]\n%s 12345678\n" % COUNT)

    def test_a_section_out_of_scope_takes_its_clauses_out(self):
        register = tm.read_register("[section]\nRFC9999-2.1 no sender here\nRFC9999-A notes\n")
        matrix = tm.Matrix({"9999": DOCUMENT}, files(), register)
        self.assertEqual(sorted(matrix.open()), [COUNT])


class Claims(unittest.TestCase):
    """The reason of an exemption is a claim, and a claim has a case that fails when it is false, and a positive control."""

    REASON = "the library sends no such frame"

    def setUp(self):
        self.register = tm.Register()
        self.matrix = tm.Matrix({"9999": DOCUMENT}, files(), self.register)
        self.matrix.record()
        self.register.reasons["section"]["RFC9999-A"] = self.REASON
        self.cases = sorted(self.matrix.tree.evidence)

    def problems(self):
        return "\n".join(self.matrix.claim_problems())

    def test_a_claim_in_no_part_fails(self):
        self.assertIn("no case shows this claim", self.problems())

    def test_a_record_does_not_put_a_claim_into_the_list(self):
        self.matrix.record()
        self.assertEqual(self.register.unproven, [])
        self.assertIn("no case shows this claim", self.problems())

    def test_a_claim_with_a_case_and_a_control_passes(self):
        self.matrix.tree.evidence["test_unit.test_control"] = lambda: ""
        self.register.proof[self.REASON] = (self.cases[0], "test_unit.test_control")
        self.assertEqual(self.problems(), "")

    def test_a_case_or_a_control_that_is_not_there_fails(self):
        for pair in ((self.cases[0], "test_unit.test_gone"), ("test_unit.test_gone", self.cases[0])):
            self.register.proof[self.REASON] = pair
            self.assertIn("test_unit.test_gone is no case", self.problems())

    def test_a_case_is_not_its_own_control(self):
        self.register.proof[self.REASON] = (self.cases[0], self.cases[0])
        self.assertIn("its own positive control", self.problems())

    def test_a_claim_in_two_parts_or_two_times_fails(self):
        self.register.text = [self.REASON]
        self.assertEqual(self.problems(), "")
        self.register.unproven = [self.REASON]
        self.assertIn("in [text] and in [unproven]", self.problems())
        self.register.unproven = []
        self.register.text = [self.REASON] * 2
        self.assertIn("two times", self.problems())

    def test_a_claim_that_no_entry_makes_fails_and_a_record_takes_it_out(self):
        self.register.unproven = [self.REASON, "the library has no radio"]
        self.assertIn("a claim that no entry makes: the library has no radio", self.problems())
        self.matrix.record()
        self.assertEqual(self.register.unproven, [self.REASON])
        self.assertEqual(self.problems(), "")

    def test_the_file_of_the_register_keeps_each_part(self):
        self.register.proof[self.REASON] = ("a.b", "c.d")
        self.register.text = ["it is a rule for IANA"]
        self.register.unproven = ["the library has no radio"]
        self.assertEqual(vars(tm.read_register(tm.register_text(self.register))), vars(self.register))

    def absent(self, pattern, control):
        self.register.proof[self.REASON] = ("absent:" + pattern, control)
        return self.problems()

    def test_a_thing_that_src_does_not_have_passes(self):
        self.assertEqual(self.absent("radio", "radio_send"), "")

    def test_a_thing_that_src_has_fails_in_each_case_of_its_letters(self):
        name = next(iter(self.matrix.tree.names))
        self.assertIn("the claim is false", self.absent(name.upper(), name))

    def test_a_pattern_that_does_not_find_its_control_fails(self):
        self.assertIn("its positive control", self.absent("radio", "antenna_send"))

    def test_a_name_in_a_comment_of_src_is_no_thing(self):
        matrix = tm.Matrix({"9999": DOCUMENT}, files("// radio_send is not here.\n" + SOURCE), self.register)
        self.assertNotIn("radio_send", matrix.tree.names)

    def test_a_proof_with_no_reason_is_refused(self):
        with self.assertRaises(SystemExit):
            tm.read_register("[proof]\na.b c.d\n")


class Drift(unittest.TestCase):
    """A function that changes needs a change of its evidence, or a review."""

    BODY = SOURCE.replace("sum == 0", "sum != 1")

    def setUp(self):
        self.register = tm.Register()
        tm.Matrix({"9999": DOCUMENT}, files(), self.register).record()

    def matrix(self, source=SOURCE, test=TEST):
        return tm.Matrix({"9999": DOCUMENT}, files(source, test), self.register)

    def test_a_body_that_changes_alone_fails_and_a_record_does_not_hide_it(self):
        self.assertIn("src/unit.c:frame_check", "\n".join(self.matrix(self.BODY).problems()))
        self.matrix(self.BODY).record()
        self.assertIn("src/unit.c:frame_check", "\n".join(self.matrix(self.BODY).problems()))

    def test_a_signature_that_changes_alone_fails(self):
        self.assertNotEqual(self.matrix(SOURCE.replace("int sum)", "long sum)")).problems(), [])

    def test_a_review_accepts_the_change(self):
        self.matrix(self.BODY).review("src/unit.c:frame_check")
        self.assertEqual(self.matrix(self.BODY).problems(), [])

    def test_a_review_of_a_thing_that_is_not_there_fails(self):
        matrix = self.matrix()
        with self.assertRaises(SystemExit):
            matrix.review("src/unit.c:nothing")

    def test_a_change_with_its_evidence_fails_until_it_is_recorded(self):
        test = TEST.replace("call();", "call(1);")
        self.assertNotEqual(self.matrix(self.BODY, test).problems(), [])
        self.matrix(self.BODY, test).record()
        self.assertEqual(self.matrix(self.BODY, test).problems(), [])

    def test_a_new_name_does_not_hide_a_change(self):
        source = self.BODY.replace("frame_check", "frame_test")
        self.matrix(source).record()
        self.assertIn("src/unit.c:frame_test", "\n".join(self.matrix(source).problems()))

    def test_a_comment_or_a_space_is_no_change(self):
        source = SOURCE.replace("    return sum == 0;", "    // The sum of a good frame.\n    return  sum == 0;")
        self.assertEqual(self.matrix(source).problems(), [])

    HELPER = "static int zero(int sum)\n{\n    return sum == %d;\n}\n\n"

    def with_helper(self):
        source = SOURCE.replace("sum == 0", "zero(sum)")
        self.matrix(self.HELPER % 0 + source).record()
        self.matrix(self.HELPER % 0 + source).review("src/unit.c:frame_check")
        self.assertEqual(self.matrix(self.HELPER % 0 + source).problems(), [])
        return source

    def test_a_helper_with_no_link_of_its_own_has_the_evidence_of_its_caller(self):
        source = self.with_helper()
        self.assertIn("src/unit.c:zero changed", "\n".join(self.matrix(self.HELPER % 1 + source).problems()))

    def test_a_link_on_a_helper_does_not_change_its_caller(self):
        source = self.with_helper()
        linked = '// RFC 9999 sec 2: "A host MUST discard a frame that has a bad checksum."\n' + self.HELPER % 0 + source
        self.assertEqual(self.matrix(linked).problems(), [])


class Coverage(unittest.TestCase):
    """The fourth link: a linked case enters a linked function."""

    CASE = "test_unit.test_a_bad_checksum_is_discarded"

    def setUp(self):
        self.register = tm.Register()
        self.matrix = tm.Matrix({"9999": DOCUMENT}, files(), self.register)
        self.matrix.record()

    def seen(self, entered, branches=(2, 2)):
        return {"entered": {self.CASE: entered}, "functions": {"src/unit.c:frame_check": list(branches)}}

    def test_a_case_that_enters_the_function_passes(self):
        self.assertEqual(self.matrix.coverage_problems(self.seen(["src/unit.c:frame_check"])), [])

    def test_a_case_that_does_not_enter_the_function_fails(self):
        self.assertIn(CHECKSUM, "\n".join(self.matrix.coverage_problems(self.seen([]))))

    def test_a_case_that_did_not_run_fails(self):
        self.assertIn(CHECKSUM, "\n".join(self.matrix.coverage_problems({"entered": {}, "functions": {}})))

    def test_a_branch_that_no_case_takes_fails(self):
        self.assertIn("1 of 2", "\n".join(self.matrix.coverage_problems(self.seen(["src/unit.c:frame_check"], (1, 2)))))

    def test_a_macro_needs_a_function_that_uses_it(self):
        macro = "// RFC 9999 sec 2: \"A host MUST discard a frame that has a bad checksum.\"\n#define GOOD 0\n#define IS_GOOD(sum) ((sum) == GOOD)\n\n"
        source = macro + "int user(int sum)\n{\n    return IS_GOOD(sum);\n}\n\nint other(void)\n{\n    return 1;\n}\n"
        matrix = tm.Matrix({"9999": DOCUMENT}, files(source), self.register)
        matrix.record()
        seen = {"entered": {self.CASE: ["src/unit.c:user"]}, "functions": {"src/unit.c:user": [1, 1]}}
        self.assertEqual(matrix.coverage_problems(seen), [])
        seen["entered"][self.CASE] = ["src/unit.c:other"]
        self.assertIn(CHECKSUM, "\n".join(matrix.coverage_problems(seen)))

    def test_a_function_that_the_build_does_not_have_must_be_in_the_list(self):
        seen = self.seen(["src/unit.c:frame_check"])
        del seen["functions"]["src/unit.c:frame_check"]
        self.assertIn("frame_check", "\n".join(self.matrix.coverage_problems(seen)))
        self.register.absent = ["src/unit.c:frame_check"]
        self.assertEqual(self.matrix.coverage_problems(seen), [])
        self.assertIn("[absent]", "\n".join(self.matrix.coverage_problems(self.seen(["src/unit.c:frame_check"]))))

    def test_the_list_of_unreached_clauses_must_agree(self):
        self.register.unreached = [CHECKSUM]
        self.assertEqual(self.matrix.coverage_problems(self.seen([])), [])
        self.assertIn(CHECKSUM, "\n".join(self.matrix.coverage_problems(self.seen(["src/unit.c:frame_check"]))))


STANDARD = """\
The front matter of a standard that agencies shall obey.

CONTENTS
1. INTRODUCTION
2. METHOD
2.1 Padding
2.2 Computation
2.3 Initial Value
1. INTRODUCTION
This standard specifies a method.
2. METHOD
2.1 Padding
Append one bit to the message, and then zeros up to the end of the block.
2.2 Computation
Use these steps for each block:
1. Prepare the schedule from the block
of the message.
2. For t=0 to 63 do the round.
3. Compute the value.
2.3 Initial Value
The initial value shall consist of the following words. A user should keep it.
"""


class Nist(unittest.TestCase):
    """A clause of a NIST document is a keyword, a numbered step, or a section that has neither."""

    def matrix(self, comment, case=""):
        source = "%s\nint f(void)\n{\n    return 1;\n}\n" % comment
        test = "%s\nvoid test_f(void)\n{\n    TEST(f());\n}\n" % (case or comment)
        tree = [("src/unit.c", source), ("test/unit/test_unit/test_unit.c", test)]
        return tm.Matrix({"FIPS999-1": STANDARD}, tree, tm.Register())

    def linked(self, comment):
        return [i for i, row in self.matrix(comment).rows.items() if row.code and row.evidence]

    def test_the_names_of_the_clauses(self):
        """What is before the contents binds agencies and not code, so it has no clause."""
        self.assertEqual(
            [c.ident for c in tm.clauses("FIPS999-1", STANDARD)],
            [
                "FIPS999-1-1-DEF-1",
                "FIPS999-1-2.1-DEF-1",
                "FIPS999-1-2.2-STEP-1",
                "FIPS999-1-2.2-STEP-2",
                "FIPS999-1-2.2-STEP-3",
                "FIPS999-1-2.3-SHALL-1",
                "FIPS999-1-2.3-SHOULD-1",
            ],
        )

    def test_the_name_of_a_document_can_have_its_revision(self):
        names = [key for _, key in rfc.named("SP 800-90Ar1 sec 9, SP 800-108r1 sec 4.1 and SP 800-38B sec 6.2")]
        self.assertEqual(names, ["SP800-90A", "SP800-108", "SP800-38B"])

    def test_contents_with_no_title_are_contents(self):
        """FIPS 202 has its contents after the title page, and no line says so."""
        front, entries, body = STANDARD.replace("CONTENTS\n", "").partition("1. INTRODUCTION\n2. METHOD\n2.1 Padding\n")
        rest, first, body = body.partition("1. INTRODUCTION\n")
        listed = "".join("%s ........ %d\n" % (line, at) for at, line in enumerate((entries + rest).splitlines(), 1))
        clauses = tm.clauses("FIPS999-1", front + listed + first + body)
        self.assertEqual([c.ident for c in clauses], [c.ident for c in tm.clauses("FIPS999-1", STANDARD)])

    def numbers(self, text):
        return [number for number, _ in tracedoc.sections(text)]

    def test_contents_that_leave_out_one_level(self):
        """SP 800-90C has 2.4.1 in its contents, and not 2.4. The text of a section starts on the next line."""
        text = (
            "Contents\n1. INTRODUCTION\n2. METHOD\n2.2.1. Rounds\n1. INTRODUCTION\nA method.\n\n2. METHOD\n"
            "2.1. Padding\nAppend one bit.\n2.2. Computation\nDo this:\n2.3 If (status is bad), then return it.\n"
            "2.3 (status, bits) = Get_bits(64,\n128)\n2.2.1. Rounds\nDo a round.\n"
        )
        self.assertEqual(self.numbers(text), ["0", "1", "2", "2.1", "2.2", "2.2.1"])

    def test_a_title_with_no_letter_is_no_heading(self):
        """The formula of a step can have no letter that the text of the PDF gives."""
        text = "Contents\n1. INTRODUCTION\n2. METHOD\n1. INTRODUCTION\nDo this:\n2. =+-\n\n2. METHOD\nA method.\n"
        self.assertEqual(self.numbers(text), ["0", "1", "2"])
        self.assertIn("=+-", tracedoc.sections(text)[1][1])

    def test_a_step_after_the_last_chapter_is_no_chapter(self):
        """The contents of SP 800-90B end with chapter 6, and an algorithm in it has a step 7."""
        text = "Contents\n1. INTRODUCTION\n2. METHOD\n1. INTRODUCTION\nA method.\n2. METHOD\nDo this:\n\n3. Compute X\n\nThe end.\n"
        self.assertEqual(self.numbers(text), ["0", "1", "2"])

    def test_a_title_in_lower_case_needs_its_entry(self):
        """SP 800-90B has "6.3.5 t-Tuple Estimate"."""
        text = (
            "Contents\n1 INTRODUCTION ..... 1\n1.1 t-Tuple Estimate ..... 2\n2 METHOD ..... 3\n1 INTRODUCTION\nSee section\n"
            "1.2 of this text.\n1.1 t-Tuple Estimate\nCount them.\n2 METHOD\nA method.\n"
        )
        self.assertEqual(self.numbers(text), ["0", "1", "1.1", "2"])

    def test_a_step_has_its_words(self):
        steps = [c.text for c in tm.clauses("FIPS999-1", STANDARD) if "STEP" in c.ident]
        self.assertEqual(steps[0], "Prepare the schedule from the block of the message.")

    def test_a_step_needs_its_number(self):
        self.assertEqual(self.linked("// FIPS 999-1 sec 2.2, the computation"), [])
        self.assertEqual(self.linked("// FIPS 999-1 sec 2.2 step 2"), ["FIPS999-1-2.2-STEP-2"])
        self.assertEqual(self.linked("// FIPS 999-1 sec 2.2 steps 1 and 3"), ["FIPS999-1-2.2-STEP-1", "FIPS999-1-2.2-STEP-3"])
        self.assertEqual(len(self.linked("// FIPS 999-1 sec 2.2 steps 1 to 3")), 3)

    def test_a_section_with_no_step_and_no_rule_is_one_clause(self):
        self.assertEqual(self.linked("// FIPS 999-1 sec 2.1, the padding"), ["FIPS999-1-2.1-DEF-1"])

    def test_a_rule_needs_its_words(self):
        self.assertEqual(self.linked("// FIPS 999-1 sec 2.3, the value"), [])
        self.assertEqual(
            self.linked('// FIPS 999-1 sec 2.3: "The initial value shall consist of the following words."'), ["FIPS999-1-2.3-SHALL-1"]
        )

    def test_a_step_that_is_not_there_is_a_problem(self):
        matrix = self.matrix("// FIPS 999-1 sec 2.2 step 9")
        self.assertIn("FIPS999-1 has no sec 2.2 step 9", "\n".join(matrix.problems()))

    # FIPS 203, FIPS 204 and FIPS 205 give their algorithms in this form, with an empty line that has a number.
    ALGORITHMS = STANDARD.replace(
        "2.3 Initial Value\nThe initial",
        "Algorithm 7 begins with the seed, and\nAlgorithm 7 Expand(x)\nInput: a seed x.\n1: y = x\n2:\n3: for i from 0 to 7 do\n"
        "4: y = y + i,\nas a word\n5: return y\nThe value y is secret.\nAlgorithm 8 Shrink(y)\n1: return y\n"
        "2.3 Initial Value\nThe initial",
    )

    def test_an_algorithm_has_its_own_steps(self):
        found = {c.ident: c.text for c in tm.clauses("FIPS999-1", self.ALGORITHMS)}
        steps = {ident[len("FIPS999-1-2.2-") :]: text for ident, text in found.items() if "-ALG-" in ident}
        self.assertEqual(
            steps,
            {
                "ALG-7-STEP-1": "y = x",
                "ALG-7-STEP-2": "",
                "ALG-7-STEP-3": "for i from 0 to 7 do",
                "ALG-7-STEP-4": "y = y + i, as a word",
                "ALG-7-STEP-5": "return y",
                "ALG-8-STEP-1": "return y",
            },
        )
        self.assertIn("FIPS999-1-2.2-STEP-3", found)

    def algorithm(self, comment):
        source = "%s\nint f(void)\n{\n    return 1;\n}\n" % comment
        test = "%s\nvoid test_f(void)\n{\n    TEST(f());\n}\n" % comment
        tree = [("src/unit.c", source), ("test/unit/test_unit/test_unit.c", test)]
        matrix = tm.Matrix({"FIPS999-1": self.ALGORITHMS}, tree, tm.Register())
        return matrix, [i for i, row in matrix.rows.items() if row.code and row.evidence]

    def test_a_citation_names_the_algorithm(self):
        self.assertEqual(self.algorithm("// FIPS 999-1 sec 2.2 step 1")[1], ["FIPS999-1-2.2-STEP-1"])
        self.assertEqual(self.algorithm("// FIPS 999-1 sec 2.2 Algorithm 8 step 1")[1], ["FIPS999-1-2.2-ALG-8-STEP-1"])
        self.assertEqual(len(self.algorithm("// FIPS 999-1 sec 2.2 Algorithm 7 steps 1 to 3 and 5")[1]), 4)
        self.assertEqual(self.algorithm("// FIPS 999-1 sec 2.2 Algorithm 7, the expansion")[1], [])
        both = "// FIPS 999-1 sec 2.2 Algorithm 7 step 1, sec 2.2 Algorithm 8 step 1 and sec 2.2 step 2"
        self.assertEqual(
            sorted(self.algorithm(both)[1]), ["FIPS999-1-2.2-ALG-7-STEP-1", "FIPS999-1-2.2-ALG-8-STEP-1", "FIPS999-1-2.2-STEP-2"]
        )

    def test_an_algorithm_that_is_not_there_is_a_problem(self):
        for words in ("sec 2.2 Algorithm 8 step 2", "sec 2.2 Algorithm 9 step 1", "sec 2.2 Algorithm 9", "sec 2.1 Algorithm 7"):
            problems = "\n".join(self.algorithm("// FIPS 999-1 %s" % words)[0].problems())
            self.assertIn("FIPS999-1 has no %s" % words, problems)
        self.assertNotIn("has no sec", "\n".join(self.algorithm("// FIPS 999-1 sec 2.2 Algorithm 7")[0].problems()))

    def test_a_section_out_of_scope(self):
        matrix = self.matrix("// nothing")
        matrix.register.reasons["section"]["FIPS999-1-2.2"] = "the library has no such method"
        self.assertEqual(matrix.decision(matrix.rows["FIPS999-1-2.2-STEP-1"]), "out of scope")

    def test_the_vectors_are_evidence(self):
        comment = "// FIPS 999-1 sec 2.1, the padding"
        tree = [("src/unit.c", comment + "\nint f(void)\n{\n    return 1;\n}\n")]
        tree.append(("test/acvp/acvp_run.c", comment + "\nstatic int acvp_f(void)\n{\n    return f();\n}\n\nint main(void)\n{\n    return 0;\n}\n"))
        matrix = tm.Matrix({"FIPS999-1": STANDARD}, tree, tm.Register())
        self.assertEqual(matrix.rows["FIPS999-1-2.1-DEF-1"].evidence, ["acvp_run.acvp_f"])


class Prove(unittest.TestCase):
    """--prove puts each fault into the tree, and lists the ones that the gate does not name."""

    def matrix(self):
        comment = '// RFC 9999 sec 2: "A host MUST discard a frame that has a bad checksum."'
        matrix = tm.Matrix({"9999": DOCUMENT}, files(comment + "\nint f(void)\n{\n    return 1;\n}\n"), tm.Register())
        matrix.record()
        return matrix

    def test_a_gate_that_sees_each_fault(self):
        count, blind = self.matrix().prove()
        self.assertEqual(blind, [])
        self.assertGreaterEqual(count, 4)

    def test_a_hash_that_never_changes_is_found(self):
        matrix = self.matrix()
        kept = tracecode.digest
        tracecode.digest = lambda texts: "0" * 12
        try:
            _, blind = matrix.prove()
        finally:
            tracecode.digest = kept
        self.assertIn("src/unit.c:f", "\n".join(blind))

    def test_a_gate_that_never_complains_is_found(self):
        matrix = self.matrix()
        matrix.link_problems = lambda: []
        _, blind = matrix.prove()
        self.assertIn(CHECKSUM, "\n".join(blind))

    def test_a_tree_with_no_link_proves_nothing(self):
        matrix = tm.Matrix({"9999": DOCUMENT}, files("int f(void)\n{\n    return 1;\n}\n"), tm.Register())
        with self.assertRaises(SystemExit):
            matrix.prove()


class Builds(unittest.TestCase):
    """The measurements of two builds are one: a feature that is on takes the code of its replacement out."""

    def test_what_two_builds_give(self):
        whole = tracecover.merged(
            [
                {"entered": {"t.a": ["f"], "t.b": ["f"]}, "functions": {"f": [3, 4], "g": [2, 2]}},
                {"entered": {"t.a": ["h"], "t.c": ["h"]}, "functions": {"f": [4, 4], "h": [1, 2]}},
            ]
        )
        self.assertEqual(whole["entered"], {"t.a": ["f", "h"], "t.b": ["f"], "t.c": ["h"]})
        self.assertEqual(whole["functions"], {"f": [4, 4], "g": [2, 2], "h": [1, 2]})

    def test_a_reader_that_comes_during_the_first_one_has_each_word(self):
        """Two measurements run at the same time, and each one asks for the users of a macro."""
        source = "#define LIMIT 4\nint one(void)\n{\n    return 1;\n}\nint two(void)\n{\n    return LIMIT;\n}\n"
        tree = tm.Tree([("src/unit.c", source)])
        token, seen = tracecode.TOKEN, []

        class Second:
            """The second reader asks when the first one has one part of the words."""
            calls = 0

            def findall(self, text):
                self.calls += 1
                if self.calls == 2:
                    seen.append(tree.executes(["src/unit.c:LIMIT"]))
                return token.findall(text)

        with mock.patch.object(tracecode, "TOKEN", Second()):
            first = tree.executes(["src/unit.c:LIMIT"])
        self.assertEqual(seen, [{"src/unit.c:two"}])
        self.assertEqual(first, {"src/unit.c:two"})

    def test_one_gcovr_runs_at_a_time(self):
        """It writes its files in the directory that it runs in, and each measurement has the same one."""
        inside, most = [], []

        def run(*_, **__):
            inside.append(1)
            most.append(len(inside))
            time.sleep(0.05)
            inside.pop()
            return mock.Mock(returncode=0, stdout=b"{}")

        with mock.patch.object(tracecover.subprocess, "run", run):
            with concurrent.futures.ThreadPoolExecutor(3) as pool:
                self.assertEqual(list(pool.map(lambda build: tracecover.report_of(build, "."), "abc")), [{}] * 3)
        self.assertEqual(most, [1, 1, 1])

    def test_the_state_of_a_case(self):
        self.assertEqual(tracecover.state("test_a", 0, "1 Tests 0 Failures 0 Ignored \nOK\n"), "passed")
        self.assertEqual(tracecover.state("test_a", 0, "1 Tests 0 Failures 1 Ignored \nOK\n"), "not run")
        self.assertEqual(tracecover.state("test_a", 0, "0 Tests 0 Failures 0 Ignored \nOK\n"), "not run")
        self.assertEqual(tracecover.state("test_a", 1, "1 Tests 1 Failures 0 Ignored \nFAIL\n"), "failed")
        self.assertEqual(tracecover.state("test_a", -11, ""), "failed")


class OneCase(unittest.TestCase):
    """What tracecover.py accepts as one case that ran and passed."""

    def test_a_gcovr_that_stops_has_its_reason_in_the_error(self):
        told = subprocess.CompletedProcess([], 64, b"", b"(ERROR) a reason\n")
        with mock.patch.object(tracecover.subprocess, "run", return_value=told) as run:
            with self.assertRaisesRegex(SystemExit, "64.*a reason"):
                tracecover.report_of("build", "root")
        # The vectors run a rotation more than 2^32 times, which gcovr takes for a fault of gcov.
        self.assertIn("--gcov-suspicious-hits-threshold=0", run.call_args.args[0])

    def test_a_gcov_that_stops_has_the_case_and_its_reason_in_the_error(self):
        with tempfile.TemporaryDirectory() as build:
            def ran(_, name, extra, __):
                os.makedirs(extra["GCOV_PREFIX"])
                open(os.path.join(extra["GCOV_PREFIX"], "unit.c.gcda"), "wb").close()
                return "passed", ""

            told = subprocess.CompletedProcess([], 3, b"", b"a reason\n")
            with mock.patch.object(tracecover, "run_case", ran), mock.patch.object(tracecover.os, "symlink"):
                with mock.patch.object(tracecover.subprocess, "run", return_value=told):
                    with self.assertRaisesRegex(SystemExit, "3 for test_a.case.*a reason"):
                        tracecover.counts_of(build, ".", "test_a.case", {"header": True, "files": set()})

    def test_the_report_of_gcovr(self):
        told = subprocess.CompletedProcess([], 0, b'{"files": []}', b"")
        with mock.patch.object(tracecover.subprocess, "run", return_value=told):
            self.assertEqual(tracecover.report_of("build", "root"), {"files": []})

    def test_the_words_of_unity(self):
        self.assertTrue(tracecover.passed("test_a", 0, "-----\n1 Tests 0 Failures 0 Ignored \nOK\n"))
        self.assertFalse(tracecover.passed("test_a", 0, "-----\n0 Tests 0 Failures 0 Ignored \nOK\n"))
        self.assertFalse(tracecover.passed("test_a", 0, "-----\n1 Tests 0 Failures 1 Ignored \nOK\n"))
        self.assertFalse(tracecover.passed("test_a", 0, "-----\n11 Tests 0 Failures 0 Ignored \nOK\n"))
        self.assertFalse(tracecover.passed("test_a", 1, "-----\n1 Tests 0 Failures 0 Ignored \nOK\n"))

    def test_the_words_of_the_vectors(self):
        self.assertTrue(tracecover.passed("acvp_run", 0, "229 checks, 0 failed\n"))
        self.assertFalse(tracecover.passed("acvp_run", 0, "0 checks, 0 failed\n"))
        self.assertFalse(tracecover.passed("acvp_run", 0, "229 checks, 1 failed\n"))


class Names(unittest.TestCase):
    """The names of the documents in a comment."""

    def test_each_form(self):
        text = "RFC 9293, RFC1122, FIPS 180-4, FIPS PUB 197, NIST SP 800-38B, SP 800-90A Rev. 1 and SP32"
        self.assertEqual([n for _, n in rfc.named(text)], ["9293", "1122", "FIPS180-4", "FIPS197", "SP800-38B", "SP800-90A"])


class Faults(unittest.TestCase):
    """The fault that empties a function."""

    def test_a_function_returns_at_once_with_each_value(self):
        text = "static embed_bool f(int a)\n{\n    return g(a);\n}\n"
        self.assertEqual(
            [t.split("\n")[2] for t in tracemutate.faults(text, "f")],
            ["    return (embed_bool){0};", "    return (embed_bool)1;"],
        )

    def test_a_function_with_no_value_and_one_with_a_pointer_have_one_fault(self):
        self.assertIn("{\n    return ;\n", tracemutate.faults("void f(int a,\n       int b)\n{\n    g();\n}\n", "f")[0])
        self.assertIn("{\n    return 0;\n", tracemutate.faults("const T *f(void)\n{\n    return g();\n}\n", "f")[0])

    def test_a_call_or_a_prototype_is_no_function_to_empty(self):
        self.assertEqual(tracemutate.faults("int f(int a);\nint h(void)\n{\n    return f(1);\n}\n", "f"), [])

    def test_each_definition_of_a_function_goes_empty(self):
        text = "#if A\nstatic void f(int a)\n{\n    g(a);\n}\n#else\nstatic void f(int b)\n{\n    h(b);\n}\n#endif\n"
        (fault,) = tracemutate.faults(text, "f")
        self.assertIn("{\n    return ;\n    g(a);\n", fault)
        self.assertIn("{\n    return ;\n    h(b);\n", fault)

    def test_a_suite_that_compiles_a_file_itself_has_the_fault_in_that_copy(self):
        with tempfile.TemporaryDirectory() as root:
            build = os.path.join(root, "build")
            work = os.path.join(build, "work")
            os.makedirs(work)
            own = "test/CMakeFiles/test_a.dir/__/src/a.c.o"
            sources = [("src/a.c", "CMakeFiles/idemip.dir/src/a.c.o", []), ("src/a.c", own, ["-DENGINE=1"])]
            with open(os.path.join(build, "compile_commands.json"), "w", encoding="utf-8") as out:
                json.dump([{"directory": build, "file": os.path.join(root, source),
                            "arguments": ["cc", *flags, "-o", target, "-c", os.path.join(root, source)]}
                           for source, target, flags in sources], out)
            with mock.patch("os.getcwd", return_value=root):
                made = tracemutate.Build(build)
            for suite, copies in (("test_a", [own]), ("test_b", [])):
                made.link[suite] = ["cc", "-o", "test/" + suite, *copies, "libidemip.a"]
                with mock.patch("subprocess.run", return_value=mock.Mock(returncode=0)) as run:
                    objects = made.objects("src/a.c", "int a;\n", work)
                    self.assertIsNotNone(made.suite(suite, "src/a.c", objects, work))
                commands = [one.args[0] for one in run.call_args_list]
                faulty = [w for w in commands[-1] if w.endswith("a.c.o")]
                self.assertEqual(len(faulty), 1, "the link has one copy of the file")
                self.assertNotIn(own, commands[-1])
                compiled = [one for one in commands[:-1] if faulty[0] in one]
                self.assertEqual("-DENGINE=1" in compiled[0], suite == "test_a", "the copy has the options of its target")
                self.assertTrue(compiled[0][-1].startswith(work), "the copy has the fault")


if __name__ == "__main__":
    unittest.main()
