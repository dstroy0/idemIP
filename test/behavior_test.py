#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The cases of tools/dev_env/behavior.py: what a page has, and each way that a page and the cases can differ.

    python test/behavior_test.py
"""
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools", "dev_env"))
import behavior  # noqa: E402
import tracematrix  # noqa: E402

SUITE = '''// The file.

static int helper(void)
{
    return 0;
}

// A frame with a bad sum goes away | and none is counted <twice>.
//
// RFC 9999 sec 2.1: "A sender MUST count it."
void test_a_bad_frame_is_dropped(void)
{
}

void test_the_count_ends_at_its_limit(void)
{
}
'''
FILES = [("test/unit/arp/test_arp/test_arp.c", SUITE), ("test/integration/test_link/test_link.c", SUITE),
         ("test/support/borrows.h", SUITE), ("src/arp/arp.c", SUITE)]
CLAUSES = {"test_arp.test_a_bad_frame_is_dropped": ["RFC9999-2.1-MUST-1"]}


def register():
    out = tracematrix.Register()
    out.reasons["not-applicable"].update({"RFC1-1-MUST-1": "the library has no radio", "RFC1-1-MUST-2": "the library has no radio",
                                          "RFC1-1-MUST-3": "it is a rule for IANA", "RFC1-1-MUST-4": "the library has no antenna"})
    out.proof["the library has no radio"] = ("test_arp.test_radio", "test_arp.test_radio_is_seen")
    out.text = ["it is a rule for IANA"]
    out.unproven = ["the library has no antenna"]
    return out


class Pages(unittest.TestCase):
    def setUp(self):
        self.pages = behavior.pages(FILES, CLAUSES, register())

    def test_each_area_has_a_page_and_no_other_file_does(self):
        self.assertEqual(sorted(self.pages), ["README.md", "arp.md", "integration.md", "not.md"])

    def test_a_case_is_a_sentence_with_its_comment_and_its_clause(self):
        self.assertIn("| A bad frame is dropped. | A frame with a bad sum goes away \\| and none is counted &lt;twice>. | RFC9999-2.1-MUST-1 |",
                      self.pages["arp.md"])

    def test_a_case_with_no_comment_is_there_too(self):
        self.assertIn("| The count ends at its limit. |  |  |", self.pages["arp.md"])

    def test_a_helper_is_no_behavior(self):
        self.assertNotIn("elper", self.pages["arp.md"])

    def test_a_claim_has_its_case_its_control_and_each_clause(self):
        self.assertIn("| The library has no radio. | `test_arp.test_radio` | `test_arp.test_radio_is_seen` | RFC1-1-MUST-1 RFC1-1-MUST-2 |",
                      self.pages["not.md"])

    def test_the_pattern_of_an_absent_thing_stays_in_its_cell(self):
        decisions = register()
        decisions.proof["the library has no radio"] = ("absent:radio|antenna", "radio_send")
        self.assertIn("| `absent:radio\\|antenna` | `radio_send` |", behavior.pages(FILES, CLAUSES, decisions)["not.md"])

    def test_a_claim_with_no_case_says_so(self):
        text = self.pages["not.md"]
        at = text.index("## Not shown by a case yet: 1")
        self.assertIn("The library has no antenna.", text[at:text.index("## Shown by the words of the rule: 1")])

    def test_the_first_page_counts_the_cases(self):
        self.assertIn("| [arp](arp.md) | 2 |", self.pages["README.md"])


class Differences(unittest.TestCase):
    def setUp(self):
        self.place = tempfile.TemporaryDirectory()
        self.addCleanup(self.place.cleanup)
        for name, text in behavior.pages(FILES, CLAUSES, register()).items():
            with open(os.path.join(self.place.name, name), "w", encoding="utf-8", newline="\n") as out:
                out.write(text)

    def found(self, files=None, clauses=CLAUSES, decisions=None):
        return "\n".join(behavior.differences(behavior.pages(files or FILES, clauses, decisions or register()), self.place.name))

    def test_pages_that_agree_pass(self):
        self.assertEqual(self.found(), "")

    def test_a_case_with_a_new_name_fails(self):
        self.assertIn("arp.md differs", self.found([(p, t.replace("bad_frame_is_dropped", "bad_frame_is_kept")) for p, t in FILES]))

    def test_a_case_that_goes_away_fails(self):
        self.assertIn("arp.md differs", self.found([(p, t[:t.index("void test_the_count")]) for p, t in FILES]))

    def test_a_comment_that_changes_fails(self):
        self.assertIn("arp.md differs", self.found([(p, t.replace("goes away", "stays")) for p, t in FILES]))

    def test_a_clause_that_moves_fails(self):
        self.assertIn("arp.md differs", self.found(clauses={}))

    def test_a_claim_that_loses_its_proof_fails(self):
        decisions = register()
        decisions.proof.clear()
        decisions.unproven.append("the library has no radio")
        self.assertIn("not.md differs", self.found(decisions=decisions))

    def test_a_new_area_and_an_old_page_fail(self):
        with open(os.path.join(self.place.name, "old.md"), "w", encoding="utf-8") as out:
            out.write("# Old\n")
        found = self.found(FILES + [("test/unit/udp/test_udp/test_udp.c", SUITE)])
        self.assertIn("udp.md has no page", found)
        self.assertIn("old.md is a page with no cases", found)

    def test_no_folder_is_no_page(self):
        want = behavior.pages(FILES, CLAUSES, register())
        self.assertEqual(len(behavior.differences(want, os.path.join(self.place.name, "none"))), len(want))


if __name__ == "__main__":
    unittest.main()
