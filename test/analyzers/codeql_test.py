#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The cases of test/analyzers/codeql.py, with reports that this file writes. They need no analyzer."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

import codeql

RULE = "cpp/one"


def report(results, names=(RULE,), packs=True):
    driver, pack = {"name": "CodeQL"}, {"name": "queries", "rules": [{"id": name} for name in names]}
    if not packs:
        driver, pack = dict(driver, rules=pack["rules"]), {"name": "queries"}
    return {"runs": [{"tool": {"driver": driver, "extensions": [pack]}, "results": [
        {"ruleId": rule, "message": {"text": "a text\nof two lines"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": path}, "region": {"startLine": line} if line else {}}}]}
        for rule, path, line in results]}]}


class Tree(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()

    def put(self, name, text):
        path = os.path.join(self.root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text if isinstance(text, str) else json.dumps(text))


class Reports(Tree):
    def gate(self):
        """The exit code of the gate over the directory, and what it printed."""
        text, before = io.StringIO(), sys.argv
        sys.argv = ["codeql.py", "alerts", self.root]
        try:
            with contextlib.redirect_stdout(text):
                return codeql.main(), text.getvalue()
        finally:
            sys.argv = before

    def test_no_alert(self):
        for packs in (True, False):
            self.put("cpp.sarif", report([], packs=packs))
            self.assertEqual(self.gate(), (0, "0 alerts\n"))

    def test_each_alert_stops_the_job(self):
        self.put("cpp.sarif", report([(RULE, "src/a.c", 7)]))
        self.put("deeper/python.sarif", report([(RULE, "tools/b.py", None)]))
        self.assertEqual(self.gate(), (1, "src/a.c:7: cpp/one: a text of two lines\ntools/b.py:1: cpp/one: a text of two lines\n2 alerts\n"))

    def test_a_directory_with_no_report(self):
        code, text = self.gate()
        self.assertEqual(code, 1)
        self.assertIn("has no SARIF file", text)

    def test_an_analysis_with_no_query(self):
        self.put("cpp.sarif", report([], names=()))
        code, text = self.gate()
        self.assertEqual(code, 1)
        self.assertIn("an analysis with no query", text)


class Marks(Tree):
    def test_the_marks_of_a_corpus(self):
        self.put("a.c", "one\ntwo; // finds: cpp/one\n// silent: cpp/two\n")
        self.put(".github/workflows/b.yml", "x: 1 # finds: actions/one\n")
        self.assertEqual(codeql.marks(self.root), {("cpp/one", "a.c", 2), ("actions/one", ".github/workflows/b.yml", 1)})

    def test_a_corpus_with_no_mark(self):
        self.put("a.c", "one\n")
        with self.assertRaises(codeql.Refused):
            codeql.marks(self.root)

    def test_what_the_analyzer_missed_and_what_it_added(self):
        want = {("cpp/one", "a.c", 2), ("cpp/two", "a.c", 5)}
        self.assertEqual(codeql.compared(want, set(want)), [])
        self.assertEqual(codeql.compared(want, {("cpp/one", "a.c", 2), ("cpp/two", "a.c", 6)}),
                         ["a.c:5: cpp/two does not find this defect", "a.c:6: cpp/two reports a line with no mark"])

    def test_each_language_has_a_corpus(self):
        folder = os.path.join(codeql.ROOT, codeql.HERE)
        self.assertEqual(sorted(name for name in os.listdir(folder) if os.path.isdir(os.path.join(folder, name)) and name != "__pycache__"),
                         sorted(codeql.LANGUAGES))
        for language in codeql.LANGUAGES:
            self.assertTrue(codeql.marks(os.path.join(folder, language)))


class Corpus(Tree):
    """The whole check, with a program in the place of the analyzer."""

    def check(self, results):
        with contextlib.redirect_stdout(io.StringIO()) as text:
            before = codeql.analyzed
            codeql.analyzed = lambda *_: self.root
            try:
                self.put("cpp.sarif", report(results))
                return codeql.corpus("codeql", "cpp"), text.getvalue()
            finally:
                codeql.analyzed = before

    def test_an_analyzer_that_finds_each_defect(self):
        self.assertEqual(self.check(sorted(codeql.marks(os.path.join(codeql.ROOT, codeql.HERE, "cpp"))))[0], 0)

    def test_an_analyzer_that_finds_nothing(self):
        code, text = self.check([])
        self.assertEqual(code, 1)
        self.assertIn("does not find this defect", text)
        self.assertIn("the gate does not stop", text)

    def test_an_analyzer_that_stops(self):
        with self.assertRaises(codeql.Refused):
            codeql.analyzed(sys.executable, "python", tempfile.mkdtemp())


if __name__ == "__main__":
    unittest.main()
