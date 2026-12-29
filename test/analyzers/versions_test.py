#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The cases of tools/dev_env/versions.py, with workflows that this file writes."""
import contextlib
import io
import os
import re
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tools", "dev_env"))
import versions

STEPS = "    steps:\n      - uses: actions/checkout@1\n"
RECORD = "      - run: python3 tools/dev_env/versions.py\n"


class Workflows(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.root, ".github", "workflows"))

    def put(self, text):
        with open(os.path.join(self.root, ".github", "workflows", "one.yml"), "w", encoding="utf-8") as handle:
            handle.write(text)
        return versions.missing(self.root)

    def test_each_job_has_the_step(self):
        self.assertEqual(self.put("on: push\njobs:\n  a:\n" + STEPS + RECORD + "\n  b-c:\n" + STEPS + RECORD), [])

    def test_a_job_with_no_step(self):
        wrong = self.put("on: push\njobs:\n  a:\n" + STEPS + RECORD + "\n  b-c:\n" + STEPS)
        self.assertEqual(len(wrong), 1)
        self.assertIn("one.yml: the job b-c does not record its tools", wrong[0])

    def test_a_job_with_no_tree(self):
        self.assertEqual(self.put("on: push\njobs:\n  a:\n    steps:\n      - uses: actions/deploy-pages@1\n"), [])

    def test_a_tree_with_no_job(self):
        self.assertIn("has no job", versions.missing(self.root)[0])


class Record(unittest.TestCase):
    def main(self, *asked):
        text = io.StringIO()
        with mock.patch.object(sys, "argv", ["versions.py"] + list(asked)), contextlib.redirect_stdout(text):
            return versions.main(), text.getvalue()

    def test_the_version_of_a_tool(self):
        with mock.patch.object(versions.shutil, "which", return_value=sys.executable):
            self.assertRegex(versions.version("python3"), r"^Python %d\.%d" % sys.version_info[:2])
            # This runs the program `1`, which prints nothing.
            with mock.patch.dict(versions.ASKED, {"python3": "-c1"}):
                self.assertEqual(versions.version("python3"), "it gives no version")
        with mock.patch.object(versions.shutil, "which", return_value=None):
            self.assertEqual(versions.version("python3"), "")

    def test_the_summary_of_a_job(self):
        name = os.path.join(tempfile.mkdtemp(), "summary")
        with mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": name}), \
                mock.patch.object(versions, "version", side_effect=lambda tool: "a | 1.2" if tool == "gcc" else ""):
            code, text = self.main()
        self.assertEqual((code, re.sub(" +", " ", text)), (0, "gcc a | 1.2\n"))
        with open(name, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "| Tool | Version |\n| --- | --- |\n| `gcc` | a   1.2 |\n")

    def test_the_gate(self):
        for wrong, code in (([], 0), (["a job"], 1)):
            with mock.patch.object(versions, "missing", return_value=wrong):
                self.assertEqual(self.main("--check")[0], code)

    def test_each_compiler_of_the_harness_is_in_the_list(self):
        folder = os.path.join(versions.ROOT, "test", "harness_build.py")
        with open(folder, encoding="utf-8") as handle:
            text = handle.read()
        named = set(re.findall(r'"((?:gcc|clang|gcov)-\d+)"', text))
        for prefix, emulator in re.findall(r'^    \("\w+", "([\w-]+)", "(\w+)", "[^"]*"\),$', text, re.M):
            named |= {prefix + "-gcc", "qemu-" + emulator}
        self.assertGreater(len(named), 5)
        self.assertEqual(named - set(versions.TOOLS), set())


if __name__ == "__main__":
    unittest.main()
