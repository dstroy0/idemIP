#!/usr/bin/env python3
# idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The proof of tools/dev_env/manifest.py: each kind of defect goes into a small repository, and the check must name it.

The repository and its two keys are of this run alone.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "tools", "dev_env"))
import manifest  # noqa: E402


class Manifest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.top = tempfile.mkdtemp(prefix="manifest-")
        cls.ring = os.path.join(cls.top, "ring")
        os.mkdir(cls.ring, 0o700)
        cls.before = os.environ.get("GNUPGHOME")
        os.environ["GNUPGHOME"] = manifest.for_gpg(cls.ring)
        cls.keys = [cls.key("one"), cls.key("two")]

    @classmethod
    def tearDownClass(cls):
        subprocess.run(["gpgconf", "--kill", "all"], check=False)
        if cls.before is None:
            del os.environ["GNUPGHOME"]
        else:
            os.environ["GNUPGHOME"] = cls.before
        shutil.rmtree(cls.top, ignore_errors=True)

    @classmethod
    def key(cls, name):
        cls.call(["gpg", "--batch", "--passphrase", "", "--quick-generate-key", name + "@example.invalid", "ed25519", "sign"], cls.top)
        rows = cls.call(["gpg", "--batch", "--with-colons", "--list-keys", name + "@example.invalid"], cls.top).splitlines()
        return [row.split(":")[9] for row in rows if row.startswith("fpr:")][0]

    @staticmethod
    def call(command, root):
        done = subprocess.run(command, cwd=root, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
        if done.returncode != 0:
            raise RuntimeError(done.stdout.decode("utf-8", "replace"))
        return done.stdout.decode("utf-8")

    def setUp(self):
        self.root = tempfile.mkdtemp(dir=self.top)
        self.call(["git", "init", "-q"], self.root)
        self.put("src/a.c", "int a;\n")
        self.put("b.txt", "b\n")
        self.put(manifest.KEY, self.call(["gpg", "--armor", "--export", self.keys[0]], self.root))
        self.call(["git", "add", "-A"], self.root)
        self.call(["git", "update-index", "--add", "--cacheinfo", "160000," + "1" * 40 + ",deps/x"], self.root)
        manifest.write(self.root, self.keys[0])

    def put(self, name, text):
        path = os.path.join(self.root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)

    def text(self):
        with open(os.path.join(self.root, manifest.NAME), encoding="utf-8") as handle:
            return handle.read()

    def faults(self):
        return manifest.check(self.root, self.keys[0])

    def test_a_tree_and_its_manifest_agree(self):
        self.assertEqual(self.faults(), [])
        self.assertIn("# deps/x\t" + "1" * 40 + "\n", self.text())
        self.assertEqual(self.text().count("\n"), 4)

    def test_the_command_of_the_auditor(self):
        rows = [row.split("\t") for row in self.text().splitlines() if not row.startswith("#")]
        listed = "".join("%s  %s\n" % (row[0], row[2]) for row in rows)
        done = subprocess.run(["sha256sum", "-c", "--quiet"], cwd=self.root, input=listed.encode(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
        self.assertEqual((done.returncode, done.stdout), (0, b""))

    def test_a_file_that_changed(self):
        self.put("src/a.c", "int b;\n")
        self.assertEqual(self.faults(), ["src/a.c: not the file of the manifest"])

    def test_a_file_that_went_away(self):
        os.remove(os.path.join(self.root, "b.txt"))
        self.assertEqual(self.faults(), ["b.txt: not the file of the manifest"])

    def test_a_new_file(self):
        self.put("c.txt", "c\n")
        self.call(["git", "add", "c.txt"], self.root)
        self.assertEqual(self.faults(), ["c.txt: the manifest does not have it"])

    def test_a_line_with_no_file(self):
        self.call(["git", "rm", "-q", "--cached", "b.txt"], self.root)
        self.assertEqual(self.faults(), ["b.txt: the manifest has it, and the tree does not"])

    def test_a_submodule_at_a_different_commit(self):
        self.call(["git", "update-index", "--cacheinfo", "160000," + "2" * 40 + ",deps/x"], self.root)
        self.assertEqual(self.faults(), ["deps/x: not the file of the manifest"])

    def test_a_file_and_its_line_that_changed_together(self):
        self.put("b.txt", "changed\n")
        self.call(["git", "add", "b.txt"], self.root)
        with open(os.path.join(self.root, manifest.NAME), "w", encoding="utf-8", newline="\n") as handle:
            handle.write(manifest.of_index(self.root))
        self.assertEqual(self.faults(), ["manifest.tsv.asc: the signature is not good"])

    def test_a_signature_of_a_different_key(self):
        self.put(manifest.KEY, self.call(["gpg", "--armor", "--export", self.keys[1]], self.root))
        self.call(["git", "add", "-A"], self.root)
        manifest.write(self.root, self.keys[1])
        self.assertEqual(self.faults(), ["manifest.tsv.asc: the signature is of a different key, " + self.keys[1]])

    def test_no_manifest_no_signature_and_no_key(self):
        os.remove(os.path.join(self.root, manifest.SIGNATURE))
        self.assertEqual(self.faults(), ["manifest.tsv.asc: not in the tree"])
        os.remove(os.path.join(self.root, manifest.NAME))
        self.assertEqual(self.faults(), ["manifest.tsv: not in the tree"])

    def test_the_index_and_not_the_working_file(self):
        self.put("b.txt", "staged\n")
        self.call(["git", "add", "b.txt"], self.root)
        self.put("b.txt", "not staged\n")
        manifest.write(self.root, self.keys[0])
        self.assertIn(manifest.line("b.txt", b"staged\n"), self.text())

    def test_no_key_to_sign_with_stops_the_commit(self):
        with self.assertRaises(SystemExit):
            manifest.write(self.root, "0" * 40)

    def test_a_directory_of_evidence(self):
        top = os.path.join(self.root, "src")
        manifest.main(["--of", top])
        with open(os.path.join(top, manifest.NAME), encoding="utf-8") as handle:
            self.assertEqual(handle.read(), manifest.line("a.c", b"int a;\n") + "\n")
        empty = tempfile.mkdtemp(dir=self.top)
        with self.assertRaises(SystemExit):
            manifest.main(["--of", empty])


if __name__ == "__main__":
    unittest.main()
