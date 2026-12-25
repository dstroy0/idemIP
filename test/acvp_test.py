#!/usr/bin/env python3
# idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The cases of test/acvp/acvp.py. A correct engine must pass, and each kind of wrong engine must fail.

The engine here is hashlib and hmac, which know nothing of src/. So these cases test the reader and the comparison.
"""
import hashlib
import hmac
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "acvp"))
import acvp  # noqa: E402

MESSAGE = b"abc"
MANIFEST = """# a comment
[file]
one.json %s https://example.invalid/one.json

[run]
acvp_sha256 one.json

[skip]
one.json LDT the entry takes a message in one piece
"""


def engine(op, key, message, chunk):
    if op == "acvp_sha256":
        return hashlib.sha256(message).digest()
    if op == "acvp_sha1":
        return hashlib.sha1(message).digest()
    if op == "acvp_hmac_sha1":
        return hmac.new(key, message, hashlib.sha1).digest()
    raise AssertionError(op)


def hash_file(**change):
    test = {"tcId": 1, "msg": "616263", "len": 24, "md": hashlib.sha256(MESSAGE).hexdigest()}
    test.update(change)
    return {"algorithm": "SHA2-256", "testGroups": [{"tgId": 1, "testType": "AFT", "tests": [test]}]}


def mac_file(passed, tag):
    test = {"tcId": 1, "key": "00", "message": "616263", "mac": tag, "testPassed": passed}
    group = {"tgId": 1, "testType": "AFT", "direction": "ver", "keyLen": 8, "msgLen": 24, "macLen": 80, "tests": [test]}
    return {"algorithm": "HMAC-SHA-1", "testGroups": [group]}


class Read(unittest.TestCase):
    def failures(self, whole, op="acvp_sha256", using=engine, skip=()):
        count, wrong = acvp.run(op, acvp.checks(whole, set(skip)), using)
        return count, len(wrong)

    def test_a_correct_engine_passes(self):
        self.assertEqual(self.failures(hash_file()), (1, 0))

    def test_a_wrong_engine_fails(self):
        self.assertEqual(self.failures(hash_file(), using=lambda *a: bytes(32)), (1, 1))

    def test_an_engine_with_a_short_answer_fails(self):
        self.assertEqual(self.failures(hash_file(), using=lambda *a: engine(*a)[:31]), (1, 1))

    def test_a_message_of_no_octet_ignores_its_text(self):
        whole = hash_file(msg="00", len=0, md=hashlib.sha256(b"").hexdigest())
        self.assertEqual(self.failures(whole), (1, 0))

    def test_a_tag_is_the_first_octets(self):
        tag = hmac.new(b"\x00", MESSAGE, hashlib.sha1).digest()[:10]
        self.assertEqual(self.failures(mac_file(True, tag.hex()), "acvp_hmac_sha1"), (1, 0))
        self.assertEqual(self.failures(mac_file(True, bytes(10).hex()), "acvp_hmac_sha1"), (1, 1))

    def test_a_tag_that_must_not_verify(self):
        tag = hmac.new(b"\x00", MESSAGE, hashlib.sha1).digest()[:10]
        self.assertEqual(self.failures(mac_file(False, bytes(10).hex()), "acvp_hmac_sha1"), (1, 0))
        self.assertEqual(self.failures(mac_file(False, tag.hex()), "acvp_hmac_sha1"), (1, 1))

    def test_a_group_of_an_unknown_kind_is_refused(self):
        whole = hash_file()
        whole["testGroups"][0]["testType"] = "LDT"
        with self.assertRaises(SystemExit):
            self.failures(whole)
        with self.assertRaises(SystemExit):
            self.failures(whole, skip=["LDT"])  # nothing is left to run

    def test_a_message_that_is_not_whole_octets_is_refused(self):
        with self.assertRaises(SystemExit):
            self.failures(hash_file(len=23))

    def test_a_message_whose_length_disagrees_is_refused(self):
        with self.assertRaises(SystemExit):
            self.failures(hash_file(len=32))


class Monte(unittest.TestCase):
    """The chain of SHA in the Monte Carlo test: each message is the last three digests."""

    def chain(self, name, count):
        seed = hashlib.new(name, b"seed").digest()
        start, out = seed, []
        for _ in range(count):
            a = b = c = start
            for _ in range(1000):
                a, b, c = b, c, hashlib.new(name, a + b + c).digest()
            start = c
            out.append(c.hex())
        return seed, out

    def test_the_chain_of_the_json(self):
        seed, digests = self.chain("sha256", 2)
        group = {"tgId": 1, "testType": "MCT", "mctVersion": "standard"}
        group["tests"] = [{"tcId": 1, "msg": seed.hex(), "len": 256, "resultsArray": [{"md": d} for d in digests]}]
        whole = {"algorithm": "SHA2-256", "testGroups": [group]}
        self.assertEqual(acvp.run("acvp_sha256", acvp.checks(whole, set()), engine), (2, []))
        group["tests"][0]["resultsArray"][1]["md"] = digests[0]
        self.assertEqual(len(acvp.run("acvp_sha256", acvp.checks(whole, set()), engine)[1]), 1)

    def test_the_alternate_chain_keeps_the_length_of_the_first_seed(self):
        for size in (200, 40):  # longer than three digests, and shorter
            start, digests = bytes(range(size)), []
            for _ in range(2):
                a = b = c = start
                for _ in range(1000):
                    a, b, c = b, c, hashlib.sha256((a + b + c)[:size].ljust(size, b"\x00")).digest()
                start = c
                digests.append(c.hex())
            group = {"tgId": 1, "testType": "MCT", "mctVersion": "alternate"}
            test = {"tcId": 1, "msg": bytes(range(size)).hex(), "len": size * 8, "resultsArray": [{"md": d} for d in digests]}
            group["tests"] = [test]
            whole = {"algorithm": "SHA2-256", "testGroups": [group]}
            self.assertEqual(acvp.run("acvp_sha256", acvp.checks(whole, set()), engine), (2, []))
            group["mctVersion"] = "standard"
            self.assertEqual(len(acvp.run("acvp_sha256", acvp.checks(whole, set()), engine)[1]), 2)
            group["mctVersion"] = "other"
            with self.assertRaises(SystemExit):
                acvp.checks(whole, set())

    def test_the_chain_of_the_text_form(self):
        seed, digests = self.chain("sha1", 2)
        text = "[L = 20]\r\n\r\nSeed = %s\r\n\r\nCOUNT = 0\r\nMD = %s\r\n\r\nCOUNT = 1\r\nMD = %s\r\n" % ((seed.hex(),) + tuple(digests))
        self.assertEqual(acvp.run("acvp_sha1", acvp.checks(acvp.read_rsp(text), set()), engine), (2, []))


class TextForm(unittest.TestCase):
    def test_each_message(self):
        text = "#  CAVS 11.0\n[L = 20]\n\nLen = 0\nMsg = 00\nMD = %s\n\nLen = 24\nMsg = 616263\nMD = %s\n" % (
            hashlib.sha1(b"").hexdigest(),
            hashlib.sha1(MESSAGE).hexdigest(),
        )
        self.assertEqual(acvp.run("acvp_sha1", acvp.checks(acvp.read_rsp(text), set()), engine), (2, []))

    def test_a_file_with_no_message_is_refused(self):
        with self.assertRaises(SystemExit):
            acvp.run("acvp_sha1", acvp.checks(acvp.read_rsp("#  CAVS 11.0\n[L = 20]\n"), set()), engine)


class Prove(unittest.TestCase):
    """The proof that no comparison is empty: with one bit of each expected value turned, each check must fail."""

    def test_each_check_fails_on_a_turned_bit(self):
        tag = hmac.new(b"\x00", MESSAGE, hashlib.sha1).digest()[:10]
        for op, whole in (("acvp_sha256", hash_file()), ("acvp_hmac_sha1", mac_file(True, tag.hex()))):
            self.assertEqual(acvp.blind(op, acvp.checks(whole, set()), engine), [])

    def test_a_comparison_that_accepts_all_is_found(self):
        class Accepts(acvp.Check):
            def right(self, answer):
                return True

        check = Accepts("1", b"", MESSAGE, hashlib.sha256(MESSAGE).digest(), True, None)
        self.assertEqual(acvp.blind("acvp_sha256", [check], engine), ["1"])


class Manifest(unittest.TestCase):
    def test_the_parts(self):
        manifest = acvp.read_manifest(MANIFEST % ("a" * 64))
        self.assertEqual(manifest.files, {"one.json": ("a" * 64, "https://example.invalid/one.json")})
        self.assertEqual(manifest.runs, {"acvp_sha256": ["one.json"]})
        self.assertEqual(set(manifest.skips["one.json"]), {"LDT"})

    def test_a_skip_has_a_reason(self):
        with self.assertRaises(SystemExit):
            acvp.read_manifest((MANIFEST % ("a" * 64)).replace(" the entry takes a message in one piece", ""))

    def test_a_file_that_no_entry_runs_is_refused(self):
        with self.assertRaises(SystemExit):
            acvp.read_manifest((MANIFEST % ("a" * 64)).replace("acvp_sha256 one.json", ""))

    def test_the_digest_of_a_file_must_agree(self):
        with self.assertRaises(SystemExit):
            acvp.verified("one.json", b"octets", "a" * 64)
        self.assertEqual(acvp.verified("one.json", b"octets", hashlib.sha256(b"octets").hexdigest()), b"octets")


if __name__ == "__main__":
    unittest.main()
