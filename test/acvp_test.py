#!/usr/bin/env python3
# idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The cases of test/acvp/acvp.py. A correct engine must pass, and each kind of wrong engine must fail.

The engine here is hashlib and hmac, which know nothing of src/. So these cases test the reader and the comparison.
"""
import hashlib
import hmac
import http.server
import os
import subprocess
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "acvp"))
import acvp  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
BUILD = os.path.join(os.path.dirname(HERE), "build")
os.makedirs(BUILD, exist_ok=True)
MESSAGE = b"abc"
MANIFEST = """# a comment
[file]
one.json %s https://example.invalid/one.json

[run]
acvp_sha256 one.json

[skip]
one.json LDT the entry takes a message in one piece
"""


def engine(op, key, message, chunk, want=0):
    if op == "acvp_sha256":
        return hashlib.sha256(message).digest()
    if op == "acvp_sha1":
        return hashlib.sha1(message).digest()
    if op == "acvp_hmac_sha1":
        return hmac.new(key, message, hashlib.sha1).digest()
    if op == "acvp_sha3_256":
        return hashlib.sha3_256(message).digest()
    if op == "acvp_shake128":
        return hashlib.shake_128(message).digest(want)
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
        whole = hash_file(len=23)
        with self.assertRaises(SystemExit):
            self.failures(whole)

    def test_a_message_whose_length_disagrees_is_refused(self):
        whole = hash_file(len=32)
        with self.assertRaises(SystemExit):
            self.failures(whole)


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
        self.assertEqual(acvp.run("acvp_sha1", acvp.checks(acvp.read_rsp("SHA1Monte.rsp", text), set()), engine), (2, []))

    def test_the_chain_of_sha3_has_one_digest(self):
        last = seed = hashlib.sha3_256(b"seed").digest()
        digests = []
        for _ in range(2):
            for _ in range(1000):
                last = hashlib.sha3_256(last).digest()
            digests.append(last.hex())
        text = "[L = 256]\n\nSeed = %s\n\nCOUNT = 0\nMD = %s\n\nCOUNT = 1\nMD = %s\n" % ((seed.hex(),) + tuple(digests))
        found = acvp.checks(acvp.read_rsp("a/SHA3_256Monte.rsp", text), set())
        self.assertEqual(acvp.run("acvp_sha3_256", found, engine), (2, []))
        # The chain of SHA-2 over the same file is a different one.
        found = acvp.checks(acvp.read_rsp("a/SHA256Monte.rsp", text), set())
        self.assertEqual(len(acvp.run("acvp_sha3_256", found, engine)[1]), 2)

    def xof(self, low, high):
        """A file of the Monte Carlo test of SHAKE128 with two results."""
        seed = bytes(range(16))
        lines = ["[Minimum Output Length (bits) = %d]" % (low * 8), "[Maximum Output Length (bits) = %d]" % (high * 8), ""]
        lines += ["Msg = %s" % seed.hex(), ""]
        out, size = seed, high
        for count in range(2):
            for _ in range(1000):
                used = size
                out = hashlib.shake_128(out[:16].ljust(16, b"\x00")).digest(size)
                size = low + (out[-2] * 256 + out[-1]) % (high - low + 1)
            lines += ["COUNT = %d" % count, "Outputlen = %d" % (used * 8), "Output = %s" % out.hex(), ""]
        return "\n".join(lines)

    def test_the_chain_of_shake_takes_its_length_from_the_output(self):
        for low, high in ((16, 140), (2, 20)):  # an output below 128 bits gets zeros behind it
            found = acvp.checks(acvp.read_rsp("SHAKE128Monte.rsp", self.xof(low, high)), set())
            self.assertEqual(acvp.run("acvp_shake128", found, engine), (2, []))
            self.assertEqual(acvp.blind("acvp_shake128", found, engine), [])

            def fixed(op, key, message, chunk, want=0):
                return engine(op, key, message, chunk, high)

            self.assertEqual(len(acvp.run("acvp_shake128", found, fixed)[1]), 2)


class TextForm(unittest.TestCase):
    def test_an_output_of_each_length(self):
        text = "[Input Length = 24]\n\nCOUNT = 0\nOutputlen = 40\nMsg = 616263\nOutput = %s\n" % hashlib.shake_128(MESSAGE).hexdigest(5)
        found = acvp.checks(acvp.read_rsp("SHAKE128VariableOut.rsp", text), set())
        self.assertEqual(acvp.run("acvp_shake128", found, engine), (1, []))
        self.assertEqual(len(acvp.run("acvp_shake128", found, lambda *a: engine(*a[:4], 200))[1]), 1)
        wrong = text.replace("Outputlen = 40", "Outputlen = 48")
        with self.assertRaises(SystemExit):
            acvp.read_rsp("SHAKE128VariableOut.rsp", wrong)

    def test_each_message(self):
        text = "#  CAVS 11.0\n[L = 20]\n\nLen = 0\nMsg = 00\nMD = %s\n\nLen = 24\nMsg = 616263\nMD = %s\n" % (
            hashlib.sha1(b"").hexdigest(),
            hashlib.sha1(MESSAGE).hexdigest(),
        )
        self.assertEqual(acvp.run("acvp_sha1", acvp.checks(acvp.read_rsp("SHA1ShortMsg.rsp", text), set()), engine), (2, []))

    def test_a_file_with_no_message_is_refused(self):
        with self.assertRaises(SystemExit):
            acvp.run("acvp_sha1", acvp.checks(acvp.read_rsp("SHA1ShortMsg.rsp", "#  CAVS 11.0\n[L = 20]\n"), set()), engine)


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
        wrong = (MANIFEST % ("a" * 64)).replace(" the entry takes a message in one piece", "")
        with self.assertRaises(SystemExit):
            acvp.read_manifest(wrong)

    def test_a_file_that_no_entry_runs_is_refused(self):
        wrong = (MANIFEST % ("a" * 64)).replace("acvp_sha256 one.json", "")
        with self.assertRaises(SystemExit):
            acvp.read_manifest(wrong)

    def test_the_digest_of_a_file_must_agree(self):
        with self.assertRaises(SystemExit):
            acvp.verified("one.json", b"octets", "a" * 64)
        self.assertEqual(acvp.verified("one.json", b"octets", hashlib.sha256(b"octets").hexdigest()), b"octets")


class Refusing(http.server.BaseHTTPRequestHandler):
    """A server that refuses the first requests, as one with a limit of its rate does."""

    refusals = 0
    asked = 0

    def do_GET(self):
        Refusing.asked += 1
        refused = Refusing.asked <= Refusing.refusals
        self.send_response(429 if refused else 200)
        self.end_headers()
        self.wfile.write(b"" if refused else MESSAGE)

    def log_message(self, *_):
        """The cases read the count, and the terminal needs no line for each request."""


class Fetch(unittest.TestCase):
    def setUp(self):
        self.server = http.server.HTTPServer(("127.0.0.1", 0), Refusing)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.place = tempfile.TemporaryDirectory(dir=BUILD)
        self.path = os.path.join(self.place.name, "one.json")
        Refusing.asked = 0

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.place.cleanup()

    def fetch(self, refusals, digest):
        Refusing.refusals = refusals
        script = os.path.join(HERE, "acvp", "fetch.cmake")
        url = "http://127.0.0.1:%u/one.json" % self.server.server_address[1]
        named = {"WAITS": "1;1", "URL": url, "PATH": self.path, "SHA256": digest}
        command = ["cmake"] + ["-DIDEMIP_FETCH_%s=%s" % one for one in named.items()] + ["-P", script]
        return subprocess.run(command, capture_output=True, check=False).returncode

    def test_a_refused_download_goes_again(self):
        self.assertEqual(self.fetch(2, hashlib.sha256(MESSAGE).hexdigest()), 0)
        self.assertEqual(Refusing.asked, 3)
        with open(self.path, "rb") as handle:
            self.assertEqual(handle.read(), MESSAGE)

    def test_a_server_that_always_refuses_is_an_error(self):
        self.assertNotEqual(self.fetch(9, hashlib.sha256(MESSAGE).hexdigest()), 0)
        self.assertEqual(Refusing.asked, 3)
        self.assertEqual(os.listdir(self.place.name), [])

    def test_a_wrong_digest_is_an_error_at_once(self):
        self.assertNotEqual(self.fetch(0, hashlib.sha256(b"other").hexdigest()), 0)
        self.assertEqual(Refusing.asked, 1)
        self.assertEqual(os.listdir(self.place.name), [])

    def test_a_file_that_is_there_needs_no_download(self):
        with open(self.path, "wb") as handle:
            handle.write(MESSAGE)
        self.assertEqual(self.fetch(0, hashlib.sha256(MESSAGE).hexdigest()), 0)
        self.assertEqual(Refusing.asked, 0)


if __name__ == "__main__":
    unittest.main()
