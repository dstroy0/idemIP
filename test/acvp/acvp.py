#!/usr/bin/env python3
# idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Feeds the validation vectors of NIST to the crypto of src/, and compares each answer.

The vectors are the JSON of the ACVP server, and the text files of the CAVP where the server has no JSON. No vector is
in this tree. manifest.txt has the address and the SHA-256 of each file, a build with IDEMIP_ACVP=ON gets the files, and
this tool refuses a file with another digest.

acvp_run.c calls the entries of src/ and knows no expected value. This tool has the expected values and calls nothing of
src/. One program answers all requests of a run, over its standard input and output.

A group that the library cannot run needs a line with a reason in [skip] of manifest.txt. Without it, the tool stops.
--prove turns one bit of each expected value, and then each comparison must fail.

    python test/acvp/acvp.py --program build/test/acvp_run
    python test/acvp/acvp.py --program build/test/acvp_run --prove
    python test/acvp/acvp.py --program build/test/acvp_run --only acvp_sha1
    python test/acvp/acvp.py --program build/test/acvp_run --only acvp_slh_dsa_sign --long
"""
import argparse
import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import zipfile

import acvp_pqc

HERE = os.path.dirname(os.path.abspath(__file__))
MANIFEST = os.path.join(HERE, "manifest.txt")
CACHE = os.path.join(os.path.dirname(os.path.dirname(HERE)), "build", "acvp")

# The number of each operation in acvp_run.c, and whether it takes a message in parts.
OPERATIONS = {
    "acvp_sha1": (1, True),
    "acvp_sha256": (2, False),
    "acvp_hmac_sha1": (3, True),
    "acvp_aes_cmac": (4, True),
    "acvp_sha224": (5, True),
    "acvp_sha256_parts": (6, True),
    "acvp_sha384": (7, True),
    "acvp_sha512": (8, True),
    "acvp_sha512_224": (9, True),
    "acvp_sha512_256": (10, True),
    "acvp_hmac_sha256": (11, True),
    "acvp_hmac_sha384": (12, True),
    "acvp_hmac_sha512": (13, True),
    "acvp_sha3_224": (14, True),
    "acvp_sha3_256": (15, True),
    "acvp_sha3_384": (16, True),
    "acvp_sha3_512": (17, True),
    "acvp_shake128": (18, True),
    "acvp_shake256": (19, True),
    "acvp_ml_dsa_generate": (32, False),
    "acvp_ml_dsa_sign": (33, False),
    "acvp_ml_dsa_verify": (34, False),
    "acvp_slh_dsa_generate": (35, False),
    "acvp_slh_dsa_sign": (36, False),
    "acvp_slh_dsa_verify": (37, False),
}
# The parts of a message: all of it, single octets, and a length that never agrees with a block.
PARTS = (0, 1, 67)
MONTE_STEPS = 1000


class Check:
    """One comparison. A check with a @p before starts from the answer that the check before it took."""

    def __init__(self, name, key, message, expected, passes, before):
        self.name, self.key, self.message, self.expected, self.passes, self.before = name, key, message, expected, passes, before

    exact = False

    def right(self, answer):
        """Whether the answer has the expected octets at its start. A tag is the first octets of the value.

        The output of SHAKE has the length that the request wants, so with @p exact a longer answer is wrong."""
        if self.exact and len(answer) != len(self.expected):
            return False
        return (len(answer) >= len(self.expected) and answer[: len(self.expected)] == self.expected) == self.passes


class Monte(Check):
    """One result of the Monte Carlo test: 1000 digests, each of the three digests before it.

    The alternate test cuts each message to the length of the first seed, or fills it with zeros. @p size is that length,
    and None in the standard test. In the test of SHA-3, each message is the one digest before it."""

    size = None
    width = 3


class MonteXof(Check):
    """One result of the Monte Carlo test of SHAKE: 1000 outputs. Each message is the first 128 bits of the output before
    it, and the last 16 bits of that output give the next length, between the octets @p low and @p high."""

    low, high = 0, 0
    exact = True


def octets(text, bits, name):
    if bits % 8 != 0:
        raise SystemExit("%s: %d bits are no whole octets, and no [skip] line has the group" % (name, bits))
    # A message of no octet has the text 00 in the files of the CAVP.
    whole = bytes.fromhex(text) if bits else b""
    if len(whole) * 8 != bits:
        raise SystemExit("%s: the message has %d bits, and the file says %d" % (name, len(whole) * 8, bits))
    return whole


def checks(whole, skipped):
    """The checks of one file. @p skipped has the group names that the manifest skips."""
    if whole.get("algorithm") in acvp_pqc.ALGORITHMS:
        return acvp_pqc.checks(whole, Check, skipped)
    out = []
    for group in whole["testGroups"]:
        kind = group["testType"]
        if kind in skipped or "keyLen=%s" % group.get("keyLen") in skipped:
            continue
        version = group.get("mctVersion", "standard")
        if kind not in ("AFT", "MCT") or (kind == "MCT" and version not in ("standard", "alternate", "sha3", "xof")):
            raise SystemExit("group %s has the kind %s, and no [skip] line has it" % (group["tgId"], kind))
        for test in group["tests"]:
            name = "group %s test %s" % (group["tgId"], test["tcId"])
            text = test.get("msg", test.get("message"))
            bits = next(v for v in (test.get("len"), test.get("msgLen"), group.get("msgLen")) if v is not None)
            message = octets(text, int(bits), name)
            if kind == "MCT":
                before = None
                for order, result in enumerate(test["resultsArray"]):
                    one = MonteXof if version == "xof" else Monte
                    before = one("%s result %d" % (name, order), b"", message, bytes.fromhex(result["md"]), True, before)
                    if version == "xof":
                        before.low, before.high = group["low"], group["high"]
                    else:
                        before.size = len(message) if version == "alternate" else None
                        before.width = 1 if version == "sha3" else 3
                    out.append(before)
                continue
            expected = bytes.fromhex(test["md"] if "md" in test else test["mac"])
            if not expected:
                raise SystemExit("%s has no expected value" % name)
            out.append(Check(name, bytes.fromhex(test.get("key", "")), message, expected, test.get("testPassed", True), None))
            out[-1].exact = test.get("exact", False)
    if not out:
        raise SystemExit("the file has no test that runs")
    return out


def read_rsp(member, text):
    """A file of the CAVP for a hash, in the form of the JSON. The name of the file has the hash and the kind of test."""
    file = os.path.basename(member)
    single, monte, last = [], [], {}
    for line in text.splitlines():
        name, equals, value = line.strip("[]").partition(" = ")
        if not equals or line.startswith("#"):
            continue
        last[name.strip()] = value.strip()
        if name.strip() in ("MD", "Output"):
            if "Monte" in file:
                monte.append({"md": value.strip()})
                continue
            bits = int(last["Len"]) if "Len" in last else len(last["Msg"]) * 4
            if name.strip() == "Output" and int(last["Outputlen"]) != len(value.strip()) * 4:
                raise SystemExit("%s: an output does not have the length that the file says" % member)
            test = {"tcId": len(single) + 1, "msg": last["Msg"], "len": bits, "md": value.strip()}
            single.append(dict(test, exact=name.strip() == "Output"))
    groups = []
    if single:
        groups.append({"tgId": 1, "testType": "AFT", "tests": single})
    if monte:
        seed = last.get("Seed", last.get("Msg"))
        test = {"tcId": 1, "msg": seed, "len": len(seed) * 4, "resultsArray": monte}
        group = {"tgId": 2, "testType": "MCT", "tests": [test]}
        if file.startswith("SHA3_"):
            group["mctVersion"] = "sha3"
        elif file.startswith("SHAKE"):
            group["mctVersion"] = "xof"
            group["low"] = int(last["Minimum Output Length (bits)"]) // 8
            group["high"] = int(last["Maximum Output Length (bits)"]) // 8
        groups.append(group)
    return {"testGroups": groups}


def answers(op, check, engine, chained):
    """Each answer that the engine gives for one check: one for each way to divide the message."""
    # A chain goes on from the answer of the engine, as the standard says, and not from the expected value.
    if isinstance(check, MonteXof):
        out, want = chained.get(check.before, (check.message, check.high))
        for _ in range(MONTE_STEPS):
            out = engine(op, b"", out[:16].ljust(16, b"\x00"), 0, want)
            want = check.low + int.from_bytes(out[-2:], "big") % (check.high - check.low + 1)
        chained[check] = (out, want)
        return [out]
    if isinstance(check, Monte):
        last = [chained.get(check.before, check.message)] * check.width
        for _ in range(MONTE_STEPS):
            message = b"".join(last)
            if check.size is not None:
                message = message[: check.size].ljust(check.size, b"\x00")
            last = last[1:] + [engine(op, b"", message, 0)]
        chained[check] = last[-1]
        return [last[-1]]
    parts = PARTS if OPERATIONS[op][1] else PARTS[:1]
    return [engine(op, check.key, check.message, part, len(check.expected)) for part in parts]


def run(op, checks_of_file, engine, first=False):
    """(count of the checks, name of each check that failed)"""
    wrong, chained = [], {}
    for check in checks_of_file:
        if not all(check.right(answer) for answer in answers(op, check, engine, chained)):
            wrong.append(check.name)
            if first:
                break
    return len(checks_of_file), wrong


def blind(op, checks_of_file, engine):
    """The checks that do not see a turned bit, at each octet of the expected value.

    A check of a tag that must not verify has a wrong value already, so it must fail when the tag becomes the true one."""
    out, chained = [], {}
    for check in checks_of_file:
        got = answers(op, check, engine, chained)
        kept = check.expected
        for at in range(len(kept)):
            check.expected = kept[:at] + bytes([kept[at] ^ 1]) + kept[at + 1 :] if check.passes else got[0][: len(kept)]
            if any(check.right(answer) for answer in got):
                out.append(check.name)
                break
        check.expected = kept
    return out


class Manifest:
    def __init__(self):
        self.files, self.runs, self.skips = {}, {}, {}


def read_manifest(text):
    out, part = Manifest(), None
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            part = line
            continue
        words = line.split(None, 2)
        if part == "[file]" and len(words) == 3:
            out.files[words[0]] = (words[1], words[2])
        elif part == "[run]" and len(words) == 2 and words[0] in OPERATIONS:
            out.runs.setdefault(words[0], []).append(words[1])
        elif part == "[skip]" and len(words) == 3:
            out.skips.setdefault(words[0], {})[words[1]] = words[2]
        else:
            raise SystemExit("manifest.txt: %s %s is not complete" % (part, line))
    used = {name.split(":")[0] for names in out.runs.values() for name in names}
    if used != set(out.files):
        raise SystemExit("manifest.txt: [file] and [run] differ in %s" % " ".join(sorted(used ^ set(out.files))))
    return out


def verified(name, data, digest):
    got = hashlib.sha256(data).hexdigest()
    if got != digest:
        raise SystemExit("%s has the SHA-256 %s, and manifest.txt has %s" % (name, got, digest))
    return data


def load(manifest, name, cache):
    """The content of one file of [run]. FILE.zip:MEMBER is a file in a zip."""
    outer, _, member = name.partition(":")
    path = os.path.join(cache, outer)
    if not os.path.exists(path):
        raise SystemExit("%s is not there. A build with IDEMIP_ACVP=ON gets it" % path)
    with open(path, "rb") as handle:
        data = verified(outer, handle.read(), manifest.files[outer][0])
    if member:
        return read_rsp(member, zipfile.ZipFile(io.BytesIO(data)).read(member).decode("ascii"))
    whole = json.loads(data)
    return whole[1] if isinstance(whole, list) else whole


class Program:
    """acvp_run, which answers each request in its order."""

    def __init__(self, path):
        self.process = subprocess.Popen([path], stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def __call__(self, op, key, message, part, want=0):
        head = struct.pack(">5I", OPERATIONS[op][0], len(key), len(message), part, want)
        self.process.stdin.write(head + key + message)
        self.process.stdin.flush()
        size = self.process.stdout.read(4)
        if len(size) != 4:
            raise SystemExit("%s: acvp_run stopped" % op)
        count = struct.unpack(">I", size)[0]
        if count == 0:
            raise SystemExit("%s: acvp_run refused a request" % op)
        return self.process.stdout.read(count)

    def close(self):
        self.process.stdin.close()
        if self.process.wait() != 0:
            raise SystemExit("acvp_run ended with the code %d" % self.process.returncode)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--program", required=True, help="acvp_run of the build under test")
    ap.add_argument("--cache", default=os.environ.get("IDEMIP_ACVP_CACHE", CACHE), help="where the files of NIST are")
    ap.add_argument("--only", metavar="OP", action="append", choices=sorted(OPERATIONS), help="run this operation alone")
    ap.add_argument("--long", action="store_true", help="also run the signatures that take some minutes")
    ap.add_argument("--first", action="store_true", help="stop at the first failure")
    ap.add_argument("--prove", action="store_true", help="turn a bit of each expected value, and expect each check to fail")
    args = ap.parse_args()
    with open(MANIFEST, encoding="utf-8") as handle:
        manifest = read_manifest(handle.read())
    program = Program(args.program)
    word = "do not see a turned bit" if args.prove else "failed"
    total, bad = 0, 0
    for op, names in manifest.runs.items():
        if args.only and op not in args.only:
            continue
        for name in names:
            skips = manifest.skips.get(name, {})
            if args.long:
                skips = {group: reason for group, reason in skips.items() if not group.startswith("SLH-DSA-")}
            found = checks(load(manifest, name, args.cache), set(skips))
            if args.prove:
                count, wrong = len(found), blind(op, found, program)
            else:
                count, wrong = run(op, found, program, args.first)
            total += count
            bad += len(wrong)
            print("%-15s %-42s %5d checks, %d %s" % (op, name, count, len(wrong), word))
            for one in wrong[:5]:
                print("    " + one)
            if args.first and wrong:
                program.close()
                return 1
            for group, reason in skips.items():
                print("    not run, %s: %s" % (group, reason))
    program.close()
    print("%d checks, %d %s" % (total, bad, word))
    return 1 if bad or not total else 0


if __name__ == "__main__":
    sys.exit(main())
