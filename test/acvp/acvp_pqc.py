# idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Reads the NIST files of the signatures after a quantum computer, for acvp.py.

A request has its values as fields in the message: the octets of the field in a word of network byte order, and then the
octets. A long answer is compared by its SHA-256.

The library refuses a hash that is weaker than the parameter set, and it has no entry for the internal forms of FIPS 204
sec 6 and FIPS 205 sec 9. NIST has groups for both. For ML-DSA such a check gives the message representative of FIPS 204
sec 6.2, which this tool makes from the formatted message. For SLH-DSA a weak hash must give a refusal, and [skip] of
manifest.txt has the internal groups.
"""
import hashlib
import struct

HASHES = {
    "SHA2-256": (1, "sha256", 32, 128),
    "SHA2-384": (2, "sha384", 48, 192),
    "SHA2-512": (3, "sha512", 64, 256),
    "SHA2-224": (4, "sha224", 28, 112),
    "SHA2-512/224": (5, "sha512_224", 28, 112),
    "SHA2-512/256": (6, "sha512_256", 32, 128),
    "SHA3-224": (7, "sha3_224", 28, 112),
    "SHA3-256": (8, "sha3_256", 32, 128),
    "SHA3-384": (9, "sha3_384", 48, 192),
    "SHA3-512": (10, "sha3_512", 64, 256),
    "SHAKE-128": (11, "shake_128", 32, 128),
    "SHAKE-256": (12, "shake_256", 64, 256),
}
IDENTIFIER = bytes.fromhex("0609608648016503040200")[:-1]
ML_DSA_SETS = {"ML-DSA-44": (0, 128), "ML-DSA-65": (1, 192), "ML-DSA-87": (2, 256)}
PURE, PREHASH, REPRESENT = 0, 1, 2


def octets(test, name):
    return bytes.fromhex(test.get(name) or "")


def fields(*values):
    return b"".join(struct.pack(">I", len(value)) + value for value in values)


def digest_of(name, message):
    """The digest of HASHES that a message has in front of its signature."""
    _, form, size, _ = HASHES[name]
    made = hashlib.new(form, message)
    return made.digest(size) if form.startswith("shake") else made.digest()


def formatted(test, prehash):
    """The formatted message of FIPS 204 sec 5.2 and sec 5.4.1."""
    context, message = octets(test, "context"), octets(test, "message")
    head = bytes([int(prehash), len(context)]) + context
    if not prehash:
        return head + message
    return head + IDENTIFIER + bytes([HASHES[test["hashAlg"]][0]]) + digest_of(test["hashAlg"], message)


def ml_dsa_message(group, test, strength):
    """The form, the hash, the context and the octets of the message."""
    if "mu" in test:
        return bytes([REPRESENT, 0]), b"", octets(test, "mu")
    outside = group["signatureInterface"] == "external"
    if outside and group["preHash"] == "pure":
        return bytes([PURE, 0]), octets(test, "context"), octets(test, "message")
    if outside and HASHES[test["hashAlg"]][3] >= strength:
        return bytes([PREHASH, HASHES[test["hashAlg"]][0]]), octets(test, "context"), octets(test, "message")
    whole = formatted(test, True) if outside else octets(test, "message")
    tr = hashlib.shake_256(octets(test, "pk")).digest(64)
    return bytes([REPRESENT, 0]), b"", hashlib.shake_256(tr + whole).digest(64)


def ml_dsa(mode, group, test):
    """The message of the request and the expected value: the octets of an answer, or a verdict."""
    number, strength = ML_DSA_SETS[group["parameterSet"]]
    if mode == "keyGen":
        return fields(bytes([number]), octets(test, "seed")), octets(test, "pk") + octets(test, "sk")
    form, context, message = ml_dsa_message(group, test, strength)
    head = bytes([number]) + form
    if mode == "sigGen":
        random = bytes(32) if group["deterministic"] else octets(test, "rnd")
        return fields(head, random, octets(test, "sk"), context, message), octets(test, "signature")
    return fields(head, octets(test, "pk"), context, message, octets(test, "signature")), test["testPassed"]


SLH_DSA_SETS = {"SLH-DSA-%s-%s" % (family, size): (at * 6 + step, int(size[:3]))
                for at, family in enumerate(("SHA2", "SHAKE"))
                for step, size in enumerate(("128s", "128f", "192s", "192f", "256s", "256f"))}


def slh_dsa(mode, group, test):
    """The message of the request and the expected value: the octets of an answer, or a verdict."""
    number, strength = SLH_DSA_SETS[group["parameterSet"]]
    if mode == "keyGen":
        seeds = octets(test, "skSeed") + octets(test, "skPrf") + octets(test, "pkSeed")
        return fields(bytes([number]), seeds), octets(test, "pk") + octets(test, "sk")
    prehash = group["preHash"] == "preHash"
    code, _, _, bits = HASHES[test["hashAlg"]] if prehash else (0, "", 0, strength)
    head = bytes([number, int(prehash), code])
    context, message = octets(test, "context"), octets(test, "message")
    if mode == "sigGen":
        secret = octets(test, "sk")
        size = len(secret) // 4
        random = secret[2 * size : 3 * size] if group["deterministic"] else octets(test, "additionalRandomness")
        signature = octets(test, "signature") if bits >= strength else False
        return fields(head, random, secret, context, message), signature
    verdict = test["testPassed"] and bits >= strength
    return fields(head, octets(test, "pk"), context, message, octets(test, "signature")), verdict


ALGORITHMS = {"ML-DSA": ml_dsa, "SLH-DSA": slh_dsa}


def checks(whole, check, skipped):
    """The checks of one file. @p check is the class of acvp.py, and @p skipped has the interfaces and the parameter sets
    that do not run."""

    class Long(check):
        """An answer that is compared by its digest."""

        def right(self, answer):
            return hashlib.sha256(answer).digest() == self.expected

    out = []
    for group in whole["testGroups"]:
        if group.get("signatureInterface") in skipped or group["parameterSet"] in skipped:
            continue
        for test in group["tests"]:
            name = "group %s test %s" % (group["tgId"], test["tcId"])
            message, expected = ALGORITHMS[whole["algorithm"]](whole["mode"], group, test)
            if isinstance(expected, bool):
                out.append(check(name, b"", message, bytes([int(expected)]), True, None))
            else:
                out.append(Long(name, b"", message, hashlib.sha256(expected).digest(), True, None))
    return out
