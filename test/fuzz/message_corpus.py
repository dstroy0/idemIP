#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Inputs for fuzz_message.c: a good message or a well-formed key for each parser, and changes of them.

    python test/fuzz/message_corpus.py DIR

The first octet of an input is the parser, the second one is its options, and records follow. The seeds of the random
numbers are fixed, so each run writes the same files.

  s*.bin  the seeds
  m*.bin  seeds with a few octets changed, cut or added
"""
import os
import random
import struct
import sys

XID = 0x12345678
MAC = bytes.fromhex("02005e100001")
DUID = bytes([0, 3, 0, 1]) + MAC
SERVER_DUID = bytes([0, 3, 0, 1]) + bytes.fromhex("02005e100009")
SERVER4 = bytes([192, 0, 2, 254])
PREFIX6 = bytes.fromhex("20010db8")
DHCP4, DHCP6, DNS, ED25519, ECDSA, ECDH, RSA, LMS, ML_DSA, SLH_DSA, ML_KEM, SNTRUP = range(12)
CHANGES = 8  # the changed copies of each seed

# FIPS 186-5 has this point as the generator of P-256, so it is a key that is on the curve.
P256_POINT = b"\4" + bytes.fromhex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
                                   "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")


def record(*parts):
    return b"".join(struct.pack("!H", len(one)) + one for one in parts)


def client(parser, how, *messages):
    """A run of a client. Each message has the octet of the clock in front."""
    return bytes([parser, how]) + record(*(bytes([clock]) + message for clock, message in messages))


# --- DHCPv4, RFC 2131 sec 2 ------------------------------------------------------------


def option4(code, body):
    return bytes([code, len(body)]) + body


def dhcp4(kind, *options):
    fixed = struct.pack("!BBBBIHH4s4s4s4s", 2, 1, 6, 0, XID, 0, 0x8000, bytes(4), bytes([192, 0, 2, 50]), SERVER4, bytes(4))
    return (fixed + MAC + bytes(10) + bytes(192) + bytes([99, 130, 83, 99]) + option4(53, bytes([kind])) + option4(54, SERVER4)
            + b"".join(options) + b"\xff")


def dhcp4_seeds():
    lease = [option4(51, struct.pack("!I", 3600)), option4(1, bytes([255, 255, 255, 0])), option4(3, SERVER4)]
    rest = [option4(6, SERVER4 * 2), option4(42, SERVER4), option4(58, struct.pack("!I", 1800)), option4(59, struct.pack("!I", 3000)),
            option4(121, bytes([24, 10, 0, 0]) + SERVER4 + bytes([0]) + SERVER4), option4(81, bytes([1, 255, 255]) + b"\4host\0")]
    offer, ack = dhcp4(2, *lease), dhcp4(5, *(lease + rest))
    for how in (0, 1, 3, 5, 9, 17, 31):
        yield client(DHCP4, how, (0, offer), (8, ack))
        yield client(DHCP4, how, (0, offer), (8, ack), (21, ack), (22, dhcp4(6)))
    yield client(DHCP4, 5, (0, dhcp4(5, option4(80, b""), *lease)))
    yield client(DHCP4, 3, (0, dhcp4(2, option4(108, struct.pack("!I", 600)), *lease)))
    yield client(DHCP4, 1, (0, dhcp4(2, option4(52, bytes([3])), *lease)))
    domain = bytes([24, 32]) + bytes.fromhex("20010db8") + bytes(12) + SERVER4
    for content in (domain, domain + SERVER4, domain[:-1], bytes([33]) + domain[1:]):
        yield client(DHCP4, 33, (0, offer), (8, dhcp4(5, *(lease + [option4(212, content)]))))
    yield client(DHCP4, 25, (0, offer), (8, ack), (8, dhcp4(9, option4(90, bytes([3, 1, 0]) + bytes(8) + bytes([2]) + bytes(16)))))


# --- DHCPv6, RFC 9915 sec 8 ------------------------------------------------------------


def option6(code, body):
    return struct.pack("!HH", code, len(body)) + body


def dhcp6(kind, *options):
    return struct.pack("!I", kind << 24 | (XID & 0xFFFFFF)) + option6(1, DUID) + option6(2, SERVER_DUID) + b"".join(options)


def dhcp6_seeds():
    address = option6(3, struct.pack("!III", 1, 1800, 2880) + option6(5, PREFIX6 + bytes(11) + b"\x32" + struct.pack("!II", 3600, 7200)))
    prefix = option6(25, struct.pack("!III", 2, 1800, 2880)
                     + option6(26, struct.pack("!IIB", 3600, 7200, 56) + PREFIX6 + bytes(12)))
    rest = [option6(23, (PREFIX6 + bytes(11) + b"\x35") * 2), option6(24, b"\7example\3com\0\3lab\0"),
            option6(56, option6(1, PREFIX6 + bytes(11) + b"\x7b")), option6(82, struct.pack("!I", 3600)),
            option6(11, bytes([3, 1, 0]) + bytes(8) + bytes([1]) + bytes(16)), option6(13, bytes(2) + b"ok"), option6(20, b"")]
    advertise, reply = dhcp6(2, option6(7, b"\xff"), address, prefix), dhcp6(7, address, prefix, *rest)
    for how in (0, 1, 9, 17, 25):
        yield client(DHCP6, how, (0, advertise), (8, reply))
        yield client(DHCP6, how, (0, advertise), (8, reply), (21, reply), (22, reply))
    yield client(DHCP6, 3, (0, dhcp6(7, *rest)))
    yield client(DHCP6, 13, (0, dhcp6(7, option6(14, b""), address, prefix, *rest)))
    yield client(DHCP6, 17, (0, advertise), (8, reply), (8, bytes([10, 0, 0, 0]) + option6(1, DUID) + option6(2, SERVER_DUID)
                                                         + option6(19, b"\5") + option6(11, bytes([3, 1, 0]) + bytes(8) + bytes([2]) + bytes(16))))
    yield client(DHCP6, 1, (0, advertise), (8, dhcp6(7, option6(13, struct.pack("!H", 2) + b"none"))))
    aftr = b"\4aftr\7example\3com\0"
    for content in (aftr, aftr + b"\3two\0", aftr[:-1], b"\0\3two\0", b"\xc0\4\0\0", b""):
        yield client(DHCP6, 33, (0, advertise), (8, dhcp6(7, address, option6(64, content), *rest)))


# --- DNS, RFC 1035 sec 4 ---------------------------------------------------------------


def name(text):
    return b"".join(bytes([len(one)]) + one.encode() for one in text.split(".")) + b"\0"


def answer(kind, body, owner=b"\xc0\x0c"):
    return owner + struct.pack("!HHIH", kind, 1, 300, len(body)) + body


def dns(question, kind, answers, flags=0x8180, extra=b""):
    return (struct.pack("!HHHHHH", XID & 0xFFFF, flags, 1, len(answers), 0, 1 if extra else 0) + name(question)
            + struct.pack("!HH", kind, 1) + b"".join(answers) + extra)


def dns_seeds():
    host, reverse = "host.example.com", "9.2.0.192.in-addr.arpa"
    edns = b"\0" + struct.pack("!HHIH", 41, 1232, 0, 0)
    alias = answer(5, b"\5other\xc0\x11")
    other = b"\5other\xc0\x11"
    cases = [(1, host, 1, [answer(1, SERVER4)]), (1, host, 1, [answer(1, bytes([192, 0, 2, k])) for k in range(20)]),
             (1, host, 1, [alias, answer(1, SERVER4, other)]), (3, host, 28, [answer(28, PREFIX6 + bytes(12))]),
             (5, reverse, 12, [answer(12, b"\4host\7example\3com\0")]), (1, host, 1, [answer(5, b"\xc0\x0c")])]
    for how, question, kind, answers in cases:
        yield client(DNS, how, (0, dns(question, kind, answers)))
        yield client(DNS, how, (12, dns(question, kind, answers, extra=edns)), (21, dns(question, kind, answers)))
        whole = dns(question, kind, answers)
        yield client(DNS, how | 8, (0, struct.pack("!H", len(whole)) + whole))
    for flags in (0x8183, 0x8182, 0x8380, 0x8181):
        yield client(DNS, 1, (0, dns(host, 1, [], flags)), (14, dns(host, 1, [answer(1, SERVER4)])))


# --- the cryptography ------------------------------------------------------------------


def peer(parser, how, key=b"", signature=b"", text=b"text", more=b""):
    return bytes([parser, how]) + record(key, signature, text, more)


def lms_seed(rng, group, tree, once, levels=0):
    """An LMS key and signature with the right lengths, or an HSS one with @p levels levels (RFC 8554 sec 5 and 6)."""
    size = (32, 24)[group % 2]
    chains = ((265, 133, 67, 34), (200, 101, 51, 26))[group % 2][once]
    types = struct.pack("!II", 5 + 5 * group + tree, 1 + 4 * group + once)

    def key():
        return types + rng.randbytes(16 + size)

    def signature():
        return (struct.pack("!I", 3) + types[4:] + rng.randbytes(size * (chains + 1)) + types[:4]
                + rng.randbytes(size * 5 * (tree + 1)))

    if levels == 0:
        return peer(LMS, 0, key(), signature())
    below = b"".join(signature() + key() for _ in range(levels - 1))
    return peer(LMS, 1, struct.pack("!I", levels) + key(), struct.pack("!I", levels - 1) + below + signature())


def ml_dsa_signature(size, challenge, bits, rows, end):
    """FIPS 204 Algorithm 26: a signature whose z is 0 and whose hint has no position. Each check of a length passes."""
    whole = 0
    for index in range(256 * rows):
        whole |= 1 << (bits - 1) << (index * bits)
    out = bytes(challenge) + whole.to_bytes(32 * bits * rows, "little") + bytes(end)
    assert len(out) == size
    return out


def crypto_seeds(rng):
    yield peer(ED25519, 0, b"\x58" + b"\x66" * 31, b"\x58" + b"\x66" * 31 + b"\1" + bytes(31))
    yield peer(ED25519, 0, rng.randbytes(32), rng.randbytes(63) + b"\0")
    yield peer(ECDSA, 0, P256_POINT, b"\x11" * 64)
    yield peer(ECDH, 0, P256_POINT)
    for how in range(8):
        size = (256, 384)[how & 1]
        yield peer(RSA, how, b"\xc1" + rng.randbytes(size - 2) + b"\1", b"\x40" + rng.randbytes(size - 1), more=b"\1\0\1")
    for group in range(4):
        for once in range(4):
            yield lms_seed(rng, group, once % 3, once)
        yield lms_seed(rng, group, 0, 2, levels=2)
    # c~, the bits of z, l, and omega + k of each set, from FIPS 204 Table 1.
    for number, (public, size, challenge, bits, rows, end) in enumerate(
            ((1312, 2420, 32, 18, 4, 84), (1952, 3309, 48, 20, 5, 61), (2592, 4627, 64, 20, 7, 83))):
        for form in (0, 4, 4 + 16, 4 + 16 * 3):
            yield peer(ML_DSA, number + form, rng.randbytes(public), ml_dsa_signature(size, challenge, bits, rows, end), more=b"context")
    for number, size in enumerate((7856, 17088, 16224, 35664, 29792, 49856)):
        width = (32, 48, 64)[number // 2]
        yield peer(SLH_DSA, number, rng.randbytes(width), rng.randbytes(size))
        yield peer(SLH_DSA, number + 6 + 16 + 32, rng.randbytes(width), rng.randbytes(size), more=b"context")
    yield peer(ML_KEM, 0, bytes(1184))
    yield peer(ML_KEM, 1, signature=rng.randbytes(1088))
    yield peer(SNTRUP, 0, rng.randbytes(1158))
    yield peer(SNTRUP, 1, signature=rng.randbytes(1039))


def changed(rng, seed):
    """The parser stays. The options, the lengths and the octets can change."""
    out = bytearray(seed)
    for _ in range(rng.choice((1, 1, 2, 4))):
        at = rng.randrange(1, len(out))
        kind = rng.randrange(5)
        if kind == 0:
            out[at] ^= 1 << rng.randrange(8)
        elif kind == 1:
            out[at] = rng.choice((0, 1, 0x3F, 0x40, 0x7F, 0x80, 0xC0, 0xFE, 0xFF))
        elif kind == 2:
            del out[max(at, 2):at + rng.choice((1, 2, 8))]
        elif kind == 3:
            out[at:at] = rng.randbytes(rng.choice((1, 2, 8)))
        else:
            del out[max(at, 2):]
        if len(out) < 3:
            break
    return bytes(out)


def files():
    rng = random.Random(9915)
    seeds = [*dhcp4_seeds(), *dhcp6_seeds(), *dns_seeds(), *crypto_seeds(rng)]
    out = {"s%03d.bin" % index: one for index, one in enumerate(seeds)}
    for index, one in enumerate(seeds):
        for turn in range(CHANGES):
            out["m%03d_%d.bin" % (index, turn)] = changed(rng, one)
    return out


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    os.makedirs(sys.argv[1], exist_ok=True)
    out = files()
    for title, data in out.items():
        with open(os.path.join(sys.argv[1], title), "wb") as handle:
            handle.write(data)
    print("%d inputs" % len(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
