#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Inputs for the fuzz harness that are near an edge of a rule and have a good checksum.

    python test/fuzz/mutate.py DIR [RUNS [SEED]]

A random change of an octet makes a bad checksum, and the walk drops that frame at once. These inputs go farther. The
seeds of the random numbers are fixed, so each run with one SEED writes the same files. RUNS is the number of inputs, 20000 with none.

  t*.bin  sequences of TCP segments, for a new connection, one in TIME-WAIT and one in SYN-SENT
  u*.bin  areas of UDP options, and fragments of UDP datagrams (RFC 9868)
  i*.bin  ICMP errors that quote a TCP segment
  l*.bin  datagrams and fragments with the security options of RFC 1108
"""
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import seed_corpus as sc  # noqa: E402

LINK4 = sc.eth(sc.LOCAL_MAC, sc.REMOTE_MAC, sc.ETHERTYPE_IPV4)
LINK6 = sc.eth(sc.LOCAL_MAC, sc.REMOTE_MAC, sc.ETHERTYPE_IPV6)
TCP_FLAGS = [0x02, 0x02, 0x10, 0x10, 0x10, 0x18, 0x11, 0x04, 0x14, 0x12, 0x01, 0x30, 0x31, 0x03, 0x06, 0xC2, 0x00]
TCP_NEAR = [-2, -1, 0, 0, 0, 1, 2, 5, 100, 8191, 8192, 0x7FFFFFFF, 0x80000000, 0x40000000]
UDP_KINDS = [0, 1, 1, 2, 3, 3, 4, 5, 6, 7, 8, 9, 127, 191, 192, 254]
UDP_LENGTHS = {2: 6, 4: 4, 5: 5, 6: 6, 7: 6, 8: 10}
QUOTED_SYN = struct.pack("!HHI", sc.ACTIVE_PORT, sc.EPHEMERAL, sc.ACTIVE_ISS) + bytes(12)


def near(rng, base):
    return (base + rng.choice(TCP_NEAR)) & 0xFFFFFFFF


def tcp_options(rng):
    pick = rng.random()
    if pick < 0.5:
        return sc.timestamps(near(rng, sc.OLD_TS))
    if pick < 0.6:
        return rng.randbytes(4 * rng.randrange(1, 11))
    if pick < 0.7:
        return bytes([2, 4]) + rng.randbytes(2)
    return b""


def tcp_segment(rng, kind):
    sport, dport, seq, ack = {
        "listen": (sc.EPHEMERAL, sc.TCP_PORT, 0x10000001, rng.getrandbits(32)),
        "old": (sc.OLD_PORT, sc.TCP_PORT, sc.OLD_RCV, sc.OLD_SND),
        "active": (sc.EPHEMERAL, sc.ACTIVE_PORT, 0x7FFFFFF0, sc.ACTIVE_ISS + 1),
    }[kind]
    payload = rng.randbytes(rng.choice([0, 0, 0, 1, 5, 200]))
    return LINK4 + sc.ip4(6, sc.tcp(rng.choice(TCP_FLAGS), payload, seq=near(rng, seq), ack=near(rng, ack), sport=sport,
                                    dport=dport, window=rng.choice([0, 1, 8192, 65535]), options=tcp_options(rng),
                                    urgent=rng.choice([0, 1, 5, 65535])))


def tcp_frames(rng, number):
    kind = ("listen", "old", "active")[number % 3]
    frames = [tcp_segment(rng, kind) for _ in range(rng.randrange(1, 9))]
    if kind == "active" and rng.random() < 0.7:
        # The SYN,ACK of the peer opens the connection, so the rest meets ESTABLISHED.
        frames.insert(0, LINK4 + sc.ip4(6, sc.tcp(0x12, seq=0x7FFFFFEF, ack=sc.ACTIVE_ISS + 1, dport=sc.ACTIVE_PORT)))
    if kind == "old" and rng.random() < 0.5:
        frames.insert(0, LINK4 + sc.ip4(6, sc.tcp(0x02, seq=sc.OLD_RCV - 1, sport=sc.OLD_PORT,
                                                  options=sc.timestamps(sc.OLD_TS + 1))))
    return frames


def udp_option(rng):
    kind = rng.choice(UDP_KINDS + [rng.randrange(256)])
    if kind < 2:
        return bytes([kind])
    right = rng.choice([10, 12]) if kind == 3 else UDP_LENGTHS.get(kind, rng.randrange(2, 12))
    size = right if rng.random() < 0.8 else rng.randrange(256)
    body = rng.randbytes(right - 2)
    if rng.random() < 0.1:
        return bytes([kind, 255]) + struct.pack("!H", size) + body
    return bytes([kind, size]) + body


def udp_fragments(rng):
    out = []
    for ident in range(rng.randrange(1, 5)):
        total = rng.choice([0, 1, 9, 40, 1400, 2916, 2918, 2919, 5000])
        cuts = sorted({0, total, *(rng.randrange(total + 1) for _ in range(rng.randrange(0, 10)))})
        for low, high in list(zip(cuts, cuts[1:])) or [(0, 0)]:
            high = min(high, low + 1400)
            last = high == total
            if rng.random() < 0.05:
                low = max(0, low - rng.randrange(1, 4))
            whole = rng.choice([8 + total, 8 + total, rng.randrange(65536)]) if last else None
            fragment = bytearray(sc.udp_fragment(ident, low, bytes(high - low), whole))
            if rng.random() < 0.05:
                fragment[rng.randrange(8, min(len(fragment), 24))] = rng.randrange(256)
            out += [bytes(fragment)] * (2 if rng.random() < 0.1 else 1)
    if rng.random() < 0.7:
        rng.shuffle(out)
    return out


def udp_frames(rng, number):
    if number % 2:
        area = b"".join(udp_option(rng) for _ in range(rng.randrange(1, 9)))
        datagrams = [sc.udp_surplus(area, bytes(rng.randrange(0, 5)) if rng.random() < 0.6 else b"")]
    else:
        datagrams = udp_fragments(rng)
    return [LINK4 + sc.ip4(17, one) for one in datagrams]


def damage(rng, data):
    """Change some octets, or cut or lengthen the end."""
    data = bytearray(data)
    for _ in range(rng.choice([0, 0, 1, 1, 2, 4])):
        data[rng.randrange(len(data))] = rng.choice([0, 1, 4, 6, 0x45, 0x4F, 0x60, 0xFF, rng.randrange(256)])
    if rng.random() < 0.4:
        del data[rng.randrange(len(data) + 1):]
    if rng.random() < 0.2:
        data += rng.randbytes(rng.randrange(1, 200))
    return bytes(data)


def icmp_frame(rng):
    if rng.random() < 0.5:
        options = bytes(4 * rng.choice([0, 0, 1, 10]))
        quote = damage(rng, sc.ip4(6, QUOTED_SYN, src=sc.LOCAL_IP4, dst=sc.REMOTE_IP4, options=options))
        rest = rng.choice([0, 0, 576, rng.getrandbits(32)])
        return LINK4 + sc.ip4(1, sc.icmp4(rng.choice([3, 3, 3, 11, 12, 5, 4]), rng.randrange(16), rest, quote))
    chain, following = QUOTED_SYN, 6
    for _ in range(rng.choice([0, 0, 1, 2])):
        kind = rng.choice([60, 43, 44, 0])
        body = struct.pack("!HI", rng.choice([0, 1, 8]), 1) if kind == 44 else bytes(6)
        chain, following = bytes([following, 0]) + body + chain, kind
    quote = damage(rng, sc.ip6(following, chain, src=sc.LOCAL_IP6, dst=sc.REMOTE_IP6))
    rest = struct.pack("!I", rng.choice([0, 0, 1280, rng.getrandbits(32)]))
    return LINK6 + sc.ip6(58, sc.icmp6(rng.choice([1, 1, 1, 2, 3, 4, 100]), rng.randrange(8), rest + quote))


def icmp_frames(rng, _):
    return [icmp_frame(rng) for _ in range(rng.choice([1, 2, 6]))]


def label(rng):
    """The option octets of one header, each length and each octet near a rule of RFC 1108."""
    out = b""
    for _ in range(rng.choice([0, 1, 1, 1, 2, 3])):
        kind = rng.choice([130, 130, 130, 133, 1, 7])
        flags = bytes(rng.choice([0, 1, 2, 0x80, 0x81, 0xF8, 0xF9, 4, rng.randrange(256)]) for _ in range(rng.choice([0, 0, 1, 1, 2, 3])))
        body = bytes([rng.choice([0x3D, 0x5A, 0x5A, 0x96, 0xAB, 0xF1, rng.randrange(256)])]) + flags
        length = len(body) + 2 if rng.random() < 0.8 else rng.randrange(12)
        out += bytes([kind]) if kind == 1 else bytes([kind, length]) + body
    out = out[:40]
    return out + bytes(rng.choice([0, 1]) for _ in range(-len(out) % 4))


def label_frames(rng, _):
    out = []
    for _ in range(rng.choice([1, 2, 4])):
        proto, payload = rng.choice([(6, sc.tcp(rng.choice([0x02, 0x10, 0x04]))), (17, sc.udp(b"x")), (1, sc.icmp4(8, 0, 1, b"idemip")), (253, bytes(9))])
        quoted = sc.ip4(17, sc.udp(b"x"), src=sc.LOCAL_IP4, dst=sc.REMOTE_IP4, options=label(rng))
        if rng.random() < 0.2:
            proto, payload = 1, sc.icmp4(12, rng.choice([0, 1, 1]), rng.choice([130, 130, 131, 20]) << 24, quoted)
        more = {"flags": 1} if rng.random() < 0.1 else {"offset": 1} if rng.random() < 0.1 else {}
        dst = rng.choice([sc.LOCAL_IP4, sc.LOCAL_IP4, sc.LOCAL_IP4, bytes([203, 0, 113, 9])])
        out.append(LINK4 + sc.ip4(proto, payload, dst=dst, options=label(rng), **more))
    return out


GROUPS = (("t", tcp_frames, 9293, 6000), ("u", udp_frames, 9868, 6000), ("i", icmp_frames, 5927, 4000), ("l", label_frames, 1108, 4000))


RUNS = sum(row[3] for row in GROUPS)


def write(folder, share=1, runs=RUNS, seed=0):
    """Write @p runs inputs, or one of each @p share of them, and return how many there are. Another @p seed gives other ones."""
    os.makedirs(folder, exist_ok=True)
    written = 0
    for letter, frames, own, count in GROUPS:
        rng = random.Random(own + seed * 65536)
        for number in range(count * runs // RUNS // share):
            with open(os.path.join(folder, "%s%05d.bin" % (letter, number)), "wb") as handle:
                handle.write(sc.record(*frames(rng, number)))
            written += 1
    return written


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3, 4) or not all(one.isdigit() for one in sys.argv[2:]):
        sys.exit(__doc__)
    print("%d inputs" % write(sys.argv[1], 1, *map(int, sys.argv[2:])))
