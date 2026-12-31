#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Write the seed corpus fuzz_dispatch.c starts from.

  seed_corpus.py <dir>     write one file per seed into <dir>

A corpus is normally a directory of bytes nobody can read. These are written by a program instead,
so each seed carries the clause it is a case of and a reader can check it against the document -
the same rule the rest of the tree is under. A seed is not a test: it is a frame far enough in that
the mutations after it start from somewhere the walk has to answer, rather than from noise the
first length check turns away.

The file format is fuzz_dispatch.c's: a two-octet big-endian length, that many octets, repeated. A
seed of several records is a sequence the walk carries state across.
"""

import hashlib
import hmac
import os
import struct
import sys

LOCAL_MAC = bytes.fromhex("0200 5E10 0001".replace(" ", ""))
REMOTE_MAC = bytes.fromhex("0200 5E10 0002".replace(" ", ""))
BROADCAST = b"\xff" * 6

# RFC 5737 sec 3's TEST-NET-1 and RFC 3849's documentation prefix: no seed names a host that exists.
LOCAL_IP4 = bytes([192, 0, 2, 1])
REMOTE_IP4 = bytes([192, 0, 2, 9])
GATEWAY_IP4 = bytes([192, 0, 2, 254])
KEYED_IP4 = bytes([192, 0, 2, 200])  # in the prefix of the RFC 5925 key
LOCAL_IP6 = bytes.fromhex("20010db8000000000000000000000001")
REMOTE_IP6 = bytes.fromhex("20010db8000000000000000000000009")

UDP_PORT = 5001
TCP_PORT = 5002
ACTIVE_PORT = 5003          # the connections that the harness has in SYN-SENT
ACTIVE_ISS = 0x20000000
OLD_PORT = 40001            # the remote port of the connection that the harness has in TIME-WAIT
OLD_RCV = 0x10000000        # its RCV.NXT
OLD_SND = 0x30000000        # its SND.NXT
OLD_TS = 0x00100000         # its TS.Recent
EPHEMERAL = 40000

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_ARP = 0x0806
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_VLAN = 0x8100


def ones_complement(data):
    """RFC 1071 sec 1: "the 16-bit one's complement of the one's complement sum"."""
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def pseudo4(src, dst, proto, length):
    """RFC 768's pseudo header: the addresses, the protocol and the length, and nothing else."""
    return src + dst + bytes([0, proto]) + struct.pack("!H", length)


def pseudo6(src, dst, length, nh):
    """RFC 8200 sec 8.1's pseudo-header, which puts the Next Header in the last of four zero octets."""
    return src + dst + struct.pack("!I", length) + b"\x00\x00\x00" + bytes([nh])


def eth(dst, src, ethertype):
    return dst + src + struct.pack("!H", ethertype)


def vlan(dst, src, ethertype, vid, pcp=0):
    """IEEE 802.1Q: the tag stands where the EtherType was, and the EtherType moves behind it."""
    tci = (pcp << 13) | vid
    return dst + src + struct.pack("!HHH", ETHERTYPE_VLAN, tci, ethertype)


def ip4(proto, payload, src=REMOTE_IP4, dst=LOCAL_IP4, ident=0x1234, flags=0, offset=0, ttl=64, options=b""):
    total = 20 + len(options) + len(payload)
    frag = (flags << 13) | offset
    ver_ihl = 0x40 | (5 + len(options) // 4)
    head = struct.pack("!BBHHHBBH", ver_ihl, 0, total, ident, frag, ttl, proto, 0) + src + dst + options
    head = head[:10] + struct.pack("!H", ones_complement(head)) + head[12:]
    return head + payload


def ip6(nh, payload, src=REMOTE_IP6, dst=LOCAL_IP6, hops=64):
    return struct.pack("!IHBB", 0x60000000, len(payload), nh, hops) + src + dst + payload


def udp(payload, sport=EPHEMERAL, dport=UDP_PORT, src=REMOTE_IP4, dst=LOCAL_IP4, v6=False):
    length = 8 + len(payload)
    head = struct.pack("!HHHH", sport, dport, length, 0)
    ph = pseudo6(src, dst, length, 17) if v6 else pseudo4(src, dst, 17, length)
    ck = ones_complement(ph + head + payload)
    return head[:6] + struct.pack("!H", ck or 0xFFFF) + payload


def udp_surplus(options, payload=b""):
    """RFC 9868 sec 9: a datagram with options behind it. Both checksums are zero, which IPv4 permits, so a mutation of
    an option is not turned away before the walk reads it."""
    head = struct.pack("!HHHH", EPHEMERAL, UDP_PORT, 8 + len(payload), 0)
    return head + payload + bytes(len(payload) % 2) + b"\x00\x00" + options


def udp_fragment(ident, offset, data, rdos=None):
    """RFC 9868 sec 11.4 Figures 10 and 11: the option at octet 10, then the data. An RDOS makes it the terminal one."""
    size = 10 if rdos is None else 12
    option = struct.pack("!BBHIH", 3, size, 10 + size, ident, offset)
    return udp_surplus(option + (b"" if rdos is None else struct.pack("!H", rdos)) + data)


def tcp(flags, payload=b"", seq=0x10000000, ack=0, sport=EPHEMERAL, dport=TCP_PORT,
        src=REMOTE_IP4, dst=LOCAL_IP4, window=8192, options=b"", urgent=0):
    words = 5 + len(options) // 4
    head = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, words << 4, flags, window, 0, urgent)
    ph = pseudo4(src, dst, 6, len(head) + len(options) + len(payload))
    ck = ones_complement(ph + head + options + payload)
    return head[:16] + struct.pack("!H", ck) + head[18:] + options + payload


def accurate(segment, ace, src=REMOTE_IP4, dst=LOCAL_IP4):
    """The segment with the three flags of RFC 9768 sec 3.1, AE as their high bit, and its checksum made again."""
    flags = (segment[13] & 0x3F) | ((ace & 3) << 6)
    head = segment[:12] + bytes([(segment[12] & 0xF0) | (ace >> 2), flags]) + segment[14:16] + b"\0\0" + segment[18:]
    ck = ones_complement(pseudo4(src, dst, 6, len(head)) + head)
    return head[:16] + struct.pack("!H", ck) + head[18:]


def timestamps(tsval, tsecr=0):
    """RFC 7323 sec 3.2's option behind two NOPs, which align it."""
    return bytes([1, 1, 8, 10]) + struct.pack("!II", tsval, tsecr)


def tcp_ao(flags, seq, s_isn, d_isn, ack=0, payload=b""):
    """RFC 5925 sec 5 with the SHA-1 algorithms of RFC 5926, from the peer that fuzz_dispatch.c has a key for."""
    ports = struct.pack("!HH", EPHEMERAL, TCP_PORT)
    context = KEYED_IP4 + LOCAL_IP4 + ports + struct.pack("!II", s_isn, d_isn)
    traffic = hmac.new(b"testvector", b"\x01TCP-AO" + context + struct.pack("!H", 160), hashlib.sha1).digest()
    head = ports + struct.pack("!IIBBHHH", seq, ack, 9 << 4, flags, 8192, 0, 0)
    option = bytes([29, 16, 0x3D, 0x54])
    ph = pseudo4(KEYED_IP4, LOCAL_IP4, 6, len(head) + 16 + len(payload))
    message = struct.pack("!I", 0) + ph + head + option + bytes(12) + payload
    mac = hmac.new(traffic, message, hashlib.sha1).digest()[:12]
    ck = ones_complement(ph + head + option + mac + payload)
    return head[:16] + struct.pack("!H", ck) + head[18:] + option + mac + payload


def icmp4(type_, code, rest, payload=b""):
    head = struct.pack("!BBHI", type_, code, 0, rest)
    ck = ones_complement(head + payload)
    return head[:2] + struct.pack("!H", ck) + head[4:] + payload


def icmp6(type_, code, body, src=REMOTE_IP6, dst=LOCAL_IP6):
    head = struct.pack("!BBH", type_, code, 0)
    ck = ones_complement(pseudo6(src, dst, len(head) + len(body), 58) + head + body)
    return head[:2] + struct.pack("!H", ck) + body


def probe_object(c_type, payload):
    """RFC 8335 sec 2.1: the Interface Identification Object behind the RFC 4884 sec 7 extension header."""
    ext = b"\x20\x00\x00\x00" + struct.pack("!HBB", 4 + len(payload), 3, c_type) + payload
    return ext[:2] + struct.pack("!H", ones_complement(ext)) + ext[4:]


def solicited_node(addr):
    """RFC 4291 sec 2.7.1: FF02::1:FF00:0/104 with the low 24 bits of the address appended."""
    return bytes.fromhex("ff0200000000000000000001ff") + addr[13:]


def record(*frames):
    out = b""
    for f in frames:
        out += struct.pack("!H", len(f)) + f
    return out


def seeds():
    """Each seed, as (name, bytes, the clause it is a case of)."""
    s = []

    # --- RFC 826, the link layer's own protocol -------------------------------
    arp_req = struct.pack("!HHBBH", 1, ETHERTYPE_IPV4, 6, 4, 1) + REMOTE_MAC + REMOTE_IP4 + b"\x00" * 6 + LOCAL_IP4
    s.append(("arp_request", record(eth(BROADCAST, REMOTE_MAC, ETHERTYPE_ARP) + arp_req),
              "RFC 826: a REQUEST for this node's protocol address, which the second step answers"))
    arp_rep = struct.pack("!HHBBH", 1, ETHERTYPE_IPV4, 6, 4, 2) + REMOTE_MAC + REMOTE_IP4 + LOCAL_MAC + LOCAL_IP4
    s.append(("arp_reply", record(eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_ARP) + arp_rep),
              "RFC 826: the REPLY that merges the pair the request asked for"))

    # --- RFC 791 and what rides on it ----------------------------------------
    s.append(("ip4_udp", record(eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV4) + ip4(17, udp(b"idemip"))),
              "RFC 768: a datagram to a bound port, which is delivered"))
    s.append(("ip4_udp_unbound",
              record(eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV4) + ip4(17, udp(b"x", dport=9999))),
              "RFC 1122 sec 4.1.3.1: no binding, so udpNoPorts and an ICMP Port Unreachable"))
    s.append(("ip4_icmp_echo",
              record(eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV4) + ip4(1, icmp4(8, 0, 0x00010001, b"abcdefgh"))),
              "RFC 792: an Echo Request, which is answered with an Echo Reply"))

    # Two fragments of one datagram, in order. The reassembler holds the first and completes on the
    # second, which is a state one frame cannot reach.
    whole = udp(b"A" * 32)
    first = ip4(17, whole[:24], flags=1, offset=0, ident=0x2222)
    second = ip4(17, whole[24:], flags=0, offset=3, ident=0x2222)
    s.append(("ip4_fragments",
              record(eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV4) + first,
                     eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV4) + second),
              "RFC 791 sec 3.2: two fragments of one datagram, the second completing it"))

    all_systems = bytes.fromhex("e0000001")
    s.append(("ip4_igmp_query",
              record(eth(bytes.fromhex("01005e000001"), REMOTE_MAC, ETHERTYPE_IPV4)
                     + ip4(2, icmp4(0x11, 0, 0), dst=all_systems, ttl=1)),
              "RFC 2236 sec 2.1: a Membership Query, whose checksum sec 2.3 says MUST be verified"))

    # RFC 9776 sec 4.1: a Group-and-Source-Specific Query with one source, behind the RFC 2113 Router
    # Alert that sec 9.1 has a host ask for.
    group = bytes.fromhex("e0000102")
    v3_rest = struct.unpack("!I", group)[0]
    v3_body = struct.pack("!BBH", 0x02, 125, 1) + bytes.fromhex("0a000001")
    s.append(("ip4_igmpv3_query",
              record(eth(bytes.fromhex("01005e000102"), REMOTE_MAC, ETHERTYPE_IPV4)
                     + ip4(2, icmp4(0x11, 10, v3_rest, v3_body), dst=group, ttl=1,
                           options=b"\x94\x04\x00\x00")),
              "RFC 9776 sec 4.1: an IGMPv3 Query with a source list, which sec 7.1 tells apart by length"))

    # RFC 1042: the same datagram behind an 802.3 length and a SNAP header.
    payload = ip4(17, udp(b"snap"))
    snap = b"\xaa\xaa\x03\x00\x00\x00" + struct.pack("!H", ETHERTYPE_IPV4) + payload
    s.append(("ip4_snap", record(LOCAL_MAC + REMOTE_MAC + struct.pack("!H", len(snap)) + snap),
              "RFC 1042: an IP datagram inside an 802.2 SNAP header, read by its OUI and EtherType"))

    s.append(("vlan_ip4_udp",
              record(vlan(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV4, 100) + ip4(17, udp(b"tagged"))),
              "IEEE 802.1Q: the same datagram behind a tag, which the interface's membership decides on"))

    # --- RFC 9293, which needs a sequence ------------------------------------
    syn = tcp(0x02)
    s.append(("tcp_syn", record(eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV4) + ip4(6, syn)),
              "RFC 9293 sec 3.10.7.2: a SYN at a listener, which is the one passive OPEN"))
    s.append(("tcp_syn_then_data",
              record(eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV4) + ip4(6, syn),
                     eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV4) + ip4(6, tcp(0x10, b"hello", seq=0x10000001)),
                     eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV4) + ip4(6, tcp(0x11, seq=0x10000006))),
              "RFC 9293 sec 3.10.7.4: the segments after the SYN, which reach the arrival machine"))
    option = b"\xac\x0b\x00\x00\x01\x00\x00\x00\x00\x00\x01\x00"
    s.append(("tcp_accecn",
              record(eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV4) + ip4(6, accurate(syn, 7)),
                     eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV4) + ip4(6, accurate(syn, 3)),
                     eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV4) + ip4(6, accurate(syn, 7)),
                     eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV4)
                     + ip4(6, accurate(tcp(0x10, b"hello", seq=0x10000001, options=option), 5))),
              "RFC 9768 sec 3.1.5: a SYN for AccECN, one for Classic ECN that resets it, and data with the option"))
    s.append(("tcp_rst", record(eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV4) + ip4(6, tcp(0x04))),
              "RFC 9293 sec 3.10.7.1: a RST at a listener, which creates no control block"))

    s.append(("tcp_syn_broadcast",
              record(eth(BROADCAST, REMOTE_MAC, ETHERTYPE_IPV4)
                     + ip4(6, tcp(0x02, dst=b"\xff" * 4), dst=b"\xff" * 4)),
              "RFC 9293 sec 3.9.2.3 MUST-57: a SYN to the limited broadcast address, which gets no answer"))

    # RFC 791 sec 3.1: a SYN along a source route that ended here, and one along a route that goes on.
    hop = bytes([198, 51, 100, 1])
    s.append(("tcp_syn_return_route",
              record(eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV4) + ip4(6, tcp(0x02), options=b"\x01\x83\x07\x08" + hop)),
              "RFC 9293 sec 3.9.2.1 MUST-53: a SYN with a completed source route, which gives the return route"))
    s.append(("ip4_route_incomplete",
              record(eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV4) + ip4(6, tcp(0x02), options=b"\x01\x89\x07\x04" + hop)),
              "RFC 1122 sec 3.3.5: a SYN with a source route that goes on, which this host does not forward"))

    # RFC 6191: a SYN to a connection in TIME-WAIT.
    link = eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV4)
    again = link + ip4(6, tcp(0x02, seq=100, sport=OLD_PORT, options=timestamps(OLD_TS + 1)))
    s.append(("tcp_time_wait_syn", record(again),
              "RFC 6191 sec 2: a SYN with a newer timestamp, which opens a new connection from TIME-WAIT"))
    s.append(("tcp_time_wait_old_duplicate",
              record(again, link + ip4(6, tcp(0x04, seq=101, sport=OLD_PORT))),
              "RFC 9293 sec 3.6.1 (2): the same with the reset that returns the connection to TIME-WAIT"))
    s.append(("tcp_time_wait_fin",
              record(link + ip4(6, tcp(0x11, seq=OLD_RCV - 1, ack=OLD_SND, sport=OLD_PORT,
                                       options=timestamps(OLD_TS)))),
              "RFC 9293 sec 3.10.7.4 fifth: the FIN of the peer again, which starts the 2 MSL timeout again"))

    # RFC 9293 sec 3.9.2.2: an ICMP error about the SYN of a connection in SYN-SENT, in each version.
    syn = struct.pack("!HHI", ACTIVE_PORT, EPHEMERAL, ACTIVE_ISS)
    s.append(("ip4_icmp_error_tcp",
              record(eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV4)
                     + ip4(1, icmp4(3, 3, 0, ip4(6, syn, src=LOCAL_IP4, dst=REMOTE_IP4)))),
              "RFC 9293 sec 3.9.2.2: a Port Unreachable that quotes a SYN in flight"))
    # RFC 1122 sec 3.2.2.2 and RFC 1191 sec 3: what a router says of the path to a far host.
    far = ip4(17, bytes(8), src=LOCAL_IP4, dst=bytes([203, 0, 113, 5]))
    for name, type_, code, rest, why in (
            ("ip4_redirect", 5, 1, int.from_bytes(REMOTE_IP4, "big"), "RFC 1122 sec 3.2.2.2: a Host Redirect to a neighbor"),
            ("ip4_too_big", 3, 4, 576, "RFC 1191 sec 4: a Datagram Too Big with a Next-Hop MTU"),
            ("ip4_too_big_old", 3, 4, 0, "RFC 1191 sec 5: one from a router that gives no MTU"),
            ("ip4_echo_reply", 0, 0, 0x47570000, "RFC 1122 sec 3.3.1.4: the answer of a gateway to a probe")):
        s.append((name,
                  record(eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV4)
                         + ip4(1, icmp4(type_, code, rest, far), src=GATEWAY_IP4)),
                  why))
    s.append(("ip6_icmp6_error_tcp",
              record(eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV6)
                     + ip6(58, icmp6(1, 4, bytes(4) + ip6(6, syn, src=LOCAL_IP6, dst=REMOTE_IP6)))),
              "RFC 5927 sec 5.2: the same error of ICMPv6, Type 1 Code 4"))

    s.append(("tcp_ao_syn",
              record(eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV4)
                     + ip4(6, tcp_ao(0x02, 0x10000000, 0x10000000, 0), src=KEYED_IP4)),
              "RFC 5925 sec 7.5: a SYN whose MAC is good, from a peer that must sign"))
    s.append(("tcp_ao_missing",
              record(eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV4) + ip4(6, tcp(0x02, src=KEYED_IP4), src=KEYED_IP4)),
              "RFC 5925 sec 7.5: a SYN with no option, from a peer that must sign"))

    # --- RFC 8200 and RFC 4443 ----------------------------------------------
    s.append(("ip6_udp",
              record(eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV6)
                     + ip6(17, udp(b"idemip", src=REMOTE_IP6, dst=LOCAL_IP6, v6=True))),
              "RFC 8200: a datagram over IPv6, whose UDP checksum RFC 8200 sec 8.1 makes mandatory"))
    s.append(("ip6_icmp6_echo",
              record(eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV6)
                     + ip6(58, icmp6(128, 0, struct.pack("!HH", 1, 1) + b"abcdefgh"))),
              "RFC 4443 sec 4.1: an Echo Request over IPv6"))

    # RFC 4861 sec 4.3 with sec 7.1.1's hop limit of 255, and sec 4.6.1's source link-layer option.
    ns = struct.pack("!I", 0) + LOCAL_IP6 + b"\x01\x01" + REMOTE_MAC
    s.append(("ip6_neighbor_solicit",
              record(eth(bytes.fromhex("3333ff000001"), REMOTE_MAC, ETHERTYPE_IPV6)
                     + ip6(58, icmp6(135, 0, ns, dst=solicited_node(LOCAL_IP6)),
                           dst=solicited_node(LOCAL_IP6), hops=255)),
              "RFC 4861 sec 4.3: a Neighbor Solicitation for this node's solicited-node address"))

    # RFC 8200 sec 4.5, in two fragments, with the Fragment header sec 4.5 defines.
    inner = udp(b"B" * 24, src=REMOTE_IP6, dst=LOCAL_IP6, v6=True)
    fh_a = bytes([17, 0]) + struct.pack("!HI", (0 << 3) | 1, 0xABCD) + inner[:16]
    fh_b = bytes([17, 0]) + struct.pack("!HI", (2 << 3) | 0, 0xABCD) + inner[16:]
    s.append(("ip6_fragments",
              record(eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV6) + ip6(44, fh_a),
                     eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV6) + ip6(44, fh_b)),
              "RFC 8200 sec 4.5: two fragments of one datagram, the second completing it"))

    # RFC 8200 sec 4.2, an option area ahead of the transport header.
    hop = bytes([17, 0, 0x01, 0x04, 0, 0, 0, 0])
    s.append(("ip6_hop_by_hop",
              record(eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV6)
                     + ip6(0, hop + udp(b"opt", src=REMOTE_IP6, dst=LOCAL_IP6, v6=True))),
              "RFC 8200 sec 4.2: a PadN option the node skips, ahead of the transport header"))

    # --- RFC 9868 -----------------------------------------------------------
    link = eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV4)
    every = (bytes([4, 4, 5, 0xDC, 5, 5, 0x0B, 0x6E, 2, 6, 6, 1, 2, 3, 4, 7, 6, 5, 6, 7, 8, 1, 2, 6, 0, 0, 0, 0])
             + struct.pack("!BBII", 8, 10, 1, 2) + bytes([127, 4, 0x12, 0x34, 9, 255, 0, 5, 0, 0, 0]))
    s.append(("udp_options", record(link + ip4(17, udp_surplus(every, b"idemip!"))),
              "RFC 9868 sec 11: each option a receiver reads, behind user data of an odd length"))
    # The original datagram is ten octets of data, then a zero OCS and an MDS option that the RDOS of 18 points to.
    whole = b"0123456789" + b"\x00\x00" + bytes([4, 4, 5, 0xDC])
    s.append(("udp_fragments",
              record(link + ip4(17, udp_fragment(7, 0, whole[:7])),
                     link + ip4(17, udp_fragment(7, 7, whole[7:], rdos=18))),
              "RFC 9868 sec 11.4: two fragments of one datagram, which has an option of its own"))
    s.append(("udp_unsafe", record(link + ip4(17, udp_surplus(bytes([192, 4, 0, 0]), b"x"))),
              "RFC 9868 sec 12: an UNSAFE option outside a fragment, whose datagram gives no user data"))

    # --- RFC 1122 sec 3.2.2.6 and RFC 1812 sec 5.3.13, the options that a host fills ---
    link = eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV4)
    echo = icmp4(8, 0, 0x00010001, b"abcdefgh")
    gateway = bytes([198, 51, 100, 2])
    recorded = b"\x07\x0b\x08" + gateway + bytes(4) + b"\x01" + b"\x44\x0c\x05\x01" + bytes(8)
    s.append(("ip4_echo_recorded", record(link + ip4(1, echo, options=recorded)),
              "RFC 1122 sec 3.2.2.6: an Echo Request with a Record Route and a Timestamp, which go back in the reply"))
    s.append(("ip4_echo_routed", record(link + ip4(1, echo, options=b"\x01\x83\x07\x08" + gateway + recorded)),
              "RFC 1122 sec 3.2.2.6: the same along a source route that ended here"))
    s.append(("ip4_route_goes_on",
              record(link + ip4(17, udp(b"x"), options=b"\x01\x89\x0b\x04" + gateway + REMOTE_IP4 + recorded)),
              "RFC 1812 sec 5.2.4.1: a strict route with a next step, which a router takes"))

    # --- RFC 8335, the state of an interface ----------------------------------
    link = eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV4)
    link6 = eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV6)
    arp = eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_ARP) + arp_rep
    s.append(("ip4_probe_name", record(link + ip4(1, icmp4(42, 0, 0x00010101, probe_object(1, b"eth0")))),
              "RFC 8335 sec 2: an Extended Echo Request by name, with the L-bit"))
    s.append(("ip4_probe_index", record(link + ip4(1, icmp4(42, 0, 0x00010101, probe_object(2, b"\0\0\0\1")))),
              "RFC 8335 sec 2.1: the same by index"))
    s.append(("ip4_probe_neighbor",
              record(arp, link + ip4(1, icmp4(42, 0, 0x00010100, probe_object(3, b"\0\1\4\0" + REMOTE_IP4)))),
              "RFC 8335 sec 4.1: a query for a neighbor in the ARP table, without the L-bit"))
    s.append(("ip6_probe_address",
              record(link6 + ip6(58, icmp6(160, 0, struct.pack("!I", 0x00010101)
                                           + probe_object(3, b"\0\2\x10\0" + LOCAL_IP6)))),
              "RFC 8335 sec 2: the ICMPv6 request by address"))

    # --- RFC 1256, router discovery --------------------------------------------
    s.append(("ip4_router_solicitation",
              record(link + ip4(1, icmp4(10, 0, 0), ttl=1), *([link + ip4(1, icmp4(10, 0, 0), src=bytes(4))] * 9)),
              "RFC 1256 sec 4.2: a neighbor and a host with no address solicit, and the router answers"))
    s.append(("ip4_router_advertisement",
              record(link + ip4(1, icmp4(9, 0, 0x01020708, REMOTE_IP4 + bytes(4)), ttl=1)),
              "RFC 1256 sec 3: the message of another router, which a router does not answer"))
    routers = b"".join(LOCAL_IP4[:3] + bytes([20 + k]) + struct.pack("!i", k - 3) for k in range(7))
    s.append(("ip4_router_list",
              record(link + ip4(1, icmp4(9, 0, 0x07020001, routers), ttl=1),
                     *([link + ip4(1, icmp4(9, 0, 0x07020000, routers), ttl=1)] * 5)),
              "RFC 1256 sec 5.3: more routers than the list holds, each for one second, and then with no Lifetime"))

    # --- RFC 8504 sec 5.3, the limits on options --------------------------------
    s.append(("ip6_many_options",
              record(link6 + ip6(60, bytes([17, 2]) + b"\x1e\0" * 9 + b"\1\2\0\0" + udp(b"x", v6=True)),
                     link6 + ip6(0, bytes([60, 1]) + bytes(14) + bytes([17, 1]) + b"\1\x0c" + bytes(12)
                                 + udp(b"x", v6=True))),
              "RFC 8504 sec 5.3: nine options, and then padding past each of its two limits"))

    # --- RFC 1108, the label of a datagram ---------------------------------------
    for name, option, why in (("secret", b"\x82\x04\x5a\x80", "sec 2.7.2: a SYN with a label in the range of the interface"),
                              ("top", b"\x82\x03\x3d\x01", "sec 2.8.2: one above the range"),
                              ("reserved", b"\x82\x03\xf1\x01", "sec 2.3: a level that the table reserves"),
                              ("two_octets", b"\x01\x82\x05\x5a\x81\x02\x00\x00", "sec 2.4: a flag that is not assigned"),
                              ("extended", b"\x82\x03\x5a\x85\x03\x01\x00\x00", "sec 3.6: an Extended Security Option")):
        s.append(("ip4_label_" + name, record(link + ip4(6, tcp(0x02), options=option), link + ip4(1, icmp4(8, 0, 1, b"x"), options=option)),
                  "RFC 1108 " + why))
    s.append(("ip4_label_wanted", record(link + ip4(1, icmp4(12, 1, 130 << 24, ip4(17, udp(b"x"), src=LOCAL_IP4, dst=REMOTE_IP4))),
                                         link + ip4(1, icmp4(8, 0, 1, b"x"))),
              "RFC 1108 sec 2.8.1: a peer that asks for the option, and then an Echo Request"))

    # --- RFC 5969, a packet in the tunnel ----------------------------------------
    out6 = bytes.fromhex("20014860000000000000000000008888")
    echo6 = ip6(58, icmp6(128, 0, bytes(4) + b"abcd", src=out6), src=out6)
    whole6 = ip4(41, ip6(17, udp(b"idemip" * 8, src=REMOTE_IP6, dst=LOCAL_IP6, v6=True)))[20:]
    world6 = ip6(17, udp(b"idemip" * 8, src=out6, dst=LOCAL_IP6, v6=True), src=out6)
    for name, data, why in (
            ("echo", record(link + ip4(41, echo6)), "sec 5: an Echo Request of the provider"),
            ("udp", record(link + ip4(41, whole6)), "sec 9.2: a packet of the domain"),
            ("forward", record(link + ip4(41, ip6(17, udp(b"x", v6=True), src=out6, dst=LOCAL_IP6[:7] + b"\7" + LOCAL_IP6[8:]))),
             "sec 7.1.1: an address of the site that no host has"),
            ("spoofed", record(link + ip4(41, echo6, src=bytes([192, 0, 2, 77]))), "sec 9.2: two sources that do not agree"),
            ("nested", record(link + ip4(41, ip6(41, echo6, src=out6))), "a tunnel in the tunnel, which nobody has"),
            ("short", record(link + ip4(41, echo6[:39])), "a packet that ends in its header"),
            ("fragments", record(link + ip4(41, world6[:48], flags=1, ident=0x4141),
                                 link + ip4(41, world6[48:], offset=6, ident=0x4141)), "RFC 4213 sec 3.6: two fragments"),
            ("probe", record(link + ip4(41, ip6(58, icmp6(135, 0, bytes(4) + LOCAL_IP6, src=out6), src=out6, hops=255))),
             "RFC 4213 sec 3.8: the probe of a neighbor")):
        s.append(("sixrd_" + name, data, "RFC 5969 " + why if why.startswith("sec") else why))

    # --- RFC 6333, a datagram in a packet of the AFTR ----------------------------
    link6 = eth(LOCAL_MAC, REMOTE_MAC, ETHERTYPE_IPV6)
    b4 = bytes([192, 0, 0, 2])
    far4 = bytes([203, 0, 113, 9])
    echo4 = ip4(1, icmp4(8, 0, 1, b"abcd"), src=far4, dst=b4)
    long4 = ip4(17, udp(b"idemip" * 8, src=far4, dst=b4), src=far4, dst=b4)
    for name, data, why in (
            ("echo", record(link6 + ip6(4, echo4)), "sec 5.2: an Echo Request from the far side of the AFTR"),
            ("udp", record(link6 + ip6(4, long4)), "sec 5.2: a datagram for this end"),
            ("stranger", record(link6 + ip6(4, echo4, src=out6)), "a packet of a node that is no AFTR"),
            ("nested", record(link6 + ip6(4, ip4(41, echo6, src=far4, dst=b4))), "a tunnel in the tunnel, which nobody has"),
            ("again", record(link6 + ip6(4, ip4(17, udp(b"x", src=far4, dst=far4), src=far4, dst=far4))),
             "a datagram that has no way but the tunnel"),
            ("short", record(link6 + ip6(4, echo4[:19])), "a datagram that ends in its header"),
            ("fragments", record(link6 + ip6(44, bytes([4, 0, 0, 1]) + b"BBBB" + long4[:48]),
                                 link6 + ip6(44, bytes([4, 0, 0, 48]) + b"BBBB" + long4[48:])), "sec 5.3: two fragments")):
        s.append(("dslite_" + name, data, "RFC 6333 " + why if why.startswith("sec") else why))

    # --- the short ones the first checks turn away ---------------------------
    s.append(("runt", record(b"\x01\x02\x03"),
              "a frame with no room for an Ethernet header, which is an error and not an unknown protocol"))
    s.append(("empty", record(b""), "a frame of no octets, which the entry refuses"))

    # Not a case about the walk: a case about the harness's own framing. A trailing octet with no
    # room for a length is a record of itself, and reading it was the first thing the fuzzer found.
    s.append(("trailing_octet", record(eth(BROADCAST, REMOTE_MAC, ETHERTYPE_ARP) + arp_req) + b"\x01",
              "an input ending in an octet with no length field, which is a record of one octet"))
    return s


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    for name, data, why in seeds():
        with open(os.path.join(out, name + ".bin"), "wb") as fh:
            fh.write(data)
        print("%-24s %4d octets  %s" % (name, len(data), why))
    return 0


if __name__ == "__main__":
    sys.exit(main())
