# Security

This document tells what idemIP takes from the network, what a build refuses to compile, what has no
check, and where to send a report.

## Attack surface

Each frame that a link driver gives `Dispatch.input` is hostile input. The receive path walks the
link layer, the internet layer and the transport layer of RFC 1122 sec 3.1 over that one frame. A
frame that fails a check of a layer drops, and `Dispatch.input` names the reason of the drop.

idemIP takes no memory from a heap. No source in `src/` calls `malloc`, `calloc`, `realloc` or
`free`. Each unit keeps its state in a borrow that the caller gives it, at offsets that the build
fixes.

## What fails the build

### A region past its borrow

`IDEMIP_ASSERT_REGION` holds each region of a borrow to `IDEMIP_ALIGN`, and holds its end at or
before the end of what holds it. A region that outgrows its borrow fails to compile, and the message
names the region.

### A short secret key

A static assertion in `idemip_config.h` holds `IDEMIP_TCP_ISN_SECRET_BYTES` to 16 octets or more.
RFC 6528 sec 3 says "Key lengths of 128 bits should be adequate."

## TCP sequence numbers

`TcpIsn` gives each initial sequence number by RFC 6528 sec 3, with FIPS 180-4 SHA-256 as the PRF
over the connection-id and the secret key. The key block and the state of the PRF are zeroed after
each read.

A SYN that finds no free TCB, or no room in the backlog of its listener, gets a SYN cookie of RFC
4987 and holds no TCB. The ACK of a valid cookie opens the connection.

## Forged TCP segments

A segment can come from a host that sees none of the connection. The data, the FIN, the window and the
timestamp of a segment count only where its sequence number is in the receive window and its
acknowledgment number is in the range of RFC 5961 sec 5.2. Its timestamp goes into TS.Recent after the
two tests (RFC 7323 sec 5.3). A reset must have the exact sequence number (RFC 5961 sec 3.2), and a SYN
does not end an open connection (RFC 5961 sec 4.2).

RFC 5961 sec 7 has a limit on the answers to such segments. idemIP counts them for each connection, so
the count of one connection shows nothing about another one.

A segment to a broadcast or multicast address gets no answer, and neither does one whose source names no
peer: the unspecified address, a broadcast or multicast address, or the address of this host (RFC 9293 sec
3.9.2.3, CVE-1999-0016). So one forged segment does not draw a reset from each host of a network.

A host that sees the connection can forge a segment that is good. TCP-AO stops that host.

## IPv4 source routes

RFC 1122 sec 3.2.1.8 and RFC 9293 sec 3.9.2.1 have a host answer along the source route of a datagram. So a
host that gives the address of another one as its source, with itself in the route, gets the answers. An
address is no proof of a peer with the feature on. TCP-AO is one.

The feature has these limits:

- A datagram whose route goes on to another host is dropped. A router raises `DispatchIfArgs::source_routing` on
  an interface to forward one, and RFC 1122 sec 3.3.5 has that switch off by default. A route takes a datagram
  past the rules of a firewall, and can send it between two routers many times (RFC 7126 sec 4.3.3).
- A route with a broadcast, multicast, loopback or reserved address in it is dropped, and so is a datagram
  with two routes or a bad pointer (RFC 6274 sec 3.13.2.3).
- A segment moves the route of an open connection only with the exact sequence number and a good ACK, which
  is what RFC 5961 has for a reset.

`IDEMIP_ENABLE_IP4_SOURCE_ROUTE=OFF` drops each datagram that has a source route, which RFC 6274 sec
3.13.2.3 asks for as the default.

## Directed broadcasts

A datagram to the broadcast address of a network can draw an answer from each host of it, which is the smurf
attack (CVE-1999-0513). `Ip4Forward` drops one by default, as RFC 2644 sec 3 has it, and gives no error for
it. A caller that needs them raises `IDEMIP_IP4_FORWARD_P_DIRECTED`.

## DHCPv6 answers that refuse

A server on the link can refuse each Request at once, and the client then starts again. `Dhcp6` sends at most
20 messages at once and one more each second (RFC 9915 sec 14.1). `IDEMIP_DHCP6_RATE_BUCKET` and
`IDEMIP_DHCP6_RATE_TOKEN_MS` set the two values.

## TCP authentication

`TcpAo` signs and checks TCP segments by RFC 5925, with the two algorithms of RFC 5926. A peer that
has a key gets no connection without a good MAC, and a reset without one does nothing. The check
compares each octet of the MAC, so its time does not show where the two differ. AES-128 has no table
that a key selects from. Each call zeroes its traffic keys.

The master keys stay in the borrow until `TcpAo.remove` or `TcpAo.clear`. idemIP does not make them.

## ICMP errors about a TCP connection

An ICMP message has no proof of its sender. Dispatch gives an error to a connection only where the
quoted sequence number is in flight, as RFC 5927 sec 4.1 has it. A hard error ends a connection that
is not open yet. An open connection goes on, and the application hears of the error. A connection with
TCP-AO ignores the hard errors, as RFC 5925 sec 7.8 has it.

A build with `IDEMIP_TCP_ICMP_HARD_ABORTS` at 1 lets a hard error end an open connection too. An
attacker that guesses a sequence number in flight can then end it.

## What has no check

### The secret key

idemIP does not make the key. The caller gives it to `TcpIsn.seed`, and a key shorter than
`IDEMIP_TCP_ISN_SECRET_BYTES` gets `IDEMIP_ERR`. Nothing checks where the key comes from. RFC 6528
sec 3 says that it "can either be a true random number [RFC4086] or some per-host secret". A key
that an attacker can guess lets the attacker guess sequence numbers.

### A peer that keeps its window at zero

RFC 9293 sec 3.8.6.1 says that a connection MUST stay open while the peer answers each zero-window probe. So a peer can
hold a TCB, and the data that waits on it, for as long as it answers (CVE-2008-4609). The same section leaves this to
"the implementation's resource management concerns". idemIP does not set a limit. The application knows what a
connection is worth, and it can close one at any time.

### A borrow that two callers share

A borrow belongs to the unit that the caller bound it to. Nothing stops a caller that gives the same
storage to two units, or that writes into a borrow while a call reads it.

## Harden the build

Build only the capabilities that the product uses. `IDEMIP_ENABLE_ETHERNET`, `IDEMIP_ENABLE_IPV4`,
`IDEMIP_ENABLE_IPV6`, `IDEMIP_ENABLE_TCP` and `IDEMIP_ENABLE_UDP` each remove their code when they
are `OFF`.

`IDEMIP_FUZZ=ON` builds `test/fuzz/fuzz_dispatch.c`, a libFuzzer harness over `Dispatch.input`,
with the address and undefined-behavior sanitizers on the library as well as the harness. The
`fuzz` workflow runs it on each push. A crash file is the whole reproduction.

## Report

Open a private security advisory at
<https://github.com/dstroy0/idemIP/security/advisories/new>, or write to dquigg123@gmail.com.
Include the version, the capabilities of the build, the compiler and the target, and the frames
that show the behavior. A crash file from `fuzz_dispatch` is enough.

This library has one maintainer. There is no patch SLA. Fixes land on `main`.

**Author:** dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
