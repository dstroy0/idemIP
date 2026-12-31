# idemIP

[![capabilities](https://github.com/dstroy0/idemIP/actions/workflows/capabilities.yml/badge.svg)](https://github.com/dstroy0/idemIP/actions/workflows/capabilities.yml)
[![verify](https://github.com/dstroy0/idemIP/actions/workflows/verify.yml/badge.svg)](https://github.com/dstroy0/idemIP/actions/workflows/verify.yml)
[![traceability](https://github.com/dstroy0/idemIP/actions/workflows/traceability.yml/badge.svg)](https://github.com/dstroy0/idemIP/actions/workflows/traceability.yml)
[![wcet](https://github.com/dstroy0/idemIP/actions/workflows/wcet.yml/badge.svg)](https://github.com/dstroy0/idemIP/actions/workflows/wcet.yml)
[![fuzz](https://github.com/dstroy0/idemIP/actions/workflows/fuzz.yml/badge.svg)](https://github.com/dstroy0/idemIP/actions/workflows/fuzz.yml)
[![coupling](https://github.com/dstroy0/idemIP/actions/workflows/coupling.yml/badge.svg)](https://github.com/dstroy0/idemIP/actions/workflows/coupling.yml)
[![CodeQL](https://github.com/dstroy0/idemIP/actions/workflows/codeql.yml/badge.svg)](https://github.com/dstroy0/idemIP/actions/workflows/codeql.yml)
[![SonarQube](https://github.com/dstroy0/idemIP/actions/workflows/SonarCloud.yml/badge.svg)](https://github.com/dstroy0/idemIP/actions/workflows/SonarCloud.yml)
[![quality gate](https://sonarcloud.io/api/project_badges/measure?project=dstroy0_idemIP&metric=alert_status)](https://sonarcloud.io/project/overview?id=dstroy0_idemIP)
[![pages](https://github.com/dstroy0/idemIP/actions/workflows/pages.yml/badge.svg)](https://github.com/dstroy0/idemIP/actions/workflows/pages.yml)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25700103.svg)](https://doi.org/10.5281/zenodo.25700103)

| At a glance  |                                                                                                                                                                                                                                                       |
| ------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Dependencies | [embedded_types](https://github.com/dstroy0/embedded_types) and [MMgr](https://github.com/dstroy0/MMgr) alone. No libc, no libm and no C++ library                                                                                                    |
| Memory       | 90,104 octets of static borrows at the default counts, 0 octets of heap, and no mutable variable at file scope in `src/`                                                                                                                              |
| Cryptography | ML-KEM-768, ML-DSA, SLH-DSA, LMS and HSS, sntrup761, X25519, Ed25519, ECDH and ECDSA on P-256, RSA, AES-GCM, AES-CCM, ChaCha20-Poly1305. CI follows the secrets of each module that has one, and fails at a branch or an address that comes from them |
| Tests        | 100 % of the lines, the branches and the conditions (MC/DC) of `src/`, less the code with a mark and its reason                                                                                                                                       |
| Standards    | [docs/verification.md](docs/verification.md) has the evidence for the objectives of DO-178C, DO-330, ISO 26262-8, IEC 61508-3 and NIST IR 8397, and what is open. Nobody certified this library                                                       |

A TCP/IP stack in C11 for targets that have no heap. It is independent of the operating system rather
than written against the absence of one: it asks for no allocation, no thread, no timer and no socket,
so it runs on bare hardware and under an OS alike. Where there is one, the OS is the caller - it hands
the stack the memory, reads it the clock, gives it the frames, and calls it on its own schedule.

The library allocates nothing. Every unit that holds state is handed one `embed_u8` array by the
caller, sized by a macro that unit publishes, and reads and writes nothing outside it. There is no
file-scope mutable anywhere in `src/`, so two instances of a unit share not one byte and the whole
footprint of a build is the arrays the application declared.

Under FreeRTOS a borrow is a static array or one task's buffer, and the millisecond clock is whatever
the port reads `xTaskGetTickCount()` into. SafeRTOS is the same integration with its certification
constraints already met, and for the reason the design has anyway: execution is sequential and memory
is mapped. A call runs to completion and returns - there is no callback, no re-entry and nothing that
blocks, so BUSY is the answer to a call that cannot run now and it comes back on a later tick.
`Tick.wait` gives the milliseconds to the next work of all the units that the tick drives, so a task
can sleep for that time or until the driver has a frame, and no timer is late. Every
byte a unit will ever touch is at a known offset in the array the caller declared, which the unit
publishes the size of, so the memory map is a compile-time fact rather than a run-time one. A borrow
belongs to whoever calls into it: keep it to one task or put your own lock around it, since the
library takes none of its own and holds nothing outside the array it was handed.

Both of those together bound the behaviour, and they bound it on each axis an analysis asks about. In
time: the clock is an argument, so a deadline is arithmetic on a number the caller passed rather than
a race against one the library read. In address: every byte a unit touches stands at a published
offset in the array the caller declared. In resource: that array is the resource, and there is no
second one to account for. In instruction: each namespace table is `const` and its initializer is
visible to every translation unit, so `TcpOut.build(work)` compiles to a direct call - no callback, no
pointer to branch through, nothing to re-enter. For any given input the outcome is predetermined, and
the branch space is enumerable rather than merely testable: a tool can walk an entry's operand block,
drive every branch out of it, and fuzz the wire paths against the same borrows. That is not a safety
case, but it is the part of one that a design usually has to be rewritten to produce.

`test/fuzz/` is the second half of that sentence taken up. `Dispatch.input` is one entry over one
frame that allocates nothing, so the harness is the borrows, a frame and the four numbers the caller
reads - no driver, no socket, no allocator interposition. Every borrow is cleared and rebound at the
head of each input and the clock is a function of the frame's place in it, so a crash file is the
whole reproduction. Every line and every branch of `src/` is measured besides, and the few that
cannot be reached each carry the argument for why, written beside them.

```c
#include "src/idemip.h"

ParsMemoriaeInternae(net_pool, IDEMIP_TOTAL_BORROW + 1024u);
LocusCarcerum(net_site, MMGR_MAXIMUM_SECURITY(net_pool));
MMGR_OWNERS(IDEMIP_OWNERS)

embed_u8 *isn_w = net_site.net_pool.persistent_buf_alloc(IDEMIP_TCP_ISN_BORROW, idemip_owner_tcp_isn); // a key: first
embed_u8 *netif_w = net_site.net_pool.persistent_buf_alloc(IDEMIP_NETIF_BORROW, idemip_owner_netif);
embed_u8 *arp_w = net_site.net_pool.persistent_buf_alloc(IDEMIP_ARP_BORROW, idemip_owner_arp);
```

The borrows with a key come first, so they are at the start of the pool. The temporary work of a call is at the other end,
with each other cell between the two. The release of a `MMGR_MAXIMUM_SECURITY` cell zeroes it, and idemIP zeroes no key by
itself. [SECURITY.md](SECURITY.md) has the units that hold one.

The run is one loop. No call of idemIP goes back into the program: each one returns, and the program reads what it says.

```c
for (;;)
{
    IDEMIP_TICK_IO(tick_w)->open_args = (TickOpenArgs){.now_ms = my_clock_ms(), .rand = my_random_word()};
    Tick.open(tick_w);
    while (Tick.drain(tick_w), IDEMIP_TICK_IO(tick_w)->status == IDEMIP_OK) // one frame of the driver, through the stack
    {
        const DispatchIo *const in = IDEMIP_DISPATCH_IO(dispatch_w);
        if ((in->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u && in->pcb_kind == IDEMIP_DISPATCH_PCB_TCP)
        {
            TcpOutRunArgs *const run = &IDEMIP_TCP_OUT_IO(tcp_w)->run_args;
            *run = (TcpOutRunArgs){.pcb = in->pcb, .len = (embed_u16)in->payload_len, .now_ms = my_clock_ms()};
            TcpOut.taken(tcp_w); // the program took the data, and the window opens
            *run = (TcpOutRunArgs){.pcb = in->pcb, .data = my_answer, .len = my_answer_len, .now_ms = my_clock_ms()};
            TcpOut.write(tcp_w); // builds the segments, and sends what the windows let out
        }
    }
    while (Tick.service(tick_w), IDEMIP_TICK_IO(tick_w)->status == IDEMIP_OK) {} // one timer that is due, each turn
    while (Tick.flush(tick_w), IDEMIP_TICK_IO(tick_w)->status == IDEMIP_OK) {}   // what waited for an address or the ring
    Tick.wait(tick_w);
    my_sleep_or_frame(IDEMIP_TICK_IO(tick_w)->until_ms); // to the next work, or to the next frame
}
```

`Tick.drain` hands each frame to `Dispatch.input`. A program with no scheduler of its own calls that entry itself.

`src/idemip.h` is the only header an application includes. It adds no type, macro or call of its
own; it names every unit's header, what the caller allocates, and the order things run in. Read its
opening comment for the worked example.

## Requirements

|            |                                                                    |
| ---------- | ------------------------------------------------------------------ |
| CMake      | 3.25 or newer                                                      |
| C compiler | any C11 compiler; the warning set and `-O2` apply to GCC and Clang |
| Python 3   | drives `test/harness.py`, which generates the Unity runners        |
| Ruby       | runs Unity's `generate_test_runner.rb`                             |
| Network    | once, so `FetchContent` can clone Unity v2.6.1 and embedded_types  |

Python and Ruby are needed only to build the tests.

`deps/mmgr` is the MMgr submodule. Clone with `git clone --recurse-submodules`, or run
`git submodule update --init` in an existing clone.

## Build

`tools/build.py` drives every tree here. A first build starts with `check`, which names each
prerequisite, what that part is needed for, and whether this host has it:

```
python tools/build.py check
python tools/build.py all
```

`all` builds the library from `src/`, then the `examples/` tree, then the suites, and runs ctest
over them. Each tree also has its own entry point:

```
python tools/build.py lib          the static library, plus the idemip_sizes tool
python tools/build.py examples     the examples/ tree
python tools/build.py tests        the suites, then ctest over them
python tools/build.py configure    write the CMake cache and stop
```

Every subcommand takes `--dry-run`, which prints the `cmake` and `ctest` invocations without
running them, and `-D`, which forwards a define to the configure step:

```
python tools/build.py lib --dry-run
python tools/build.py lib -D IDEMIP_ENABLE_TCP=OFF -D IDEMIP_ENABLE_UDP=OFF
```

The build directory lives outside the repository, and `.clangd` expects it at `../build`. That is
the default `tools/build.py` configures, and `--build-dir` moves it. By hand the same build is:

```
cmake -S . -B ../build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build ../build
ctest --test-dir ../build --output-on-failure
```

Release builds take `-Os` and link-time optimization, which is what folds the namespace
indirection. `IDEMIP_LTO=OFF` turns the latter off.

`IDEMIP_WORD_BITS` sets the machine word the whole build takes: 16, 32 or 64 bits. The default is 32,
the word of the ESP32.

A length, a count and an offset are an `embed_word`, so a word of 16 bits counts 65535 octets at most. Each sum
that a header of a packet can take past that number has 32 bits. An MMgr pool then has 65535 octets at most, and the borrows
of a build with each capability need more than one pool. An IPv6 packet of more than 65535 octets with its header does
not fit in the buffer of a reassembly, and a UDP-Lite Jumbogram with a Coverage of zero gets `IDEMIP_UDPLITE_REASON_ARG`.

## Capabilities

A capability is a set of translation units. CMake selects them, so a capability that is off reaches
the compiler as no file at all rather than as a file that compiles to nothing.

```
cmake -S . -B ../build -G Ninja -DIDEMIP_ENABLE_TCP=OFF -DIDEMIP_ENABLE_UDP=OFF
```

The feature tree is declared child to parent in `CMakeLists.txt`, over the helpers in
`cmake/FeatureTree.cmake`. `ETHERNET` is the root; each child names the parent it sits on, and a
build that turns a parent off is refused with the reason:

| capability               | sits on      | because                                                 |
| ------------------------ | ------------ | ------------------------------------------------------- |
| `IDEMIP_ENABLE_ETHERNET` | root         |                                                         |
| `IDEMIP_ENABLE_IPV4`     | ETHERNET     | `arp.h` resolves to a 48-bit Ethernet address (RFC 826) |
| `IDEMIP_ENABLE_IPV6`     | ETHERNET     | the link layer here is Ethernet II (RFC 2464)           |
| `IDEMIP_ENABLE_TCP`      | IPV4 or IPV6 | the checksum covers a pseudo-header                     |
| `IDEMIP_ENABLE_UDP`      | IPV4 or IPV6 | the checksum covers a pseudo-header                     |

Each value reaches the library and every consumer as a compile definition, because
`idemip_config.h` sizes tables with them: `IDEMIP_TIMEOUTS` is arithmetic over the five.

| feature                               | default | RFC                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| ------------------------------------- | ------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `IDEMIP_ENABLE_DNS_EDNS`              | ON      | Extension Mechanisms for DNS (EDNS(0)) (RFC 6891)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `IDEMIP_ENABLE_DNS_PTR`               | ON      | The host name of an address, from PTR records (RFC 3596 sec 2.5)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `IDEMIP_ENABLE_ND6_RS_RETRANSMIT`     | ON      | Packet-Loss Resiliency for Router Solicitations (RFC 7559)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `IDEMIP_ENABLE_DHCP4_CLIENT_ID`       | ON      | Node-specific Client Identifiers for Dynamic Host Configuration Protocol Version Four (DHCPv4) (RFC 4361), Client Identifier Option in DHCP Server Replies (RFC 6842)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `IDEMIP_ENABLE_ND6_GRATUITOUS_NA`     | ON      | Gratuitous Neighbor Discovery: Creating Neighbor Cache Entries on First-Hop Routers (RFC 9131)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `IDEMIP_ENABLE_ND6_UNREACHABLE`       | ON      | Neighbor Unreachability Detection Is Too Impatient (RFC 7048)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `IDEMIP_ENABLE_ND6_ENHANCED_DAD`      | ON      | Enhanced Duplicate Address Detection (RFC 7527)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `IDEMIP_ENABLE_ND6_SOURCE_ROUTER`     | ON      | First-Hop Router Selection by Hosts in a Multi-Prefix Network (RFC 8028)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `IDEMIP_ENABLE_DHCP4_V6ONLY`          | ON      | IPv6-Only Preferred Option for DHCPv4 (RFC 8925)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `IDEMIP_ENABLE_TCP_PRR`               | ON      | Proportional Rate Reduction (PRR) (RFC 9937)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `IDEMIP_ENABLE_IP4_IDENT`             | ON      | Updated Specification of the IPv4 ID Field (RFC 6864)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `IDEMIP_ENABLE_ICMP_MULTIPART`        | ON      | Extended ICMP to Support Multi-Part Messages (RFC 4884)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `IDEMIP_ENABLE_UDP_ZERO_CKSUM`        | ON      | Applicability Statement for the Use of IPv6 UDP Datagrams with Zero Checksums (RFC 6936)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `IDEMIP_ENABLE_TCP_EFF_MSS`           | ON      | TCP Options and Maximum Segment Size (MSS) (RFC 6691)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `IDEMIP_ENABLE_ND6_OPTIMISTIC_DAD`    | ON      | Optimistic Duplicate Address Detection (DAD) for IPv6 (RFC 4429)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `IDEMIP_ENABLE_TCP_RACK`              | ON      | The RACK-TLP Loss Detection Algorithm for TCP (RFC 8985), An Extension to the Selective Acknowledgement (SACK) Option for TCP (RFC 2883)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `IDEMIP_ENABLE_TCP_CUBIC`             | ON      | CUBIC for Fast and Long-Distance Networks (RFC 9438)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `IDEMIP_ENABLE_TCP_HYSTART`           | ON      | HyStart++: Modified Slow Start for TCP (RFC 9406)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `IDEMIP_ENABLE_ND6_RA_FLAGS`          | ON      | IPv6 Router Advertisement Flags Option (RFC 5175)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `IDEMIP_ENABLE_DHCP6_PD`              | ON      | Prefix delegation of the Dynamic Host Configuration Protocol for IPv6 (DHCPv6) (RFC 9915 sec 6.3)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `IDEMIP_ENABLE_DHCP6_PD_EXCLUDE`      | ON      | Prefix Exclude Option for DHCPv6-based Prefix Delegation (RFC 6603)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `IDEMIP_ENABLE_DNSSL`                 | ON      | The DNS Search List of an interface, from the routers of its link (RFC 8106 sec 5.2 and sec 6.1). An interface with no borrow for it passes over the option.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `IDEMIP_ENABLE_NAT64`                 | ON      | Discovering PREF64 in Router Advertisements (RFC 8781), and the IPv6 addresses of IPv4/IPv6 translators (RFC 6052)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `IDEMIP_ENABLE_NAT64_DNS`             | ON      | Discovery of the IPv6 Prefix Used for IPv6 Address Synthesis (RFC 7050). A host whose routers give no NAT64 prefix asks a DNS server for it, with no call of the application. It needs the resolver.                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `IDEMIP_ENABLE_ND6_TEMPORARY_RULES`   | ON      | Temporary addresses on or off for one prefix, which overrides the setting of the interface (RFC 8981 sec 3.7).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `IDEMIP_ENABLE_ND6_LOAD_SHARING`      | ON      | IPv6 Host-to-Router Load Sharing (RFC 4311)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `IDEMIP_ENABLE_IP6_IDENT`             | ON      | Security Implications of Predictable Fragment Identification Values (RFC 7739)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `IDEMIP_ENABLE_IP4_IDENT_PERMUTE`     | ON      | Unpredictable IPv4 Identifications: Security Considerations for Transient Numeric Identifiers Employed in Network Protocols (RFC 9416), Security Assessment of the Internet Protocol Version 4 (RFC 6274)                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `IDEMIP_ENABLE_TCP_TS_OFFSET`         | ON      | The per-connection timestamp offset of TCP Extensions for High Performance (RFC 7323 sec 5.4)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `IDEMIP_ENABLE_ND6_ROUTER`            | ON      | The Router Advertisements of a router (RFC 4861 sec 6.2), which `src/nd/ndp.h` sends and answers with from the receive path and from the tick, Improving the Reaction of Customer Edge Routers to IPv6 Renumbering Events (RFC 9096)                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `IDEMIP_ENABLE_DHCP_ANONYMITY`        | ON      | Anonymity Profiles for DHCP Clients (RFC 7844), which each interface asks for                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `IDEMIP_ENABLE_DHCP4_FORCERENEW`      | ON      | DHCP reconfigure extension (RFC 3203) with Forcerenew Nonce Authentication (RFC 6704)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `IDEMIP_ENABLE_DHCP6_RECONFIGURE`     | ON      | The Reconfigure message of a DHCPv6 server (RFC 9915 sec 18.2.11) with the Reconfiguration Key Authentication Protocol of sec 20.4. A client takes one where its configuration asks for it.                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `IDEMIP_ENABLE_DHCP4_FQDN`            | ON      | The Dynamic Host Configuration Protocol (DHCP) Client Fully Qualified Domain Name (FQDN) Option (RFC 4702)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `IDEMIP_ENABLE_DHCP4_INFORM`          | ON      | The DHCPINFORM of a static address (RFC 2131 sec 3.4)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `IDEMIP_ENABLE_DHCP4_VENDOR_CLASS`    | ON      | Vendor class identifier of the DHCPv4 client (RFC 2132 sec 9.13)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `IDEMIP_ENABLE_DHCP4_RAPID_COMMIT`    | ON      | Rapid Commit Option for the Dynamic Host Configuration Protocol version 4 (DHCPv4) (RFC 4039)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `IDEMIP_ENABLE_TCP_FASTOPEN`          | ON      | TCP Fast Open (RFC 7413)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `IDEMIP_ENABLE_TCP_AO`                | ON      | The TCP Authentication Option (RFC 5925), Cryptographic Algorithms for the TCP Authentication Option (TCP-AO) (RFC 5926)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `IDEMIP_ENABLE_TCP_ICMP`              | ON      | The ICMP errors of a TCP connection (RFC 9293 sec 3.9.2.2), ICMP Attacks against TCP (RFC 5927)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `IDEMIP_ENABLE_TCP_ACCECN`            | ON      | More Accurate Explicit Congestion Notification (AccECN) Feedback in TCP (RFC 9768)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `IDEMIP_ENABLE_TCP_DSACK`             | ON      | An Extension to the Selective Acknowledgement (SACK) Option for TCP (RFC 2883), the report of data that came two times, which RFC 9768 sec 3.1.1 needs                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `IDEMIP_ENABLE_TCP_PACING`            | ON      | The pace of the segments of a connection (RFC 9937 sec 6.4), which sends a window over its round trip and bounds each burst                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE`   | ON      | Reducing the TIME-WAIT State Using TCP Timestamps (RFC 6191), with the rules of RFC 9293 sec 3.6.1                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `IDEMIP_ENABLE_TCP_PERSIST`           | ON      | Zero-window probes (RFC 9293 sec 3.8.6.1) and the override timeout of the sender (sec 3.8.6.2.1)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `IDEMIP_ENABLE_TCP_RCV_SWS`           | ON      | Silly window syndrome avoidance in the receiver (RFC 9293 sec 3.8.6.2.2)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `IDEMIP_ENABLE_TCP_URGENT`            | ON      | The urgent mechanism of the sender (RFC 9293 sec 3.8.5)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `IDEMIP_ENABLE_STATS_HC`              | ON      | Counters of 64 bits, the high capacity groups (RFC 4293 sec 5)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `IDEMIP_ENABLE_ICMP_PROBE`            | ON      | PROBE: A Utility for Probing Interfaces (RFC 8335)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `IDEMIP_ENABLE_ICMP_ERRORS`           | ON      | The ICMP errors for the datagrams that the receive path drops (RFC 1122 sec 3.2.2, RFC 4443 sec 3), and for a reassembly that times out (RFC 1122 sec 3.3.2, RFC 8200 sec 4.5)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `IDEMIP_ENABLE_IP_OUTPUT`             | ON      | The send path of IPv4 and IPv6: the route, the source address, ARP or Neighbor Discovery, the header and the fragments (RFC 1122 sec 3.3.1 and sec 3.3.4.3, RFC 791 sec 3.2, RFC 4861 sec 5.2 and sec 7.2.2, RFC 6724, RFC 8200 sec 4.5)                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `IDEMIP_ENABLE_NDP`                   | ON      | Neighbor Discovery and address configuration of an interface, run from the receive path and from the tick: the link-local address, its test, the prefixes and the routers of an advertisement, the answers to the neighbors, and the advertisements of a router (RFC 4861, RFC 4862)                                                                                                                                                                                                                                                                                                                                                                             |
| `IDEMIP_ENABLE_IP4_CONFIG`            | ON      | The IPv4 addresses of an interface, run from the receive path and from the tick: the test and the defense of each one (RFC 5227), the lease of DHCP with its routes (RFC 2131, RFC 3442), and the link-local address of a link with no other one (RFC 3927). `IDEMIP_IP4_CONFIG_LOCAL_WAIT_MS` is the wait for a server before a link-local address, and `IDEMIP_IP4_CONFIG_LOCAL_KEEP_MS` the time that one stays after a lease comes.                                                                                                                                                                                                                          |
| `IDEMIP_ENABLE_IP6_CONFIG`            | ON      | The DHCPv6 client of an interface, run from the receive path and from the tick (RFC 9915). A router with the M flag starts it for an address, one with the O flag for the other configuration (RFC 4861 sec 4.2), and one with the P flag for a prefix (RFC 9762). It gives the address to the interface after the test, it declines one that another node has, and it confirms its leases on a link that comes back. `IDEMIP_IP6_CONFIG_REFRESH_MS` is the least time between two exchanges for a change of the prefixes of the link.                                                                                                                           |
| `IDEMIP_ENABLE_IP6_SUBNETS`           | ON      | The subnets of the delegated prefixes of a router, run from the lease and from the tick (RFC 7084 sec 4.2 and sec 4.3). Each interface that is not an uplink gets one prefix of 64 bits, with an address and the Router Advertisements for it. A prefix that ends goes out with lifetimes of 0 (RFC 9096 sec 3.5). A packet to a part of the prefix that no interface has goes to no default router. `IDEMIP_IP6_SUBNETS_PREFIXES` is the number of the prefixes, and `IDEMIP_IP6_SUBNETS_RETRY_MS` the time before the next try of an interface that had no room. It needs `IDEMIP_ENABLE_IP6_CONFIG`, `IDEMIP_ENABLE_DHCP6_PD` and `IDEMIP_ENABLE_ND6_ROUTER`. |
| `IDEMIP_ENABLE_IP6_LOCAL_PREFIX`      | ON      | A unique local prefix that a router makes for itself (RFC 4193 sec 3.2, RFC 7084 sec 4.3). The caller stores it, so that the node has the same one after a restart.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `IDEMIP_ENABLE_UDP_OUTPUT`            | ON      | The sender of user datagrams: the header, the checksum, the options and the UDP fragments of a datagram of a binding (RFC 768, RFC 3828, RFC 9868 sec 11.4)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `IDEMIP_ENABLE_UDP_GROUPS`            | ON      | The groups and the sources of each UDP binding: a datagram to a group goes to each binding that takes it from its source, and to no other (RFC 9776 sec 3, RFC 9777 sec 4, RFC 4607 sec 4.2)                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `IDEMIP_ENABLE_RESOLVER`              | ON      | The stub resolver of a node, run from the receive path and from the tick (RFC 1035, RFC 5452). The leases of DHCPv4 and DHCPv6 and the routers give it its servers, and those of DHCP have precedence (RFC 8106 sec 5.3.1). An application calls `Resolver.resolve` until the answer is there. An answer that a datagram has no room for comes over TCP (RFC 7766). It needs UDP and the send path.                                                                                                                                                                                                                                                              |
| `IDEMIP_ENABLE_FORWARD`               | ON      | The forwarding path of a router, run from the receive path: the route, the decision, the options, the Redirect and each ICMP error of a datagram for another host (RFC 1812 sec 5.2.1, RFC 8200 sec 3, RFC 4861 sec 8.2). A node that binds no such unit is a host                                                                                                                                                                                                                                                                                                                                                                                               |
| `IDEMIP_ENABLE_QUERIER`               | ON      | The multicast router part of IGMP and MLD, and the forwarding of a group to each link that has a listener: the queries, the election, the filter of each group with its sources, and the hosts and routers of the older versions (RFC 9776 sec 6 and sec 7.3, RFC 9777 sec 7 and sec 8.3, RFC 1812 sec 5.2.8 and sec 5.3.10). It needs `IDEMIP_ENABLE_FORWARD`. A node that binds no such unit forwards no group                                                                                                                                                                                                                                                 |
| `IDEMIP_ENABLE_IRDP_ROUTER`           | ON      | The Router Advertisements of an IPv4 router, ICMP Router Discovery Messages (RFC 1256 sec 4). An interface sends none until the caller starts it. With `IDEMIP_ENABLE_IP4_CONFIG`, the unit of the interface sends each message, answers each solicitation, withdraws each address that goes and joins the group of the routers.                                                                                                                                                                                                                                                                                                                                 |
| `IDEMIP_ENABLE_IRDP_HOST`             | ON      | The default router list of an IPv4 host, ICMP Router Discovery Messages (RFC 1256 sec 5). With `IDEMIP_ENABLE_IP4_CONFIG`, the unit of the interface runs the list and writes each router to the routing table. An interface with no list ignores each advertisement.                                                                                                                                                                                                                                                                                                                                                                                            |
| `IDEMIP_ENABLE_ICMP_MSG_STATS`        | ON      | ICMP messages by their type, icmpMsgStatsTable (RFC 4293 sec 5)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `IDEMIP_ENABLE_UDP_OPTIONS`           | ON      | Transport Options for UDP (RFC 9868)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `IDEMIP_ENABLE_IP4_SOURCE_ROUTE`      | ON      | The source route options of the Internet Protocol (RFC 791 sec 3.1), with the return routes of RFC 1122 sec 3.2.1.8 and RFC 9293 sec 3.9.2.1                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `IDEMIP_ENABLE_IP4_SECURITY`          | ON      | The Basic Security Option of the Internet Protocol (RFC 1108), which Requirements for IP Version 4 Routers asks for (RFC 1812 sec 5.3.13.2). An interface with parameters from `Netif.set_security` drops each datagram out of its range, and puts a label in what it sends. A TCP connection has one label. An interface with no parameters sends each option on as it is                                                                                                                                                                                                                                                                                       |
| `IDEMIP_ENABLE_IP4_FORWARD_OPTIONS`   | ON      | The source routes, Record Route and Internet Timestamp of a forwarded datagram, by Requirements for IP Version 4 Routers (RFC 1812 sec 5.3.13), and the last two in an Echo Reply (RFC 1122 sec 3.2.2.6)                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `IDEMIP_ENABLE_IP4_REVERSE_PATH`      | ON      | The source address validation of a forwarded datagram, by Requirements for IP Version 4 Routers (RFC 1812 sec 5.3.8) and Ingress Filtering for Multihomed Networks (RFC 3704). A caller turns it on for each interface.                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `IDEMIP_ENABLE_IP6_REVERSE_PATH`      | ON      | The source address validation of a forwarded IPv6 packet, by Network Ingress Filtering (RFC 2827, BCP 38) with the strict method of RFC 3704 sec 2.2. A caller turns it on for each interface.                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `IDEMIP_ENABLE_IP4_DEAD_GATEWAY`      | ON      | The dead gateway detection of the routing table, with the choice of a new gateway (RFC 1122 sec 3.3.1.4 and sec 3.3.1.5). The send path gives the advice and sends the probes.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `IDEMIP_ENABLE_IP4_SECONDARY`         | ON      | More than one IPv4 address for an interface (RFC 791 sec 3.2). The source address of a datagram is the one of the network that the next hop is on (RFC 1122 sec 3.3.4.3). `IDEMIP_IP4_ADDRESSES` is the number.                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `IDEMIP_ENABLE_RA_UNICAST`            | ON      | The unicast answers of a router, Reducing Energy Consumption of Router Advertisements (RFC 7772 sec 5.1)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `IDEMIP_ENABLE_RA_SEARCH_LIST`        | ON      | The DNS Search List option of a router (RFC 8106 sec 5.2, RFC 7084 sec 4.3). The names are a part of its configuration.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `IDEMIP_ENABLE_IP6_OPTION_LIMITS`     | ON      | The limits of a host on the extension header options of a packet, IPv6 Node Requirements (RFC 8504 sec 5.3)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `IDEMIP_ENABLE_SIXRD`                 | ON      | IPv6 of a site through the IPv4 network of its provider: the 6rd tunnel of a customer edge router, DHCPv4 option 212 and the test of each source (RFC 5969, RFC 4213, RFC 7084 sec 4.4.1)                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `IDEMIP_ENABLE_DSLITE`                | ON      | IPv4 of a site through the IPv6 network of its provider: the DS-Lite tunnel of a customer edge router or of a host, DHCPv6 option 64 and the address of its AFTR from DNS (RFC 6333, RFC 6334, RFC 2473, RFC 7084 sec 4.4.2)                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `IDEMIP_ENABLE_IP6_KNOWN_LOCAL`       | ON      | Prioritizing Known-Local IPv6 ULAs Through Address Selection Policy (RFC 10076 sec 3.3)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `IDEMIP_ENABLE_IP6_SOURCE_PREFERENCE` | ON      | An application, or the administrator, prefers a public source address to a temporary one (RFC 6724 sec 5 rule 7)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `IDEMIP_ENABLE_SSM`                   | ON      | The host rules for Source-Specific Multicast in IGMPv3 and MLDv2 (RFC 4604 sec 2, RFC 4607 sec 4.1)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `IDEMIP_ENABLE_PD_PREFERRED`          | ON      | Using Router Advertisements to Signal the Availability of DHCPv6 Prefix Delegation to Clients (RFC 9762 sec 7), and the P flag of a router (sec 6)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |

The cryptography that no unit of the stack uses is off. A program turns on what it uses, and
`-DIDEMIP_CRYPTO_ALL=ON` turns on each module.

| module                            | default | document                                                                                                                                                                                                |
| --------------------------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `IDEMIP_ENABLE_SHA512`            | OFF     | SHA-512, SHA-384, SHA-512/224 and SHA-512/256 (FIPS 180-4), with HMAC (FIPS 198-1)                                                                                                                      |
| `IDEMIP_ENABLE_SHA3`              | OFF     | SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE128 and SHAKE256 (FIPS 202)                                                                                                                                |
| `IDEMIP_ENABLE_MD4`               | OFF     | The MD4 Message-Digest Algorithm (RFC 1320), for the NT hash of NTLM alone                                                                                                                              |
| `IDEMIP_ENABLE_AES_CTR`           | OFF     | The counter mode of AES-128 and AES-256 (SP 800-38A)                                                                                                                                                    |
| `IDEMIP_ENABLE_AES_GCM`           | OFF     | AES-GCM with a nonce of 96 bits and a tag of 128 bits (SP 800-38D, RFC 5116)                                                                                                                            |
| `IDEMIP_ENABLE_AES_CCM`           | OFF     | AES-CCM with a tag of 128 bits (SP 800-38C, RFC 5116)                                                                                                                                                   |
| `IDEMIP_ENABLE_CHACHA20_POLY1305` | OFF     | ChaCha20 and Poly1305 (RFC 8439), and the packet cipher of OpenSSH over the two                                                                                                                         |
| `IDEMIP_ENABLE_HKDF`              | OFF     | HKDF with SHA-256 and SHA-384 (RFC 5869), with HKDF-Expand-Label (RFC 8446 sec 7.1)                                                                                                                     |
| `IDEMIP_ENABLE_KDF_COUNTER`       | OFF     | The KDF in counter mode with HMAC-SHA-256 (SP 800-108)                                                                                                                                                  |
| `IDEMIP_ENABLE_ENTROPY_SOURCE`    | OFF     | The health tests of an entropy source, over the noise of the program (SP 800-90B sec 4)                                                                                                                 |
| `IDEMIP_ENABLE_HMAC_DRBG`         | OFF     | HMAC_DRBG with SHA-512 (SP 800-90A sec 10.1.2), with the seeds of SP 800-90C sec 5                                                                                                                      |
| `IDEMIP_ENABLE_CHACHA20_RNG`      | OFF     | A generator over ChaCha20, with a key from the platform and a new key at each call                                                                                                                      |
| `IDEMIP_ENABLE_X25519`            | OFF     | The key exchange X25519 (RFC 7748)                                                                                                                                                                      |
| `IDEMIP_ENABLE_ED25519`           | OFF     | The signature Ed25519 (RFC 8032 sec 5.1)                                                                                                                                                                |
| `IDEMIP_ENABLE_DH_GROUP14`        | OFF     | Diffie-Hellman with the group of 2048 bits (RFC 3526 sec 3), and the limits of RFC 8268 sec 4                                                                                                           |
| `IDEMIP_ENABLE_RSA`               | OFF     | RSASSA-PSS and RSASSA-PKCS1-v1_5 with 2048 bits or more (RFC 8017, FIPS 186-5 sec 5)                                                                                                                    |
| `IDEMIP_ENABLE_ECDSA_P256`        | OFF     | Deterministic ECDSA on P-256 with SHA-256, and its key pairs (FIPS 186-5 sec 6, RFC 6979)                                                                                                               |
| `IDEMIP_ENABLE_ECDH_P256`         | OFF     | The key exchange ECDH on P-256 (RFC 5903)                                                                                                                                                               |
| `IDEMIP_ENABLE_ML_KEM`            | OFF     | ML-KEM-768 (FIPS 203), with the checks of its keys                                                                                                                                                      |
| `IDEMIP_ENABLE_ML_DSA`            | OFF     | ML-DSA-44, ML-DSA-65 and ML-DSA-87 with random octets in each signature (FIPS 204)                                                                                                                      |
| `IDEMIP_ENABLE_TWIDDLE_CHECK`     | OFF     | A proof of each twiddle constant of ML-KEM and ML-DSA at its use: a certificate of Proth for the modulus, and a chain of squares for each root. An entry that finds a fault clears its output and fails |
| `IDEMIP_ENABLE_SLH_DSA`           | OFF     | SLH-DSA, the twelve sets of FIPS 205, with random octets in each signature                                                                                                                              |
| `IDEMIP_ENABLE_SNTRUP761`         | OFF     | sntrup761 (Streamlined NTRU Prime), for the key exchange of OpenSSH                                                                                                                                     |
| `IDEMIP_ENABLE_LMS`               | OFF     | LMS and HSS (RFC 8554, RFC 9858), the check of a signature                                                                                                                                              |

With `-DIDEMIP_SHA_ENGINE=ON`, the block compression of SHA-1 and SHA-2 comes from an accelerator. The
program defines the table of `src/sha_engine.h`, and the library then has no software rounds.

With `-DIDEMIP_MODN_ENGINE=ON`, the product of two numbers modulo a third one comes from an accelerator,
through the table of `src/crypto/asymmetric/modn_engine.h`.

With `-DIDEMIP_AES_ENGINE=ON`, the cipher of AES comes from an accelerator in the same way, through the
table of `src/aes_engine.h`.

A build with no compile definitions gives the values in a header, `idemip_capabilities.h`, on its
include path. The Arduino IDE builds a library that way. `idemip_config.h` reads the header before
the first capability, and this repository holds no such header.

Where one unit serves both IP versions, the version arm is its own translation unit and the build
swaps in a stub for a version it left out. `src/ip/pseudo.c` holds the transport pseudo-header
branch once; `pseudo_v4.c` and `pseudo_v6.c` are the two forms, `pseudo_v4_off.c` and
`pseudo_v6_off.c` answer a version this build does not carry.

## Layout

```
CMakeLists.txt   the library, the capability tree, the tools and the test subdirectory
cmake/           FeatureTree.cmake: add_root_option, add_child_option, feature_sources,
                 feature_source_swap, enforce_mutually_exclusive_with_fallback
src/             the library, included as "src/..." with the repo root as the one include path
test/            one CTest target per suite, harness.py, and tools_test.py, the proof of the checkers
tools/           build.py, the entry point for every build; idemip_sizes.c, the footprint tool;
                 dev_env/, the checkers the repository runs over its own source
```

## What is here

**Link.** Ethernet II framing (RFC 894), the IEEE 802.1Q C-Tag, the MII management registers
(IEEE 802.3 Clause 22), the PHY driver contract, the DMA descriptor rings and their pin protocol,
the interface table, and a loopback interface (RFC 1122 sec 3.2.1.3, RFC 4291 sec 2.5.3).

**IPv4.** The header (RFC 791 sec 3.1), addresses (RFC 1122 sec 3.2.1.3), the routing table
(RFC 1122 sec 3.3.1) with its dead gateway detection and the state changes of an interface (RFC 1812 sec 5.3.12), forwarding (RFC 1812 sec 5.2.1.2, which `src/core/forward.h` runs for a router) with the source address validation of Ingress Filtering for Multihomed Networks (RFC 3704), under Changing the Default for Directed
Broadcasts in Routers (RFC 2644), fragmentation (RFC 791 sec 3.2) and
reassembly by the RFC 815 hole list, the Identification of the Updated Specification of the IPv4 ID
Field (RFC 6864) under Security Considerations for Transient Numeric Identifiers Employed in Network
Protocols (RFC 9416), Path MTU Discovery (RFC 1191), ARP (RFC 826) with its
translation table, the security options (RFC 1108), Address Conflict Detection (RFC 5227), Link-Local addressing (RFC 3927), ICMP
(RFC 792) under the RFC 1122 sec 3.2.2 origination rules, with each error that the receive path owes built there, Deprecation of ICMP Source Quench
Messages (RFC 6633), Formally Deprecating Some ICMPv4 Message Types (RFC 6918) and Extended ICMP to Support Multi-Part Messages (RFC 4884), PROBE: A Utility for Probing Interfaces (RFC 8335) in ICMP and ICMPv6, ICMP Router Discovery Messages (RFC 1256) for a router and for a host, IGMPv3 (RFC 9776, with the RFC 5790
lightweight model and the RFC 4604 host rules for Source-Specific Multicast for IP, RFC 4607) over IGMPv2 (RFC 2236), and DHCP (RFC 2131) with Node-specific Client
Identifiers for Dynamic Host Configuration Protocol Version Four (DHCPv4) (RFC 4361), the Client
Identifier Option in DHCP Server Replies (RFC 6842), the Rapid Commit Option for the Dynamic Host
Configuration Protocol version 4 (DHCPv4) (RFC 4039), The Dynamic Host Configuration Protocol (DHCP)
Client Fully Qualified Domain Name (FQDN) Option (RFC 4702), the vendor class identifier (RFC 2132 sec 9.13), the DHCP reconfigure extension (RFC 3203) with Forcerenew Nonce Authentication
(RFC 6704), Anonymity Profiles for DHCP Clients (RFC 7844) and the IPv6-Only Preferred Option for DHCPv4
(RFC 8925).

**IPv6.** The header and its extension chain (RFC 8200 sec 3), addresses (RFC 4291 sec 2) with the
zones of RFC 4007, default address selection (RFC 6724, with the policy table and the known-local ULAs of RFC 10076), forwarding by the same unit, fragmentation and reassembly
(RFC 8200 sec 4.5) with Processing of IPv6 "Atomic" Fragments (RFC 6946), Implications of Oversized
IPv6 Header Chains (RFC 7112) and Generation of IPv6 Atomic Fragments Considered Harmful (RFC 8021), the option limits of IPv6 Node Requirements (RFC 8504 sec 5.3),
Path MTU Discovery (RFC 8201), IPv6 over Ethernet (RFC 2464), ICMPv6 (RFC 4443)
with Extended ICMP to Support Multi-Part Messages (RFC 4884), Neighbor Discovery (RFC 4861) with Default Router Preferences and More-Specific Routes (RFC 4191), the IPv6 Router Advertisement Flags Option (RFC 5175), the Router Advertisements of a router (RFC 4861 sec 6.2, which `src/nd/ndp.h` also runs) with Support for Adjustable Maximum Router Lifetimes per Link (RFC 8319) and Improving the Reaction of Customer Edge Routers to IPv6 Renumbering Events (RFC 9096), Reducing Energy Consumption of Router Advertisements (RFC 7772 sec 5.1),
Packet-Loss Resiliency for Router Solicitations (RFC 7559), Neighbor Unreachability Detection Is Too Impatient (RFC 7048), First-Hop Router Selection by Hosts in a Multi-Prefix Network (RFC 8028) and IPv6 Host-to-Router Load Sharing (RFC 4311), Dual-Stack Lite Broadband Deployments Following IPv4 Exhaustion (RFC 6333) with the DHCPv6 Option for Dual-Stack Lite (RFC 6334) over Generic Packet Tunneling in IPv6 (RFC 2473), IPv6 Rapid Deployment on IPv4 Infrastructures (6rd) (RFC 5969) over Basic Transition Mechanisms for IPv6 Hosts and Routers (RFC 4213) with Tunnelling of Explicit Congestion Notification (RFC 6040), Security Implications of Predictable Fragment Identification Values (RFC 7739), Updates to the IPv6 Multicast Addressing Architecture (RFC 7371), Duplicate Address Detection (RFC 4862 sec 5.4) with Gratuitous Neighbor Discovery: Creating Neighbor Cache Entries on First-Hop Routers (RFC 9131), Enhanced Duplicate Address Detection (RFC 7527) and Optimistic Duplicate Address Detection (DAD) for IPv6 (RFC 4429), SLAAC (RFC 4862 sec 5.3 and sec 5.5, which `src/nd/ndp.h` runs with the units of this list) with A Method for Generating Semantically Opaque Interface Identifiers with IPv6 Stateless Address Autoconfiguration (SLAAC) (RFC 7217), Recommendation on Stable IPv6 Interface Identifiers (RFC 8064) and Temporary Address Extensions for Stateless Address Autoconfiguration in IPv6 (RFC 8981), the RDNSS option (RFC 8106), Discovering PREF64 in Router Advertisements (RFC 8781) and Discovery of the IPv6 Prefix Used for IPv6 Address Synthesis (RFC 7050) with IPv6 Addressing of IPv4/IPv6 Translators (RFC 6052), MLDv2 (RFC 9777, with the RFC 5790 lightweight model and the RFC 4604 host rules for source-specific multicast) over MLD (RFC 2710), and DHCPv6 (RFC 9915) with prefix delegation, Using Router Advertisements to Signal the Availability of DHCPv6 Prefix Delegation to Clients (RFC 9762), Prefix Exclude Option for DHCPv6-based Prefix Delegation (RFC 6603) and Issues and Recommendations with Multiple Stateful DHCPv6 Options (RFC 7550). `src/netif/ip6_subnets.h` gives each link of a router its subnet of the delegated prefixes (RFC 7084 sec 4.3).

**Transport.** TCP (RFC 9293) — SEGMENT ARRIVES of sec 3.10.7, the calls of the application (sec 3.10.1 to sec 3.10.5)
with the connection, its data, its timers and its retransmissions run from them to the frames, and
windows with Proportional Rate Reduction (PRR) (RFC 9937), The RACK-TLP Loss Detection Algorithm for TCP (RFC 8985) with An Extension to the Selective Acknowledgement (SACK) Option for TCP (RFC 2883), CUBIC for Fast and Long-Distance Networks (RFC 9438), HyStart++: Modified Slow Start for TCP (RFC 9406), TCP Fast Open (RFC 7413), and TCP Options and Maximum Segment Size (MSS) (RFC 6691), the transmission control blocks and
queues, RFC 6528 initial sequence numbers, the timestamp offsets of RFC 7323 sec 5.4, The Addition of Explicit Congestion Notification (ECN) to IP (RFC 3168, with the reassembly rule of its sec 5.3) with More Accurate Explicit Congestion Notification (AccECN) Feedback in TCP (RFC 9768), and The TCP Authentication Option (RFC 5925) with Cryptographic Algorithms for the TCP Authentication Option (TCP-AO) (RFC 5926) and Sequence Number Extension for Windowed Protocols (RFC 9187), and the ICMP errors of RFC 9293 sec 3.9.2.2 with the tests of ICMP Attacks against TCP (RFC 5927), the segment that goes again at once for a smaller path (RFC 1191 sec 6.4, RFC 8201 sec 5.4), and Reducing the TIME-WAIT State Using TCP Timestamps (RFC 6191). A window at zero gets the probes of RFC 9293 sec 3.8.6.1, and the receive window opens by its sec 3.8.6.2.2. An IPv4 connection takes a source route from its application, or answers along the return route of its peer (sec 3.9.2.1). UDP
(RFC 768) with IPv6 and UDP Checksums for Tunneled Packets (RFC 6935), Transport Options for UDP (RFC 9868) with the UDP fragments of its sec 11.4 (the receive path reads the options and puts the fragments together, and `src/udp/udp_out.h` sends both), UDP-Lite (RFC 3828), raw bindings on an IP protocol number, and a stub resolver
(RFC 1035) with DNS over TCP (RFC 7766), EDNS(0) (RFC 6891) and Negative Caching of DNS Resolution Failures (RFC 9520). `src/dns/resolver.h` runs it with the servers of the leases and of the routers. `Resolver.resolve` gives each address of a name with the best one first (RFC 6724 sec 6, RFC 1123 sec 6.1.3.4). `Resolver.reverse` gives the host name of an address (RFC 1035 sec 3.5, RFC 3596 sec 2.5).

**Core.** The receive path from one frame to the pcb that owns it, with each datagram that came in
fragments put together on the way (RFC 1122 sec 3.1, RFC 8200 sec 4.5), the IPv4 send path from one payload to
the frames in the ring (RFC 1122 sec 3.4 SEND), with the datagram that waits for ARP (sec 2.3.2.2), the Redirect (sec 3.2.2.2),
Path MTU Discovery (RFC 1191) and the probes of a gateway (sec 3.3.1.4), the IGMP messages of the group table and the host's own copy
of a group datagram (RFC 1112 sec 6.2), the same send path for IPv6, with the packet that waits for its neighbor, the
Destination Unreachable for one that gives no answer (RFC 4861 sec 7.2.2), Path MTU Discovery (RFC 8201), the MLD
messages of the group table, and the ICMP replies and errors of both versions, each TCP segment with its SACK
blocks (RFC 2018 sec 4), the scheduler, the deadline list, and the management counters — Management Information Base for the Internet Protocol (IP) (RFC 4293)
for IPv4 and IPv6 and The Interfaces Group MIB (RFC 2863) as Ethernet has it (RFC 3635), with their
counters of 64 bits, the ICMP messages of each type (RFC 4293), and Management Information Base for the Transmission
Control Protocol (TCP) (RFC 4022) and Management Information Base for the User Datagram Protocol (UDP)
(RFC 4113).

**Cryptography.** SHA-1, SHA-224 and SHA-256 (FIPS 180-4) with HMAC (FIPS 198-1, RFC 2104), and AES-CMAC
(FIPS 197, SP 800-38B), which the stack uses. SHA-512 with its family, SHA-3, SHAKE and MD4 are modules that a
build turns on. Each one keeps its state in the memory of the caller, and passes the vectors of the NIST CAVP
and ACVP, except MD4, which has the test suite of RFC 1320. CI runs each one with its keys and its messages marked
as secret, and no branch and no address depends on them.
The counter mode, GCM and CCM are modules too, and they have the test vectors of their documents.
ChaCha20 with Poly1305, HKDF and the counter KDF have the vectors of their documents too.
HMAC_DRBG has a known-answer test from the CAVP, and it runs that test itself.
X25519 and Ed25519 have the vectors of RFC 7748 and RFC 8032.
RSA, ECDSA, ECDH and Diffie-Hellman have the vectors of their documents, and values that OpenSSL made.
ML-KEM, ML-DSA and SLH-DSA have vectors of NIST, and sntrup761 has values of the program in OpenSSH.
LMS has the vectors of its two documents and of NIST.

## Provenance and evidence

**The source.** `manifest.tsv` has the SHA-256 of each file of the tree and the commit of each submodule. The hook of the commit
writes it and signs it, and CI fails where a file, a line or the signature is not right. The commits have a signature of
the same key. An auditor with no network checks a copy with two commands:

```
gpg --import docs/signing-key.asc && gpg --verify manifest.tsv.asc manifest.tsv
grep -v '^#' manifest.tsv | cut -f1,3 | sed 's/\t/  /' | sha256sum -c --quiet
```

The fingerprint of the key is `4F5C 90B6 1FAA D427 F7DC B150 E603 975E 472D 00FE`. Compare it with one that did not come with the copy.

**The archive.** Zenodo keeps a copy of each GitHub release from 0.4.0 on, and gives it a DOI. [10.5281/zenodo.25700103](https://doi.org/10.5281/zenodo.25700103) is the newest
one, and its page has the DOI of each release. [CITATION.cff](CITATION.cff) has the metadata of a
citation, with the ORCID of the author: [0009-0009-8668-2308](https://orcid.org/0009-0009-8668-2308).

**The evidence.** Each push makes these again from the source, and fails where one of them is not right:

| Evidence                                                                 | Where                                                                 |
| ------------------------------------------------------------------------ | --------------------------------------------------------------------- |
| Each clause of an RFC or a NIST document, with its code and its case     | The file `tracematrix.csv` of the run `traceability`                  |
| Each clause down to its LLVM IR and to the instructions of each compiler | `clauses.tsv`, `functions.tsv` and `audit/` of the run `verify`       |
| Each unit of `src/` as each compiler makes it, function by function      | `units/` of the run `verify`                                          |
| The coverage of the lines, the branches and the conditions               | `cov.json` and `mcdc.json` of the run `traceability`                  |
| The worst-case path and the time of each entry                           | [`docs/wcet.tsv`](docs/wcet.tsv), in the tree and under the signature |

The artifacts of `verify` and of the coverage have a `manifest.tsv` of their own. They are of the sets of options that CI builds.
`harness.py` makes the same for a different set on your machine.

**The constants of the cryptography.** The twiddle constants of ML-KEM and ML-DSA are not a table to trust. A witness of Proth
proves each modulus prime, a double exponentiation proves the order of each root, and Lean proves that each entry of the C is the
power that its standard gives. With `IDEMIP_ENABLE_TWIDDLE_CHECK`, the program makes that check again at each use, so a glitch
that changes a constant gives no key and no signature.

## Formal proofs

[`theory/`](theory) has the proofs in Lean 4, with the axioms of Lean alone and no `sorry`. CI checks each one.

| Proof                                                                        | What it proves                                                                                                                                                                                                                                                                                          |
| ---------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`theory/time_determinism`](theory/time_determinism)                         | The padded call. A difference of two readings of a 32-bit clock is right through its wrap. A result never comes before its pad ends, and it comes less than one gap of the polls after. The pad never goes down and never goes over its ceiling. A held result does not depend on the work that made it |
| [`theory/twiddle_constants`](theory/twiddle_constants)                       | The theorem of Proth for a witness, the order of a root by two exponentiations, the two tables of the C, and that only one table passes the check of the C. The research paper is beside it                                                                                                             |
| [MMgr](https://github.com/dstroy0/MMgr/tree/main/theory)                     | The memory that each borrow comes from, and the ring that holds a frame                                                                                                                                                                                                                                 |
| [embedded_types](https://github.com/dstroy0/embedded_types/tree/main/theory) | The words, the atomics and the claims under both                                                                                                                                                                                                                                                        |

## Footprint

`tools/idemip_sizes.c` links the library and prints every borrow and their sum, as the compiler
computed them over `idemip_config.h`. It is run, never remembered. At the default counts
(`IDEMIP_NETIF_COUNT 2`, `IDEMIP_TCP_PCBS 5`, `IDEMIP_UDP_PCBS 8`, `IDEMIP_IP4_ADDRESSES 3`,
`IDEMIP_IP6_ADDRESSES 4`):

```
= IDEMIP_SHARED_BORROW         61992
= IDEMIP_PER_NETIF_BORROW      14056  x 2
  IDEMIP_TOTAL_BORROW          90104
```

The driver's frame buffers are the driver's and are in no borrow, so that total does not count
them. It does not count `IDEMIP_UDP_REASS_BORROW` either, which an application takes for each socket
that receives UDP fragments.

Every count is an `#ifndef` in `idemip_config.h`, so a definition reaching the compiler overrides
it. These are preprocessor definitions rather than CMake options:

```
cmake -S . -B ../build -G Ninja -DCMAKE_C_FLAGS=-DIDEMIP_TCP_PCBS=2
```

which takes the total above to 86792. The total has `IDEMIP_OUTPUT_DATAGRAMS` buffers of `IDEMIP_OUTPUT_BYTES`, 2 of
1500 octets, for the datagrams on their way out, and one buffer of `IDEMIP_REASS_BYTES`, 1500 octets, for
a datagram that came in fragments. RFC 8200 sec 5 allows no less for IPv6, and RFC 1122 sec 3.3.2 no less
than 576 for IPv4. Each borrow is a formula over the counts, never a number, and
each unit's `.c` carries `EMBED_STATIC_ASSERT(sizeof(<Unit>Ctx) <= IDEMIP_<UNIT>_CTX_BYTES)`, so a
context that outgrows its budget fails the build naming the macro to raise.

Each receive buffer has a lock, a loculus of the ring of MMgr, so a frame stays in its buffer until the program takes the
next one from `Tick.drain`. `MMGR_RING_LOCULI` is the number of locks, and it must not be below `IDEMIP_RX_DESCRIPTORS`.
The size of each `mmgr_ring` in the program follows it, so MMgr, idemIP and the program must have one value. The CMake
variable of that name sets it: 64, or 32 with a machine word of 16 bits, which has no more. A program that builds the
sources of MMgr itself sets it for them too.

## Tests

One CTest target per suite. A suite is a directory holding exactly one `.c` of file-scope
`void test_<name>(void)` cases; `harness.py` turns it into `unity_runner.c` through Unity's own
generator, and says so when the generator would walk past a case.

`test/CMakeLists.txt` maps each suite to the capabilities it drives. A suite whose capabilities are
off is skipped loudly, because silently dropping it would leave a passing run that tested less than
it looks like.

```
python test/harness.py suites            every suite, its cases, and the capabilities it needs
python test/harness.py cases <dir>       what Unity registered, and what it walked past
python test/harness.py deps --strict     dependencies a suite binds that no case asserts on
python test/unwired.py .                 identifiers a header defines that no library .c names
python test/tools_test.py                the proof that each gate finds its defects
python test/tools_test.py --list         what each gate finds, and what it does not see
```

`harness.py` also has each build and each check that a change needs. `build` makes a copy of the tree for each
set, builds it with `-Werror` and runs its suites, so more than one set can run at the same time:

```
python test/harness.py build                       the full set
python test/harness.py build --list                each set: one IP version, no TCP, each feature off, a word of 16 bits
python test/harness.py build ip4-only features-off two sets at the same time
python test/harness.py build all --suite test_tick one suite
python test/harness.py build target-powerpc        each suite on PowerPC in an emulator; target-thumb2 and target-s390x too
python test/harness.py each                        each file of src/ with each switch off alone, and with no list of files from CMake
python test/harness.py coverage                    each line and branch of src/ that no case takes; needs gcovr
python test/harness.py check                       the checks that need no build
python test/harness.py format                      clang-format over the changed C files
python test/harness.py trace                       measure the traceability matrix and write its register
python test/harness.py fuzz 60                     replay the seeds and the mutated inputs, then search for 60 seconds; needs clang
python test/harness.py verify                      the machine code of each compiler, compared; needs Linux, gcc, clang and llvm-objdump
python test/harness.py verify --module tcp_out     the same for one unit, with its GIMPLE and the C that Ghidra makes of it
python test/harness.py included                    the suites of MMgr at the commit of deps/mmgr, and the coverage of its source
python test/harness.py coupling                    a fault on each value that goes from one unit to another; needs Linux
python test/harness.py regress                     each defect that a repair took out, and the case that fails for it; needs Linux
python test/harness.py wcet                        the turns of each loop against its ceiling, and the time of each entry; needs Linux on x86-64
python test/harness.py footprint                   the memory of each unit
python test/harness.py docs                        the generated parts of docs/index.html
python test/harness.py ci                          wait for the workflows of the last commit; needs gh
python test/harness.py sonar                       what SonarCloud says of the main branch
python test/harness.py round                       all of them, for a push
```

The copies and the builds go to `build/harness`. `--root` moves them, and under WSL a root on the file system of Linux
is much faster: `--root ~/idemip_harness`.

`deps` and `unwired.py` are audit tools, not pass/fail gates. Both exist because a requirement encoded in a
header and never wired to a caller is invisible to a green test run.

### The gates

`harness.py check` and CI run these over the source. Each one fails the push:

| Gate                                         | It fails for                                                                                                                                                                                                                                                                                                                             |
| -------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `tools/dev_env/guards.py`                    | a table that sets a member which its build does not have, a namespace that `src/idemip.h` does not reach, a header of the C library, a type, macro or null pointer of it, or a call of one of its functions, a file name of a stray copy, a document that names a case which no suite has, a row of a table with a wrong number of cells |
| `tools/dev_env/deadstate.py`                 | a field that a unit writes into its borrow and never reads                                                                                                                                                                                                                                                                               |
| `tools/dev_env/counters.py`                  | a counter of the MIB that no code writes, or a register of them that is not true                                                                                                                                                                                                                                                         |
| `test/unwired_entries.py`                    | an entry of a unit that no code of `src/` calls and that `test/entries.txt` does not give to the application                                                                                                                                                                                                                             |
| `tools/dev_env/marks.py`                     | a mark that takes code out of the coverage and has no reason, or hides nothing                                                                                                                                                                                                                                                           |
| `test_refusals`                              | a public entry that reads a null borrow, that takes a borrow with no clear, or that a null operand stops                                                                                                                                                                                                                                 |
| `test/harness.py suites --strict`            | a case that a build does not run                                                                                                                                                                                                                                                                                                         |
| `tools/dev_env/rfc.py --audit`               | a quotation of a document that the document does not have                                                                                                                                                                                                                                                                                |
| `tools/dev_env/wcet.py --check`              | a loop of `src/` with no ceiling, a function that calls itself, and a row of `docs/wcet.tsv` or `docs/wcet.md` that is not what the source gives                                                                                                                                                                                         |
| `tools/dev_env/secrets_scan.py`              | a private key, a token of a service, a password, or a file that holds one                                                                                                                                                                                                                                                                |
| `tools/dev_env/tracematrix.py --check`       | a clause with no code or no test, and a function that changed while its test did not                                                                                                                                                                                                                                                     |
| `tools/dev_env/behavior.py --check`          | a page of `docs/behavior/` that does not have what the cases show, and a behavior that has no page                                                                                                                                                                                                                                       |
| `test/analyzers/codeql.py alerts`            | an alert of CodeQL in the C, the Python or the workflows, and an analysis that did not run                                                                                                                                                                                                                                               |
| `test/analyzers/codeql.py corpus`            | a known defect that CodeQL does not find, and a line of right code that it reports                                                                                                                                                                                                                                                       |
| `tools/dev_env/versions.py --check`          | a job of CI that does not record the version of its tools                                                                                                                                                                                                                                                                                |
| `harness.py coupling`                        | a value that goes from one unit to another, where no suite fails for a fault of it and `tools/dev_env/coupling.txt` does not have it                                                                                                                                                                                                     |
| `harness.py regress`                         | a repair of `src/` whose case passes when the defect of `tools/dev_env/regress.txt` goes back in, and a repair that is no longer in its file                                                                                                                                                                                             |
| `harness.py included`                        | a suite of MMgr that fails at the commit of `deps/mmgr`, and a line of MMgr that no suite of it takes                                                                                                                                                                                                                                    |
| `tools/crypto/test_gen_crypto_vectors.py`    | a table of known answers that its file in `test/vectors` does not give                                                                                                                                                                                                                                                                   |
| `tools/crypto/test_curate_crypto_vectors.py` | a vector that is not the one of Wycheproof, of the RFC or of openssl                                                                                                                                                                                                                                                                     |

A gate that passes says nothing when it cannot fail. So `test/tools_test.py` puts a defect of each kind into a copy of
this tree, and the gate must fail and must name it. It then empties each function of the gate, and that must show too.
A gate with no such proof fails CI. The builds check the rest: warnings as errors, the address and undefined behavior
sanitizers, each line and branch of `src/`, the effect of each condition (MC/DC), each feature off alone, and a fuzzer on
the receive path and on each parser of a whole message. `tools/dev_env/objects.py` reads the object code: MMgr must define
each symbol that the library needs, the stack of a call has a limit, and the cryptography has no divide. The cryptography
runs the vectors of NIST, of Project Wycheproof and of the RFCs. The coverage is of the code with no exclusion mark, and CI prints how much the marks hide.
`test/build_proof.py` puts a defect into the tree of each of these jobs too, and the job must stop at it.

[docs/threat-model.md](docs/threat-model.md) has the attacks, what stops each one, the case that shows it, and what nothing here stops.
[docs/verification.md](docs/verification.md) has what DO-178C, DO-330, ISO 26262-8, IEC 61508-3 and NIST IR 8397 ask for
about the code and the tools, the evidence for each, and what is open.

### Timing and worst-case execution time

[docs/wcet.md](docs/wcet.md) has the bound of each public entry, and [docs/wcet.tsv](docs/wcet.tsv) has the same rows for a program to
read. The tool writes both from the source:

- the guarantees of the architecture that make a bound possible: no recursion, no heap, no wait, and a ceiling on each loop
- the symbolic cost of an entry, as a sum of products of the defines of `src/idemip_config.h`
- each entry, with its worst-case path, the define or the class that bounds each loop inside it, and the worst time
  that a test saw
- the formulas for the use of the processor, the most frames of a link, and the time between two passes of the tick

`harness.py wcet turns` counts the turns of each loop over every suite and the corpora of the fuzzer, and fails where a loop goes
over its ceiling. `harness.py wcet times` measures each entry by `CLOCK_MONOTONIC`. CI runs both for each push. The times are the
worst that the tests saw on one machine, and not a proven bound: a product measures its own target, and the document says how.

### The machine code obeys the RFCs

A test shows that the build of one compiler obeys a clause. The program on the wire is what your compiler made of the source.
So `harness.py verify` builds the library many ways and compares the machine code: GCC, the newest GCC and Clang, for 64 bits
and for 32 bits, with link-time optimization and with none. It builds it for Thumb-2, PowerPC and s390x too, and their
programs run in an emulator. The last two have the high octet first. CI has a job of its own for it, and the job fails at the
first difference:

| Part     | What must be true                                                                                                                                                         |
| -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Behavior | Each build replays the same frames and messages, and sends the same octets, with the same statuses, verdicts and answers                                                  |
| IR       | The machine code of each function is what its LLVM IR gives, so a person can read the IR and know the program                                                             |
| Code     | Each clause of an RFC or of a NIST document that has code in `src/` has machine code in each build of a configuration that compiles it, and each instruction has a source |
| LTO      | The link gets a table of symbols from the build with no LTO. The image must define each one, and the other parts read that image                                          |

The job keeps a file for each function that carries a clause. It has the text of the clauses, the IR, and the instructions of
each compiler, so an auditor can follow a rule from the RFC to the machine. `clauses.tsv` has each clause with the number of
its instructions in each build, or the caller that the compiler folded it into.

It also keeps a folder for each unit of `src/`: the disassembly of each of its functions in each build, the last GIMPLE of each
GCC, and `functions.tsv` with the number of instructions beside each other. `--module tcp_out` or `--tag nd` reads one unit or one
folder of `src/` alone. Such a run also gives each object to Ghidra, a second reader of machine code, and keeps the C that it
makes of each function; `--no-ghidra` leaves that out. `--runs` and `--seed` choose the mutated inputs that each build replays.

The other jobs of that workflow prove that it can fail. They plant a defect of each kind: a value that one compiler or one word size gets wrong, a value in the order of the octets of the machine, an object that its
IR does not give, a function that LTO drops, a clause that nobody calls, and an instruction with no source. The comparison
must stop at each one.

### Traceability

Each normative clause of the RFCs and of the NIST documents, such as `RFC9293-3.1-MUST-2` or
`FIPS180-4-6.2.2-STEP-3`, has a link to the code that obeys it, to the test that proves it, to the branch
coverage of that code, and to a fault that the test finds. The links go back from each test to its clause.
CI builds this matrix from the comments of the tree and fails when a clause loses a link, when a linked
function changes and its test does not, and when a linked test no longer finds a fault. The clauses that are
still open are in a list in the tree, and the crypto runs the validation vectors that NIST publishes.

[docs/traceability.md](docs/traceability.md) has the rules, the commands, the proof of the tools, and what
the matrix does not prove.

## Style

`src/` is C11 with no heap, no `auto`, and no array with automatic storage duration. No file of this
tree includes a header of the C library or has a name of one, as `size_t`, `uint8_t` and `NULL` are, and
`tools/dev_env/guards.py` checks it. A size is `EMBED_SIZEOF`, and no file has `sizeof`. A length, a count and
an offset are an `embed_word`. The fixed widths,
the dispatch tables, `EMBED_CALL`, `EMBED_STATIC_ASSERT`, `embed_bool` and
`embed_word` are embedded_types', which `deps/` fetches. The copy, the fill, the compare and the text are MMgr's,
from `deps/mmgr`. A program of `test/` or `tools/` takes the calls of its OS from `test/support/idemip_os.h`. Names are flat `idemip_snake_case` in one namespace. Sizes are
powers of two so an index is a shift, because hardware divide is not on every target in the list.
`test/` and `tools/` are exempt from the rest and read as host C.

Warnings are attached to an INTERFACE target so they reach the suites as well as the library:
`-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Wcast-align -Wundef`, with
`-Wstrict-prototypes -Wmissing-prototypes` on the library.

## Licensing - This library is dual licensed.

Licensed AGPL-3.0-or-later. It will always be free to use under the AGPL.

**One tree.** Each feature is in this public tree and stays there: each protocol, each algorithm of the cryptography with the
post-quantum ones, and all of the evidence. No edition has more. The one thing that waits is a fix of a critical security
defect, which comes out when the patch is ready.

**A commercial seat** lets an organization build closed products from this same tree. While its subscription is active, it
pulls each update from here, and it does not have to publish its own code or its changes to idemIP. When the seats end, the terms
are those of the AGPL again: the organization takes idemIP out of what it conveys, or it publishes its changes under the AGPL.
A signed contract has the terms, and this text grants no seat. Write to dstroy0 (Douglas Quigg) <dquigg123@gmail.com>.

**A consumer game** takes the AGPL with the consumer game exception, and needs no permission. A
gambling program, a program that sells a chance at a random reward such as a loot box, a machine
that a venue runs, or a program for an organization is not a consumer game. The game can convey its
own code under any terms, and it can keep that code closed. A change to idemIP itself stays
under the AGPL, and each person who receives the game can get the source of the change.
See [`LICENSES/AdditionRef-Game-exception.txt`](LICENSES/AdditionRef-Game-exception.txt).

Educators: If you would like an exception to use this in your classrooms or research projects,
please feel free to email dstroy0 (Douglas Quigg) <dquigg123@gmail.com> from your _.edu or _.org
faculty email address, I would be happy to grant you an exception on a case-by-case basis. Your exception
governs your use, specifically the accreditation requirement of underlying systems in any research/presentation materials.
Academic exemptions can lead to viable market products, in which case this license shifts to a royalty ladder,
based arbitrarily off of the amount of goodwill you've shown and how well you've adhered to crediting students and
other faculty involved in the project, a portion of the royalties go directly to your institution at a minimum and
straight to your department if their rules allow for it.

This project does not accept contributions. Suggestions and feature asks are welcome: open an
[issue](https://github.com/dstroy0/idemIP/issues).
See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
