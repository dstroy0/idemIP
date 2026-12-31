// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file idemip_config.h
 * @brief The one entry point: the vocabulary every file here uses, and every count it is built to.
 *
 * Nothing in this tree allocates. Every table size is fixed here, at compile time, so a unit's
 * storage is a number the linker places in .bss and never a call into an allocator. A count that
 * needs changing is changed here and the tree is rebuilt.
 *
 * Each count is guarded, so a build system or a board profile sets it on the command line and this
 * file supplies the default.
 */

#ifndef IDEMIP_CONFIG_H
#define IDEMIP_CONFIG_H

/**
 * @brief The capabilities of a build that gives no command line flag.
 *
 * A build gives each IDEMIP_ENABLE_* value on its command line, or in the header idemip_capabilities.h
 * on its include path. This tree holds no such header. Where the compiler finds one, this file reads it
 * before the first capability.
 *
 * @note The Arduino IDE gives a library no command line flag. The header is thus the only way to give
 *       the values there.
 */
#if defined(__has_include)
#if __has_include("idemip_capabilities.h")
#include "idemip_capabilities.h"
#endif
#endif

/**
 * @brief Bytes in a data cache line.
 *
 * A DMA buffer starts on a line boundary and occupies whole lines, because an invalidate of a partial
 * line discards whatever else shares it. Every receive buffer stride rounds up to this.
 *
 * @note Ahead of the MMgr includes, because MMGR_ALIGN_BYTES below takes it as its default.
 */
#ifndef IDEMIP_CACHE_LINE_BYTES
#define IDEMIP_CACHE_LINE_BYTES 32u
#endif

/**
 * @brief The alignment of every MMgr pool in the program: one cache line.
 *
 * @note A DMA buffer set is its own ParsMemoriaeInternae pool, and MMgr puts each pool on
 *       MMGR_ALIGN_BYTES. So that knob is at least a cache line, and the assertion below holds it.
 * @note Set before mmgr.h reads it. A program that includes an MMgr header ahead of this one gets
 *       MMgr's default, and the assertion then names the line.
 */
#ifndef MMGR_ALIGN_BYTES
#define MMGR_ALIGN_BYTES IDEMIP_CACHE_LINE_BYTES
#endif

// The memory entries in this tree are MMgr's, called by their own names. memor works on memory on
// the grain of a word. proxim moves bytes at any address. locus_carcerum gives the borrows and
// mmgr_buf_zero. Through mmgr.h they also bring the embedded_types names: the dispatch tables, the
// call shape, the truth value, the fixed widths, the word and the null pointer. No file of this tree has a
// name of the C library.
#include "locus_carcerum/locus_carcerum.h"
#include "memoria_anularis/memoria_anularis.h"
#include "memoria_operor/memoria_operor.h"
#include "proximus_operor/proximus_operor.h"

// ---------------------------------------------------------------------------
// Version
// ---------------------------------------------------------------------------

/**
 * @brief This library's version, as three numbers a consumer can compare and one string it can
 *        print.
 *
 * A consumer that has to know whether an entry exists asks the preprocessor rather than the build
 * system, because a header is what it includes and a CMake variable is not:
 *
 *     #if IDEMIP_VERSION_MAJOR > 0 || IDEMIP_VERSION_MINOR >= 1
 *
 * The four are held together and moved together. `.bumpversion.cfg` names this block, the two
 * manifests and `CMakeLists.txt` as the places a version lives, so `bump2version` writes all four
 * at once and none of them can drift from the others. The banner at the head of every file in the
 * tree is the fifth place, and `tools/dev_env/version.py` carries the version out to those.
 */
#define IDEMIP_VERSION_MAJOR 0
#define IDEMIP_VERSION_MINOR 4
#define IDEMIP_VERSION_PATCH 2
#define IDEMIP_VERSION_STRING "0.4.2"

// ---------------------------------------------------------------------------
// Vocabulary
// ---------------------------------------------------------------------------

/**
 * @brief Narrows an enum to the smallest type that holds its values.
 *
 * @note EMBED_ENUM_BYTE makes an enum one byte wide. Use this attribute in its place on an enum
 *       that has a value above 255.
 * @note Where the compiler has no packed attribute, the enum has the default width of the
 *       compiler. That costs space and changes nothing else.
 */
#if EMBED_HAS_ATTRIBUTE(packed)
#define IDEMIP_ENUM_PACKED __attribute__((packed))
#else
#define IDEMIP_ENUM_PACKED
#endif

/**
 * @brief What a call reports. No entry in this tree blocks, so every one of them answers with this.
 *
 * A caller drives progress from its timer rather than by waiting. An entry that cannot finish now
 * says so and returns, and the caller comes back on a later tick. That is the whole concurrency
 * model: nothing sleeps, nothing spins, and no entry holds the CPU waiting on hardware or on a
 * peer.
 *
 * Three states, because three is what a timer-driven caller can act on: go on, come back, or stop.
 * A ring with nothing in it, a ring with no room, and a management transaction still on the wire
 * are all BUSY, since the caller does the same thing for each.
 */
EMBED_ENUM_BYTE(IdemIpStatus,
                IDEMIP_OK = 0, ///< the call finished, and any result member is set
                IDEMIP_BUSY,   ///< no progress now: nothing waiting, no room, or still in flight. Call again.
                IDEMIP_ERR,    ///< refused: a null borrow, a bad argument, or the wrong state. Do not retry.
);

// ---------------------------------------------------------------------------
// Capability gates
// ---------------------------------------------------------------------------
// The five values arrive as definitions on the idemip target, one per capability, and CMake selects
// the translation units each one names. CMake refuses a set whose edges do not hold.

// ---------------------------------------------------------------------------
// Platform
// ---------------------------------------------------------------------------

EMBED_STATIC_ASSERT((MMGR_ALIGN_BYTES % IDEMIP_CACHE_LINE_BYTES) == 0u,
                    "MMGR_ALIGN_BYTES must be a whole number of IDEMIP_CACHE_LINE_BYTES: a DMA pool starts on a line");

/**
 * @brief The alignment of each borrow that holds no DMA buffer: 4 bytes, and 8 bytes where a word or a pointer has 64
 *        bits.
 *
 * @note A cell of MMgr starts on its grain, which is 4 bytes on a word of 32 bits. Each borrow thus starts
 *       on 4 bytes, and every offset inside a borrow is a multiple of 4.
 * @note A borrow holds words and pointers. The alignment thus covers embed_word and a pointer. A host with pointers of
 *       64 bits can have a word of 32, and its cells of MMgr start on 8 bytes too.
 */
#ifndef IDEMIP_ALIGN
#if EMBED_WORD_BITS == 64 || __SIZEOF_POINTER__ > 4
#define IDEMIP_ALIGN 8u
#else
#define IDEMIP_ALIGN 4u
#endif
#endif

/** @brief Round @p n up to the next multiple of @p a, which must be a power of two. */
#define IDEMIP_ROUND_UP(n, a) ((embed_word)(((embed_word)(n) + ((embed_word)(a) - 1u)) & ~((embed_word)(a) - 1u)))

/** @brief Whether the embed_word @p value_ is more than @p most_, which is 65535 or more. A word of 16 bits has no such
 * value. */
#if EMBED_WORD_BITS > 16
#define IDEMIP_WORD_PAST(value_, most_) ((value_) > (most_))
#else
#define IDEMIP_WORD_PAST(value_, most_) EMBED_FALSE
#endif

/** @brief Whether the embed_word @p value_ is more than @p most_, which has more than 32 bits. A word of 32 bits or
 * less has no such value. */
#if EMBED_WORD_BITS > 32
#define IDEMIP_WORD_PAST_32(value_, most_) ((value_) > (most_))
#else
#define IDEMIP_WORD_PAST_32(value_, most_) EMBED_FALSE
#endif

// ---------------------------------------------------------------------------
// Link
// ---------------------------------------------------------------------------

/**
 * @brief Receive descriptors in the DMA ring.
 *
 * Bounded below by IDEMIP_MAX_PINNED_FRAMES, which the assert at the foot of this file checks: the
 * ring has to outlast every retaining unit being full at once. A power of two, as the segments of
 * the ring are.
 *
 * Each one has a loculus of MMgr's ring as its lock, so MMGR_RING_LOCULI must not be below it. MMgr has two words of
 * locks at most. That is 64 with a word of 32 bits and 32 with a word of 16 bits, and the default follows it. So do the
 * defaults of the tables that hold a frame.
 */
#ifndef IDEMIP_RX_DESCRIPTORS
#define IDEMIP_RX_DESCRIPTORS ((EMBED_WORD_BITS == 16) ? 32u : 64u)
#endif

/** @brief Transmit descriptors in the DMA ring. */
#ifndef IDEMIP_TX_DESCRIPTORS
#define IDEMIP_TX_DESCRIPTORS 8u
#endif

/**
 * @brief Octets one frame buffer spans, header included.
 *
 * RFC 894: "the maximum length of an IP datagram sent over an Ethernet is 1500 octets", carried
 * behind the 14-octet Ethernet II header, so 1514 octets reach the wire.
 */
#ifndef IDEMIP_DMA_FRAME_MAX
#define IDEMIP_DMA_FRAME_MAX 1514u
#endif

/**
 * @brief Octets between one frame buffer and the next, rounded to whole cache lines.
 *
 * The buffers themselves are the DRIVER's storage: phy.h's rx_claim hands back a pointer into the
 * buffer the engine filled, and tx_claim hands back one the engine will read, so no idemIP borrow
 * holds a frame and this stride enters no _BORROW below. A driver rounds its own buffers to it.
 */
#define IDEMIP_DMA_BUF_STRIDE IDEMIP_ROUND_UP(IDEMIP_DMA_FRAME_MAX, IDEMIP_CACHE_LINE_BYTES)

/**
 * @brief Interfaces this build carries. Forwarding needs at least two, and a tunnel is one more. A network has IPv4
 * alone or IPv6 alone, so 6rd and DS-Lite have one row for the two. A node that runs both at a time needs one more.
 */
#ifndef IDEMIP_NETIF_COUNT
#define IDEMIP_NETIF_COUNT (2u + (IDEMIP_RUNS_SIXRD_IF | IDEMIP_RUNS_DSLITE_IF))
#endif

/** @brief Frames the loopback interface holds between output and the next dispatch pass. */
#ifndef IDEMIP_LOOPIF_FRAMES
#define IDEMIP_LOOPIF_FRAMES 2u
#endif

/**
 * @brief Bytes one bound link runs out of. The borrow IS the interface, so two links are two.
 *
 * Covers the operand block and the context. The assert in phy.c proves it, and fires if either
 * grows past it.
 */
#ifndef IDEMIP_PHY_BORROW
#define IDEMIP_PHY_BORROW 128u
#endif

// ---------------------------------------------------------------------------
// IPv4
// ---------------------------------------------------------------------------

/** @brief Rows of the ARP table (RFC 826). */
#ifndef IDEMIP_ARP_ENTRIES
#define IDEMIP_ARP_ENTRIES 10u
#endif

/** @brief Seconds an entry survives without use (RFC 1122 sec 2.3.2.1). */
// RFC 1122 sec 2.3.2.1: "If this mechanism involves a timeout, it SHOULD be possible to configure the timeout value."
#ifndef IDEMIP_ARP_MAXAGE_S
#define IDEMIP_ARP_MAXAGE_S 300u
#endif

/** @brief Frames held pending address resolution. Each pins a receive descriptor. */
#ifndef IDEMIP_ARP_PENDING
#define IDEMIP_ARP_PENDING ((EMBED_WORD_BITS == 16) ? 2u : 4u)
#endif

/**
 * @brief Seconds a row waits for the ar$sha a REQUEST is out for.
 *
 * The sweep ages a row once per IDEMIP_ARP_TMR_INTERVAL_MS. RFC 826 "Related issue" states the bound
 * without a number: "If a REPLY is not seen in a short amount of time, the entry is deleted."
 */
#ifndef IDEMIP_ARP_MAXPENDING_S
#define IDEMIP_ARP_MAXPENDING_S 5u
#endif

/** @brief Milliseconds between two sweeps of the table. */
#ifndef IDEMIP_ARP_TMR_INTERVAL_MS
#define IDEMIP_ARP_TMR_INTERVAL_MS 1000u
#endif

/**
 * @brief Fragments held during reassembly. Each pins a receive descriptor.
 *
 * RFC 1122 sec 3.3.2 puts a floor under EMTU_R, "the largest datagram size that can be reassembled":
 * it "MUST be greater than or equal to 576". RFC 791 sec 3.2 puts the smallest link an internet
 * module must forward at 68 octets, which carries 48 data octets behind a twenty-octet header, so
 * the 556 data octets of a 576-octet datagram arrive as at most twelve fragments.
 */
#ifndef IDEMIP_IP4_REASS_FRAGS
#define IDEMIP_IP4_REASS_FRAGS 12u
#endif

/** @brief Datagrams reassembled at once (RFC 791 sec 3.2). */
#ifndef IDEMIP_IP4_REASS_DATAGRAMS
#define IDEMIP_IP4_REASS_DATAGRAMS 5u
#endif

/**
 * @brief Hole descriptors the IPv4 reassembler holds (RFC 815).
 *
 * RFC 815 sec 3 opens a datagram with one hole, "a hole reaching from zero to infinity". Steps 4
 * through 6 delete the hole a fragment lands in and create at most two, so each fragment adds at
 * most one. D datagrams holding N fragments therefore reach at most D + N descriptors.
 */
#define IDEMIP_IP4_REASS_HOLES (IDEMIP_IP4_REASS_DATAGRAMS + IDEMIP_IP4_REASS_FRAGS)

/** @brief Milliseconds between two reassembly timeout sweeps. */
#ifndef IDEMIP_IP_TMR_INTERVAL_MS
#define IDEMIP_IP_TMR_INTERVAL_MS 1000u
#endif

/**
 * @brief Seconds a partial datagram is held (RFC 1122 sec 3.3.2).
 *
 * "There MUST be a reassembly timeout. The reassembly timeout value SHOULD be a fixed value, not set
 * from the remaining TTL. It is recommended that the value lie between 60 seconds and 120 seconds."
 * That supersedes RFC 791 sec 3.2 step (17)'s "TIMER <- MAX(TIMER,TTL)", which the same section
 * rejects because "gateways generally treat TTL as a simple hop count rather than an elapsed time".
 */
#ifndef IDEMIP_IP_REASS_MAXAGE_S
#define IDEMIP_IP_REASS_MAXAGE_S 60u
#endif

// ---------------------------------------------------------------------------
// A region of a borrow, asserted
// ---------------------------------------------------------------------------

/**
 * @brief One region of a caller's borrow: its start, its width, and what holds it.
 *
 * The build knows each address in this tree. A unit states its map as offsets. An entry reaches a
 * region through the one pointer that it gets, plus one of these offsets. No address comes from a
 * calculation at run time. Thus the compiler knows each address before it emits an instruction, and
 * it can group and order the accesses.
 *
 * The macro makes two claims:
 *
 *   Aligned. The region starts on IDEMIP_ALIGN. A region off the word makes each access a split load
 *   on a target that permits one, and a fault on a target that does not. An offset of the form
 *   OFF_IO + EMBED_SIZEOF(XIo) is on the word only when the operand block is a whole number of words. This
 *   assertion holds each offset on the word, whatever the size of the block.
 *
 *   Contained. The region ends at or before the end of what holds it. A map that grows past its
 *   borrow fails at compile time, and does not write over the region after it.
 *
 * @param OFF   the offset of the region in the borrow
 * @param BYTES the width of the region, usually an EMBED_SIZEOF
 * @param END   the first offset past what holds it: the context region, or the whole borrow
 * @param WHAT  a string that names the region, for the message
 */
#define IDEMIP_ASSERT_REGION(OFF, BYTES, END, WHAT)                                                                    \
    EMBED_STATIC_ASSERT(((embed_u64)(OFF) & (embed_u64)(IDEMIP_ALIGN - 1u)) == 0u,                                     \
                        WHAT " must start on IDEMIP_ALIGN: a region off the word makes every access to it "            \
                             "a split load, and a fault where a split load is not permitted");                         \
    EMBED_STATIC_ASSERT((embed_u64)(OFF) + (embed_u64)(BYTES) <= (embed_u64)(END),                                     \
                        WHAT " runs past what holds it - raise it in idemip_config.h")

// ---------------------------------------------------------------------------
// The window of a determinism pad (time_determinism.h)
// ---------------------------------------------------------------------------
// The range of a pad, in microseconds at the FINE and LITERAL grades and in milliseconds at COARSE.
// time_determinism.c scales each value to clock ticks with EMBED_CLOCK_HZ. A bench run measures
// the values: test/bench/results holds the runs, and tools/dev_env/padwindow.py writes this block
// from one.
//
// On the host of that archive, each entry in this tree ends inside one microsecond. The widest is
// idemip_cksum over 1500 octets at 0.10 us. A slower target moves each value. Write the block again
// from a run on that target. Do not scale it: an entry that walks a structure loses more to a
// smaller cache than an entry that folds a field of fixed width.

/** @brief The floor of the window. The default pad is not below it. */
#ifndef IDEMIP_DETERMINISM_PAD_MIN
#define IDEMIP_DETERMINISM_PAD_MIN 1u
#endif

/**
 * @brief The ceiling of the window. A pad never walks above it.
 *
 * Eight times the widest entry measured, which is the headroom that padwindow.py leaves. A body
 * that costs more than this overruns its pad on each call, and each such release shows its cost.
 */
#ifndef IDEMIP_DETERMINISM_PAD_MAX
#define IDEMIP_DETERMINISM_PAD_MAX 8u
#endif

/**
 * @brief The pad of a slot after clear.
 *
 * At the LITERAL grade the pad stays here. At COARSE and FINE it walks up from here on each
 * overrun, and never down.
 */
#ifndef IDEMIP_DETERMINISM_PAD_DEFAULT
#define IDEMIP_DETERMINISM_PAD_DEFAULT 1u
#endif

/**
 * @brief The slots of a padded call site: one for each thread place, modulo this count.
 *
 * A power of two. Two, for the two cores of an ESP32. Two threads whose places meet modulo this
 * count share one slot, and so one held result. Such threads must not use one call site at the same
 * time.
 */
#ifndef IDEMIP_PAD_THREADS
#define IDEMIP_PAD_THREADS 2u
#endif

/** @brief The Time to Live of an IPv4 datagram that this host sends (RFC 791 sec 3.1). */
// RFC 1122 sec 3.2.1.7: "When a fixed TTL value is used, it MUST be configurable."
//
// RFC 1812 sec 4.2.2.9: "When a fixed TTL value is used, it MUST be configurable."
// RFC 1812 sec 4.2.2.9: "The number SHOULD exceed the typical internet diameter"
#ifndef IDEMIP_IP_DEFAULT_TTL
#define IDEMIP_IP_DEFAULT_TTL 255u
#endif

/**
 * @brief Routes in the IPv4 table.
 *
 * Each router of a default router list takes one (@ref IDEMIP_IRDP_HOST_ROUTERS), so a build with such lists has room
 * for one full list. A build with a list on more than one interface needs more.
 */
#ifndef IDEMIP_IP4_ROUTES
#define IDEMIP_IP4_ROUTES (4u + (IDEMIP_ENABLE_IRDP_HOST * IDEMIP_IRDP_HOST_ROUTERS))
#endif

/**
 * @brief RFC 1191 sec 6.3: "Once a minute, a timer-driven procedure runs through the routing table".
 *
 * Held in milliseconds, deadlines being held in milliseconds throughout this tree.
 */
#ifndef IDEMIP_IP4_ROUTE_PMTU_SWEEP_MS
#define IDEMIP_IP4_ROUTE_PMTU_SWEEP_MS 60000u
#endif

/**
 * @brief RFC 1191 sec 6.3: "When a PMTU value has not been decreased for a while (on the order of 10
 * minutes), the PMTU estimate should be set to the first-hop data-link MTU".
 *
 * sec 6.6: "The implementation should also provide a way to change the timeout period for aging stale
 * PMTU information."
 */
#ifndef IDEMIP_IP4_ROUTE_PMTU_TIMEOUT_MS
#define IDEMIP_IP4_ROUTE_PMTU_TIMEOUT_MS 600000u
#endif

/**
 * @brief The reroute timer of RFC 1122 sec 3.3.1.4, "Tr", in milliseconds.
 *
 * A gateway in use gets a probe after this time with no positive advice. The section has "pinging is infrequent (e.g.,
 * every 3 minutes)".
 */
#ifndef IDEMIP_IP4_GATEWAY_REROUTE_MS
#define IDEMIP_IP4_GATEWAY_REROUTE_MS 180000u
#endif

/** @brief The probes of RFC 1122 sec 3.3.1.4, "N", that a gateway leaves with no answer before it is dead. */
#ifndef IDEMIP_IP4_GATEWAY_PROBES
#define IDEMIP_IP4_GATEWAY_PROBES 3u
#endif

/** @brief The time that a probe has for its answer, in milliseconds. The RFC gives none. */
#ifndef IDEMIP_IP4_GATEWAY_PROBE_MS
#define IDEMIP_IP4_GATEWAY_PROBE_MS 1000u
#endif

/**
 * @brief The time between two probes of a dead gateway that is better than the one in use, in milliseconds.
 *
 * RFC 1122 sec 3.3.1.5: "This pinging can be at a very low rate, e.g., 0.005 per second."
 */
#ifndef IDEMIP_IP4_GATEWAY_RECHECK_MS
#define IDEMIP_IP4_GATEWAY_RECHECK_MS 200000u
#endif
EMBED_STATIC_ASSERT(IDEMIP_IP4_GATEWAY_PROBES >= 1u && IDEMIP_IP4_GATEWAY_PROBES <= 255u,
                    "IDEMIP_IP4_GATEWAY_PROBES must be 1 to 255: a row counts them in one octet");
EMBED_STATIC_ASSERT(IDEMIP_IP4_GATEWAY_PROBE_MS >= 1u && IDEMIP_IP4_GATEWAY_REROUTE_MS > IDEMIP_IP4_GATEWAY_PROBE_MS &&
                        IDEMIP_IP4_GATEWAY_RECHECK_MS > IDEMIP_IP4_GATEWAY_PROBE_MS,
                    "RFC 1122 sec 3.3.1.4: a probe must be less frequent than its answer time");

// RFC 5227 sec 1.1, values as printed. Seconds became milliseconds, deadlines being held in
// milliseconds throughout this tree.
#ifndef IDEMIP_ACD_PROBE_WAIT_MS
#define IDEMIP_ACD_PROBE_WAIT_MS 1000u
#endif
#ifndef IDEMIP_ACD_PROBE_NUM
#define IDEMIP_ACD_PROBE_NUM 3u
#endif
#ifndef IDEMIP_ACD_PROBE_MIN_MS
#define IDEMIP_ACD_PROBE_MIN_MS 1000u
#endif
#ifndef IDEMIP_ACD_PROBE_MAX_MS
#define IDEMIP_ACD_PROBE_MAX_MS 2000u
#endif
#ifndef IDEMIP_ACD_ANNOUNCE_WAIT_MS
#define IDEMIP_ACD_ANNOUNCE_WAIT_MS 2000u
#endif
#ifndef IDEMIP_ACD_ANNOUNCE_NUM
#define IDEMIP_ACD_ANNOUNCE_NUM 2u
#endif
#ifndef IDEMIP_ACD_ANNOUNCE_INTERVAL_MS
#define IDEMIP_ACD_ANNOUNCE_INTERVAL_MS 2000u
#endif
#ifndef IDEMIP_ACD_MAX_CONFLICTS
#define IDEMIP_ACD_MAX_CONFLICTS 10u
#endif
#ifndef IDEMIP_ACD_RATE_LIMIT_INTERVAL_MS
#define IDEMIP_ACD_RATE_LIMIT_INTERVAL_MS 60000u
#endif
#ifndef IDEMIP_ACD_DEFEND_INTERVAL_MS
#define IDEMIP_ACD_DEFEND_INTERVAL_MS 10000u
#endif

/** @brief Milliseconds between two probe/announce/defend ticks. */
#ifndef IDEMIP_ACD_TMR_INTERVAL_MS
#define IDEMIP_ACD_TMR_INTERVAL_MS 100u
#endif

/**
 * @brief The range AutoIP draws a link-local address from (RFC 3927 sec 2.1).
 *
 * "a uniform distribution in the range from 169.254.1.0 to 169.254.254.255 inclusive", the same
 * section reserving "The first 256 and last 256 addresses in the 169.254/16 prefix". RFC 3927
 * sec 2.2.1 defines PROBE_NUM, PROBE_MIN, PROBE_MAX, RATE_LIMIT_INTERVAL and MAX_CONFLICTS, sec 2.4
 * ANNOUNCE_NUM and ANNOUNCE_INTERVAL, and sec 2.5 DEFEND_INTERVAL, at the values RFC 5227 sec 1.1
 * prints above.
 */
#define IDEMIP_AUTOIP_PREFIX 0xA9FE0000u
#define IDEMIP_AUTOIP_FIRST 0xA9FE0100u
#define IDEMIP_AUTOIP_LAST 0xA9FEFEFFu

/** @brief IPv4 multicast groups joined (RFC 9776, RFC 2236). */
#ifndef IDEMIP_IGMP_GROUPS
#define IDEMIP_IGMP_GROUPS 4u
#endif

/**
 * @brief Sources one INCLUDE record holds (RFC 9776 sec 3.2, RFC 5790 sec 3.1).
 *
 * RFC 5790 sec 3.1 keeps the EXCLUDE list empty, so this bounds the one list a host keeps. RFC 9776
 * sec 3.2: "If system resource limits are reached when an interface state source-list is calculated,
 * an error MUST be returned to the application that requested the operation." A list past this
 * bound is that error. Twice the bound holds the sec 5.1 retransmission state.
 *
 * RFC 9776 sec 2: "An implementation MAY impose a limit on the size of source-lists, but that limit MUST NOT be less
 * than 64 addresses per list."
 */
#ifndef IDEMIP_IGMP_SOURCES
#define IDEMIP_IGMP_SOURCES 64u
#endif
EMBED_STATIC_ASSERT(IDEMIP_IGMP_SOURCES >= 64u && IDEMIP_IGMP_SOURCES <= 66u,
                    "IDEMIP_IGMP_SOURCES must be 64 (RFC 9776 sec 2) to 66, so one Report of any change fits 576 "
                    "octets");

/**
 * @brief Sources of Group-and-Source-Specific Queries that one group keeps for its response (RFC 9776 sec 5.2).
 *
 * RFC 9776 sec 9.1 lets a host "record only a limited number of sources". The response to a Query past this bound is
 * the whole record of the group.
 */
#ifndef IDEMIP_IGMP_QUERY_SOURCES
#define IDEMIP_IGMP_QUERY_SOURCES 16u
#endif
EMBED_STATIC_ASSERT(IDEMIP_IGMP_QUERY_SOURCES >= 1u && IDEMIP_IGMP_QUERY_SOURCES <= IDEMIP_IGMP_SOURCES,
                    "IDEMIP_IGMP_QUERY_SOURCES must be 1..IDEMIP_IGMP_SOURCES");

/**
 * @brief RFC 9776 sec 8.1 Robustness Variable, "Default: 2".
 *
 * "The Robustness Variable MUST NOT be zero, and SHOULD NOT be one." An interface takes the QRV of the
 * last Query in its place, as sec 4.1.6 asks. The QRV field is three bits, so 7 is the top.
 */
#ifndef IDEMIP_IGMP_ROBUSTNESS
#define IDEMIP_IGMP_ROBUSTNESS 2u
#endif
EMBED_STATIC_ASSERT(IDEMIP_IGMP_ROBUSTNESS >= 1u && IDEMIP_IGMP_ROBUSTNESS <= 7u,
                    "RFC 9776 sec 8.1 bars a Robustness Variable of zero, and the QRV field holds 7 at most");

/** @brief RFC 9776 sec 8.2 Query Interval, "Default: 125 seconds", in milliseconds. */
#ifndef IDEMIP_IGMP_QUERY_INTERVAL_MS
#define IDEMIP_IGMP_QUERY_INTERVAL_MS 125000u
#endif

/**
 * @brief RFC 2236 sec 8.10 Unsolicited Report Interval, "Default: 10 seconds".
 *
 * The IGMPv1 and IGMPv2 Host Compatibility Modes draw the timer of a join from it.
 */
#ifndef IDEMIP_IGMP_UNSOLICITED_REPORT_MS
#define IDEMIP_IGMP_UNSOLICITED_REPORT_MS 10000u
#endif

/**
 * @brief RFC 9776 sec 8.11 Unsolicited Report Interval, "Default: 1 second", in milliseconds.
 *
 * sec 5.1 sends each State-Change Report retransmission "at intervals chosen at random from the range
 * (0, [Unsolicited Report Interval])".
 */
#ifndef IDEMIP_IGMP_V3_UNSOLICITED_MS
#define IDEMIP_IGMP_V3_UNSOLICITED_MS 1000u
#endif

/**
 * @brief RFC 9776 sec 8.3 Query Response Interval, "Default: 100 (10 seconds)", in milliseconds.
 *
 * "The number of seconds represented by the [Query Response Interval] must be less than the [Query Interval]."
 */
#ifndef IDEMIP_QUERIER_RESPONSE_MS
#define IDEMIP_QUERIER_RESPONSE_MS 10000u
#endif
EMBED_STATIC_ASSERT(IDEMIP_QUERIER_RESPONSE_MS < IDEMIP_IGMP_QUERY_INTERVAL_MS,
                    "RFC 9776 sec 8.3: the Query Response Interval must be less than the Query Interval");

/** @brief RFC 9776 sec 8.8 Last Member Query Interval, "Default: 10 (1 second)", in milliseconds. */
#ifndef IDEMIP_QUERIER_LMQI_MS
#define IDEMIP_QUERIER_LMQI_MS 1000u
#endif

/** @brief The groups that a multicast router keeps, each one on one interface (RFC 9776 sec 6.2). */
#ifndef IDEMIP_QUERIER_GROUPS
#define IDEMIP_QUERIER_GROUPS 8u
#endif

/** @brief The source records of one group. A group with more sources is forwarded from each source. */
#ifndef IDEMIP_QUERIER_SOURCES
#define IDEMIP_QUERIER_SOURCES 16u
#endif
EMBED_STATIC_ASSERT(IDEMIP_QUERIER_GROUPS >= 1u && IDEMIP_QUERIER_GROUPS < 255u && IDEMIP_QUERIER_SOURCES >= 1u &&
                        IDEMIP_QUERIER_SOURCES < 255u,
                    "a group and a source of querier.c each have an index of one octet");

/** @brief Milliseconds between two IGMP ticks. Deadlines are held in milliseconds, so this scales nothing. */
#ifndef IDEMIP_IGMP_TMR_INTERVAL_MS
#define IDEMIP_IGMP_TMR_INTERVAL_MS 100u
#endif

/**
 * @brief Answer an Echo Request whose internet destination was an IP broadcast or IP multicast
 *        address.
 *
 * RFC 1122 sec 3.2.2.6: "An ICMP Echo Request destined to an IP broadcast or IP multicast address
 * MAY be silently discarded." Zero discards it, one answers it.
 */
#ifndef IDEMIP_ICMP_ECHO_BROADCAST
#define IDEMIP_ICMP_ECHO_BROADCAST 0
#endif

// ---------------------------------------------------------------------------
// IPv6
// ---------------------------------------------------------------------------

/** @brief Entries of the Neighbor Cache (RFC 4861 sec 5.1). */
#ifndef IDEMIP_ND6_NUM_NEIGHBORS
#define IDEMIP_ND6_NUM_NEIGHBORS 10u
#endif

/** @brief Entries of the Destination Cache (RFC 4861 sec 5.1). */
#ifndef IDEMIP_ND6_NUM_DESTINATIONS
#define IDEMIP_ND6_NUM_DESTINATIONS 10u
#endif

/** @brief Entries of the Prefix List (RFC 4861 sec 5.1). */
#ifndef IDEMIP_ND6_NUM_PREFIXES
#define IDEMIP_ND6_NUM_PREFIXES 5u
#endif

/** @brief Entries of the Default Router List (RFC 4861 sec 5.1), 2 at least (sec 6.3.4). */
// RFC 4861 sec 6.3.4: "a host MUST retain at least two router addresses and SHOULD retain more."
#ifndef IDEMIP_ND6_NUM_ROUTERS
#define IDEMIP_ND6_NUM_ROUTERS 3u
#endif

/** @brief Entries of the RFC 4191 sec 3.1 Routing Table, for the more-specific routes that Route
 *  Information Options carry. A ::/0 route is a Default Router List entry, so it takes none. */
#ifndef IDEMIP_ND6_NUM_ROUTES
#define IDEMIP_ND6_NUM_ROUTES 4u
#endif

/** @brief Entries of the RFC 8028 sec 3.1 record of the prefixes each router advertised: one entry is
 *  one prefix from one router. */
#ifndef IDEMIP_ND6_NUM_ROUTER_PREFIXES
#define IDEMIP_ND6_NUM_ROUTER_PREFIXES 6u
#endif

/** @brief Frames held pending neighbor resolution. Each pins a receive descriptor. */
#ifndef IDEMIP_ND6_PENDING
#define IDEMIP_ND6_PENDING ((EMBED_WORD_BITS == 16) ? 2u : 4u)
#endif

/** @brief Milliseconds between two sweeps of the neighbor cache. */
#ifndef IDEMIP_ND6_TMR_INTERVAL_MS
#define IDEMIP_ND6_TMR_INTERVAL_MS 1000u
#endif

/** @brief Fragments held during IPv6 reassembly. Each pins a receive descriptor. */
#ifndef IDEMIP_IP6_REASS_FRAGS
#define IDEMIP_IP6_REASS_FRAGS ((EMBED_WORD_BITS == 16) ? 4u : 8u)
#endif

/** @brief Datagrams reassembled at once (RFC 8200 sec 4.5). */
#ifndef IDEMIP_IP6_REASS_DATAGRAMS
#define IDEMIP_IP6_REASS_DATAGRAMS 5u
#endif

/** @brief Hole descriptors the IPv6 reassembler holds, bounded as RFC 815 bounds the IPv4 list. */
#define IDEMIP_IP6_REASS_HOLES (IDEMIP_IP6_REASS_DATAGRAMS + IDEMIP_IP6_REASS_FRAGS)

/**
 * @brief Milliseconds a partial IPv6 packet is held (RFC 8200 sec 4.5).
 *
 * "If insufficient fragments are received to complete reassembly of a packet within 60 seconds of
 * the reception of the first-arriving fragment of that packet, reassembly of that packet must be
 * abandoned and all the fragments that have been received for that packet must be discarded."
 */
#ifndef IDEMIP_IP6_REASS_MAXAGE_MS
#define IDEMIP_IP6_REASS_MAXAGE_MS 60000u
#endif

/**
 * @brief Addresses per interface (RFC 4862 gives a node several).
 *
 * ndp.h has a row for each one: the link-local address, one for each prefix, and those of the caller. With temporary
 * addresses (RFC 8981) each prefix needs two more, since the successor comes before the end of the one before it. An
 * address that finds no place is not made, and the next Router Advertisement makes it when there is one.
 */
#ifndef IDEMIP_IP6_ADDRESSES
#define IDEMIP_IP6_ADDRESSES 4u
#endif

/**
 * @brief Multicast addresses that this host listens to (RFC 2710).
 *
 * RFC 4291 sec 2.8 has a host in the solicited-node group of each of its addresses, so the default has a place for
 * each one. A build that listens to other groups needs a place for each of those too.
 */
#ifndef IDEMIP_MLD6_GROUPS
#define IDEMIP_MLD6_GROUPS (IDEMIP_NETIF_COUNT * IDEMIP_IP6_ADDRESSES)
#endif

/**
 * @brief Sources one multicast address's INCLUDE list holds, RFC 9777 sec 4.2.
 *
 * RFC 5790 sec 3.1 keeps INCLUDE for the (S,G) join and EXCLUDE only "for excluding null source-
 * lists", so this bounds the one list a host keeps. RFC 9777 sec 4.2: "If system resource limits are
 * reached when a per-interface state source list is calculated, an error MUST be returned to the
 * application which requested the operation." A list past this bound is that error. The same bound
 * holds the sources a Multicast Address and Source Specific Query names, and twice it holds the sec
 * 6.1 Retransmission List.
 */
#ifndef IDEMIP_MLD6_SOURCES
#define IDEMIP_MLD6_SOURCES 2u
#endif
EMBED_STATIC_ASSERT(IDEMIP_MLD6_SOURCES >= 1u && IDEMIP_MLD6_SOURCES <= 16u,
                    "IDEMIP_MLD6_SOURCES must be 1..16, so one Report of any record fits the minimum MTU");

// RFC 4861 sec 10, read from the RFC. Node constants.
#ifndef IDEMIP_ND6_MAX_MULTICAST_SOLICIT
#define IDEMIP_ND6_MAX_MULTICAST_SOLICIT 3u
#endif
#ifndef IDEMIP_ND6_MAX_UNICAST_SOLICIT
#define IDEMIP_ND6_MAX_UNICAST_SOLICIT 3u
#endif
#ifndef IDEMIP_ND6_MAX_ANYCAST_DELAY_MS
#define IDEMIP_ND6_MAX_ANYCAST_DELAY_MS 1000u
#endif
#ifndef IDEMIP_ND6_MAX_NEIGHBOR_ADVERTISEMENT
#define IDEMIP_ND6_MAX_NEIGHBOR_ADVERTISEMENT 3u
#endif
EMBED_STATIC_ASSERT(IDEMIP_ND6_MAX_NEIGHBOR_ADVERTISEMENT >= 1u && IDEMIP_ND6_MAX_NEIGHBOR_ADVERTISEMENT <= 0xFFu,
                    "MAX_NEIGHBOR_ADVERTISEMENT must be 1..255, the count one octet of a DAD entry holds");
/**
 * @brief The unsolicited Neighbor Advertisements of RFC 9131: 1 on, 0 off.
 *
 * A router makes an entry of its Neighbor Cache from one (sec 6.1.1), and a node sends them for a new global address.
 * "A node may also wish to notify its first-hop routers when it configures a new global IPv6 address
 * so the routers can proactively populate their Neighbor Caches with the corresponding entries. In
 * such cases, a node SHOULD send up to MAX_NEIGHBOR_ADVERTISEMENT Neighbor Advertisement messages."
 * The SHOULD makes it on.
 */
#ifndef IDEMIP_ENABLE_ND6_GRATUITOUS_NA
#define IDEMIP_ENABLE_ND6_GRATUITOUS_NA 1
#endif
/**
 * @brief RFC 7527, Enhanced Duplicate Address Detection: 1 on, 0 off.
 *
 * sec 4: "The Enhanced DAD algorithm covers detection of a looped back NS(DAD) message", with "a random
 * number in the Nonce Option specified in SEcure Neighbor Discovery (SEND) [RFC3971]". Without it, a
 * link that loops a solicitation back makes sec 5.4.3 of RFC 4862 find a duplicate that is not there.
 */
#ifndef IDEMIP_ENABLE_ND6_ENHANCED_DAD
#define IDEMIP_ENABLE_ND6_ENHANCED_DAD 1
#endif
/**
 * @brief RFC 4429, Optimistic Duplicate Address Detection (DAD) for IPv6: 1 on, 0 off.
 *
 * sec 3.3: "A host MAY choose to configure a new address as an Optimistic Address." An Optimistic
 * address "is assigned to an interface and available for use, subject to restrictions, while its
 * uniqueness on a link is being verified" (sec 1.3). With 0, Dad.start and NetifAddr6.add refuse it.
 */
#ifndef IDEMIP_ENABLE_ND6_OPTIMISTIC_DAD
#define IDEMIP_ENABLE_ND6_OPTIMISTIC_DAD 1
#endif
/**
 * @brief RFC 3971 sec 5.3.2, the octets of the Nonce field of a Nonce option.
 *
 * The Nonce is "A field containing a random number selected by the sender of the solicitation message.
 * The length of the random number MUST be at least 6 bytes. The length of the random number MUST be
 * selected so that the length of the nonce option is a multiple of 8 octets."
 */
#ifndef IDEMIP_DAD_NONCE_LEN
#define IDEMIP_DAD_NONCE_LEN 6u
#endif
EMBED_STATIC_ASSERT(IDEMIP_DAD_NONCE_LEN >= 6u && ((IDEMIP_DAD_NONCE_LEN + 2u) & 7u) == 0u,
                    "RFC 3971 sec 5.3.2: a nonce of at least 6 octets, in an option a multiple of 8 octets long");
/**
 * @brief RFC 7527 sec 4.1, the nonces a DAD entry keeps: the sender "MUST store the nonce internally".
 *
 * The entry keeps the nonces of its last solicitations, so a solicitation that comes back later than
 * this many solicitations of the same address counts as another node's.
 */
#ifndef IDEMIP_DAD_NONCES
#define IDEMIP_DAD_NONCES 4u
#endif
EMBED_STATIC_ASSERT(IDEMIP_DAD_NONCES >= 1u && IDEMIP_DAD_NONCES <= 0xFFu,
                    "IDEMIP_DAD_NONCES must be 1..255, the count one octet of a DAD entry holds");
/**
 * @brief RFC 7048 sec 3, the UNREACHABLE state of the Neighbor Cache: 1 on, 0 off.
 *
 * "In the places where [RFC4861] says to discard/delete the NCE after N probes (Sections 7.3 and
 * 7.3.3, and Appendix C), this document instead specifies a transition to the UNREACHABLE state." The
 * update is Standards Track, so it is on. With 0, sec 7.3.3 of RFC 4861 deletes the entry.
 */
#ifndef IDEMIP_ENABLE_ND6_UNREACHABLE
#define IDEMIP_ENABLE_ND6_UNREACHABLE 1
#endif
/**
 * @brief RFC 7048 sec 4, BACKOFF_MULTIPLE: the factor each UNREACHABLE retransmission multiplies the
 *        timeout by.
 *
 * sec 3: "If an implementation transmits more than MAX_UNICAST_SOLICIT/ MAX_MULTICAST_SOLICIT packets,
 * then it SHOULD use the exponential backoff of the retransmit timer." sec 4 gives the example value 3.
 */
#ifndef IDEMIP_ND6_BACKOFF_MULTIPLE
#define IDEMIP_ND6_BACKOFF_MULTIPLE 3u
#endif
/**
 * @brief RFC 7048 sec 4, MAX_RETRANS_TIMER in milliseconds.
 *
 * sec 3: "The exponential backoff SHOULD be clamped at some reasonable maximum retransmit timeout,
 * such as 60 seconds (see MAX_RETRANS_TIMER below)."
 */
#ifndef IDEMIP_ND6_MAX_RETRANS_TIMER_MS
#define IDEMIP_ND6_MAX_RETRANS_TIMER_MS 60000u
#endif
EMBED_STATIC_ASSERT(IDEMIP_ND6_BACKOFF_MULTIPLE >= 1u, "BACKOFF_MULTIPLE of 0 would make the timeout zero");
/**
 * @brief RFC 8028, first-hop router selection by source address: 1 on, 0 off.
 *
 * sec 3.2: "A host SHOULD select default routers for each prefix it is assigned an address in. Routers
 * that have advertised the prefix in their Router Advertisement message SHOULD be preferred over
 * routers that do not advertise the prefix, regardless of Default Router Preference." sec 3.4: "Hosts
 * SHOULD apply off-link redirects only for the specific pair of source and destination addresses
 * concerned". The document is Standards Track, so it is on. With 0, next-hop determination reads the
 * destination alone, and the Destination Cache keys on it alone.
 */
#ifndef IDEMIP_ENABLE_ND6_SOURCE_ROUTER
#define IDEMIP_ENABLE_ND6_SOURCE_ROUTER 1
#endif
/**
 * @brief RFC 4311, load sharing among equivalent routers: 1 on, 0 off.
 *
 * sec 2: "When a host chooses from multiple equivalent routers, it SHOULD support choosing using some method that
 * distributes load for different destinations among the equivalent routers rather than always choosing the same
 * router". RFC 8504 sec 5.4 has it as a SHOULD also. With 0, the first equivalent router in the list takes each
 * destination, and a REACHABLE router goes before one that is probably reachable.
 */
#ifndef IDEMIP_ENABLE_ND6_LOAD_SHARING
#define IDEMIP_ENABLE_ND6_LOAD_SHARING 1
#endif
/**
 * @brief RFC 4861 sec 6.3.2: milliseconds between two draws of ReachableTime.
 *
 * "A new random value should be calculated when BaseReachableTime changes (due to Router
 * Advertisements) or at least every few hours even if no Router Advertisements are received." Two
 * hours is the low end of that.
 */
#ifndef IDEMIP_ND6_REACHABLE_REDRAW_MS
#define IDEMIP_ND6_REACHABLE_REDRAW_MS 7200000u
#endif

#ifndef IDEMIP_ND6_REACHABLE_TIME_MS
#define IDEMIP_ND6_REACHABLE_TIME_MS 30000u
#endif
#ifndef IDEMIP_ND6_RETRANS_TIMER_MS
#define IDEMIP_ND6_RETRANS_TIMER_MS 1000u
#endif
#ifndef IDEMIP_ND6_DELAY_FIRST_PROBE_MS
#define IDEMIP_ND6_DELAY_FIRST_PROBE_MS 5000u
#endif

// RFC 4861 sec 10, host constants.
#ifndef IDEMIP_ND6_MAX_RTR_SOLICITATION_DELAY_MS
#define IDEMIP_ND6_MAX_RTR_SOLICITATION_DELAY_MS 1000u
#endif
#ifndef IDEMIP_ND6_RTR_SOLICITATION_INTERVAL_MS
#define IDEMIP_ND6_RTR_SOLICITATION_INTERVAL_MS 4000u
#endif
#ifndef IDEMIP_ND6_MAX_RTR_SOLICITATIONS
#define IDEMIP_ND6_MAX_RTR_SOLICITATIONS 3u
#endif

/**
 * @brief RFC 7559 Router Solicitation retransmission: 1 on, 0 off.
 *
 * sec 2: hosts "MUST use the exponential backoff algorithm for retransmits that is described in
 * Section 14 of [RFC3315] in order to continuously retransmit the Router Solicitations until a Router
 * Advertisement is received." sec 3: "If a configuration option is provided, it MUST enable RS
 * retransmissions by default." With 0, a host sends RFC 4861 sec 6.3.7's MAX_RTR_SOLICITATIONS and
 * stops.
 */
#ifndef IDEMIP_ENABLE_ND6_RS_RETRANSMIT
#define IDEMIP_ENABLE_ND6_RS_RETRANSMIT 1
#endif

/**
 * @brief RFC 5175 Router Advertisement flags option: 1 on, 0 off.
 *
 * RFC 5175 sec 1 defines an option "that expands the available number of flag bits by adding an
 * additional 48 flag bits to NDP messages." With 0, icmp6_nd.ra_flag reads the 8 flags of the message
 * header alone, and each flag past them reads clear.
 */
#ifndef IDEMIP_ENABLE_ND6_RA_FLAGS
#define IDEMIP_ENABLE_ND6_RA_FLAGS 1
#endif

/**
 * @brief RFC 7559 sec 2 MRT (Maximum Retransmission Time), 3600 seconds.
 *
 * IRT is RTR_SOLICITATION_INTERVAL, which sec 2 prints as 4 seconds. MRC and MRD are 0, so the
 * retransmissions do not end until a Router Advertisement stops them.
 */
#ifndef IDEMIP_ND6_RS_MAX_RT_MS
#define IDEMIP_ND6_RS_MAX_RT_MS 3600000u
#endif

/**
 * @brief RFC 4862 sec 5.1 DupAddrDetectTransmits, "Default: 1".
 *
 * "The number of consecutive Neighbor Solicitation messages sent while performing Duplicate Address
 * Detection on a tentative address. A value of zero indicates that Duplicate Address Detection is not
 * performed on tentative addresses." sec 5.1 requires the value be settable "for each
 * multicast-capable interface", so dad.h takes it in IdemIpDadCfg and this is the default a caller
 * fills that with.
 */
#ifndef IDEMIP_DAD_TRANSMITS_DEFAULT
#define IDEMIP_DAD_TRANSMITS_DEFAULT 1u
#endif

/**
 * @brief RFC 4862 sec 5.5.3 (e) 3: "reset the valid lifetime of the corresponding address to 2
 * hours", in milliseconds, deadlines being held in milliseconds throughout this tree.
 */
#ifndef IDEMIP_SLAAC_TWO_HOURS_MS
#define IDEMIP_SLAAC_TWO_HOURS_MS 7200000u
#endif

/**
 * @brief RFC 8981 sec 3.8 TEMP_VALID_LIFETIME, in seconds: "Default value: 2 days. Users should be
 *        able to override the default value."
 *
 * RFC 8981 sec 3.6: "Implementations SHOULD provide end users with the ability to override both of these default
 * values."
 */
#ifndef IDEMIP_SLAAC_TEMP_VALID_S
#define IDEMIP_SLAAC_TEMP_VALID_S 172800u
#endif

/**
 * @brief RFC 8981 sec 3.8 TEMP_PREFERRED_LIFETIME, in seconds: "Default value: 1 day."
 *
 * "The TEMP_PREFERRED_LIFETIME value MUST be smaller than the TEMP_VALID_LIFETIME value", and an
 * assert below holds that.
 *
 * RFC 8981 sec 3.6: "implementations SHOULD provide end users with the ability to change the frequency at which
 * addresses are regenerated."
 */
#ifndef IDEMIP_SLAAC_TEMP_PREFERRED_S
#define IDEMIP_SLAAC_TEMP_PREFERRED_S 86400u
#endif

/** @brief RFC 8981 sec 3.8 TEMP_IDGEN_RETRIES: "Default value: 3". */
#ifndef IDEMIP_SLAAC_TEMP_IDGEN_RETRIES
#define IDEMIP_SLAAC_TEMP_IDGEN_RETRIES 3u
#endif

/**
 * @brief RFC 8981 sec 3.8 REGEN_ADVANCE, in seconds: "2 + (TEMP_IDGEN_RETRIES *
 *        DupAddrDetectTransmits * RetransTimer / 1000)".
 *
 * DupAddrDetectTransmits and RetransTimer are the defaults this tree starts an interface with.
 */
#define IDEMIP_SLAAC_REGEN_ADVANCE_S                                                                                   \
    (2u + ((IDEMIP_SLAAC_TEMP_IDGEN_RETRIES * IDEMIP_DAD_TRANSMITS_DEFAULT * IDEMIP_ND6_RETRANS_TIMER_MS) / 1000u))

/** @brief RFC 8981 sec 3.8 MAX_DESYNC_FACTOR, in seconds: "0.4 * TEMP_PREFERRED_LIFETIME". */
// RFC 8981 sec 3.8: "It MUST be smaller than (TEMP_PREFERRED_LIFETIME - REGEN_ADVANCE)."
#define IDEMIP_SLAAC_MAX_DESYNC_S ((IDEMIP_SLAAC_TEMP_PREFERRED_S / 5u) * 2u)

EMBED_STATIC_ASSERT(IDEMIP_SLAAC_TEMP_PREFERRED_S < IDEMIP_SLAAC_TEMP_VALID_S,
                    "RFC 8981 sec 3.8: \"The TEMP_PREFERRED_LIFETIME value MUST be smaller than the "
                    "TEMP_VALID_LIFETIME value\"");
EMBED_STATIC_ASSERT(IDEMIP_SLAAC_MAX_DESYNC_S < IDEMIP_SLAAC_TEMP_PREFERRED_S - IDEMIP_SLAAC_REGEN_ADVANCE_S,
                    "RFC 8981 sec 3.8: DESYNC_FACTOR \"MUST be smaller than (TEMP_PREFERRED_LIFETIME - "
                    "REGEN_ADVANCE)\"");

/**
 * @brief Octets of each secret key the RFC 7217 and RFC 8981 identifier generator holds.
 *
 * RFC 7217 sec 5: "The secret key SHOULD be of at least 128 bits."
 */
#ifndef IDEMIP_IID_SECRET_BYTES
#define IDEMIP_IID_SECRET_BYTES 16u
#endif

/** @brief Octets of the RFC 7217 sec 5 Net_Iface a caller can hand the generator. */
#ifndef IDEMIP_IID_NET_IFACE_MAX
#define IDEMIP_IID_NET_IFACE_MAX 16u
#endif

/**
 * @brief Octets of the RFC 7217 sec 5 Network_ID a caller can hand the generator.
 *
 * The section gives "the IEEE 802.11 Service Set Identifier (SSID)" as an example, and an SSID is 32
 * octets at most.
 */
#ifndef IDEMIP_IID_NETWORK_ID_MAX
#define IDEMIP_IID_NETWORK_ID_MAX 32u
#endif

/** @brief RFC 7217 sec 7 IDGEN_DELAY, in milliseconds: the longest delay before the next try after a duplicate. */
#ifndef IDEMIP_IID_IDGEN_DELAY_MS
#define IDEMIP_IID_IDGEN_DELAY_MS 1000u
#endif

/** @brief RFC 7217 sec 7 IDGEN_RETRIES: "defaults to 3." */
#ifndef IDEMIP_IID_IDGEN_RETRIES
#define IDEMIP_IID_IDGEN_RETRIES 3u
#endif

/**
 * @brief RDNSS addresses the RFC 8106 sec 6.1 DNS Server List holds.
 *
 * sec 5.3.1: "the ability to store a total of at least three RDNSS addresses (or DNSSL domain names)
 * from the multiple sources is RECOMMENDED".
 */
#ifndef IDEMIP_RDNSS_SERVERS
#define IDEMIP_RDNSS_SERVERS 3u
#endif

/**
 * @brief Domain names that the DNS Search List of one interface holds.
 *
 * RFC 8106 sec 5.3.1: "the ability to store a total of at least three RDNSS addresses (or DNSSL domain names) from the
 * multiple sources is RECOMMENDED." A name has 255 octets at most, and each place has room for that.
 */
#ifndef IDEMIP_DNSSL_NAMES
#define IDEMIP_DNSSL_NAMES 3u
#endif

/**
 * @brief NAT64 prefixes that the list of one interface holds.
 *
 * RFC 8781 sec 5: the option "may appear more than once in an RA", as when a network moves from one prefix to
 * another.
 */
#ifndef IDEMIP_NAT64_PREFIXES
#define IDEMIP_NAT64_PREFIXES 4u
#endif

/** @brief Prefixes with the P flag that the list of one interface holds (RFC 9762 sec 7.1). */
#ifndef IDEMIP_PD_PREFERRED_PREFIXES
#define IDEMIP_PD_PREFERRED_PREFIXES 4u
#endif

/**
 * @brief Prefixes, routes, DNS servers and NAT64 prefixes that the Router Advertisements of one interface carry.
 *
 * RFC 9096 sec 3.5 keeps a stale prefix in the messages, so the count has room for the old ones also. With a count over
 * 17, the caller holds the routes to 17 for each link (RFC 4191 sec 4).
 */
#ifndef IDEMIP_RA_ITEMS
#define IDEMIP_RA_ITEMS 8u
#endif

/** @brief The octets of the options that the caller adds to a Router Advertisement, at most. A multiple of 8. */
#ifndef IDEMIP_RA_OPTIONS_BYTES
#define IDEMIP_RA_OPTIONS_BYTES 128u
#endif

/**
 * @brief The hosts that can wait for a unicast answer of one interface at the same time, 1 to 254.
 *
 * With each slot in use, the next host has the usual answer to the all-nodes group.
 */
#ifndef IDEMIP_RA_ANSWERS
#define IDEMIP_RA_ANSWERS 4u
#endif

// RFC 4861 sec 6.3.2: ReachableTime is drawn between MIN_RANDOM_FACTOR and MAX_RANDOM_FACTOR times
// BaseReachableTime. Both factors are exact in shifts, .5 being x >> 1 and 1.5 being x + (x >> 1),
// so neither needs a float or a divide.
#define IDEMIP_ND6_MIN_RANDOM(x) ((x) >> 1)
#define IDEMIP_ND6_MAX_RANDOM(x) ((x) + ((x) >> 1))

/** @brief Milliseconds between two MLD ticks. Deadlines are held in milliseconds, so this scales nothing. */
#ifndef IDEMIP_MLD6_TMR_INTERVAL_MS
#define IDEMIP_MLD6_TMR_INTERVAL_MS 100u
#endif

/**
 * @brief RFC 2710 sec 7.10 [Unsolicited Report Interval], the top of the interval a join's sec 5
 * start timer draws from.
 *
 * sec 5's start-listening action: "If this is an unsolicited Report, the timer is set to a delay
 * value chosen uniformly from the interval [0, [Unsolicited Report Interval] ]", and sec 4 gives the
 * purpose: "To cover the possibility of the initial Report being lost or damaged, it is recommended
 * that it be repeated once or twice after short delays [Unsolicited Report Interval]." sec 7 opens
 * "Most of these timers are configurable", so this takes 500 ms in place of sec 7.10's 10-second
 * default; the draw over it is what spreads two nodes joining at the same instant.
 */
#ifndef IDEMIP_MLD6_JOIN_DELAY_MS
#define IDEMIP_MLD6_JOIN_DELAY_MS 500u
#endif

/**
 * @brief RFC 2710 sec 4's Done optimization turned off, which it is not by default.
 *
 * "If the node's most recent Report message was suppressed by hearing another Report message, it MAY
 * send nothing, as it is highly likely that there is another listener for that address still present
 * on the same link. If this optimization is implemented, it MUST be able to be turned off but SHOULD
 * default to on." A caller that turns it off sets @ref Mld6GroupArgs::done_always from this; clear is
 * the section's default, so a zeroed operand block runs the optimization.
 */
#ifndef IDEMIP_MLD6_DONE_ALWAYS
#define IDEMIP_MLD6_DONE_ALWAYS 0
#endif

/** @brief The hop limit of an MLD message: RFC 2710 sec 3 puts every MLD message at hop limit 1. */
#ifndef IDEMIP_MLD6_HL
#define IDEMIP_MLD6_HL 1u
#endif

/**
 * @brief RFC 9777 sec 9.1 [Robustness Variable], "Default value: 2".
 *
 * "The value of the Robustness Variable MUST NOT be zero, and SHOULD NOT be one." An interface takes
 * the QRV of the last Query in its place, as sec 5.1.8 lets a router do, so that every node on a link
 * holds the one value sec 9 asks for. The QRV field is three bits, so 7 is the top.
 */
#ifndef IDEMIP_MLD6_ROBUSTNESS
#define IDEMIP_MLD6_ROBUSTNESS 2u
#endif
EMBED_STATIC_ASSERT(IDEMIP_MLD6_ROBUSTNESS >= 1u && IDEMIP_MLD6_ROBUSTNESS <= 7u,
                    "RFC 9777 sec 9.1 bars a Robustness Variable of zero, and the QRV field holds 7 at most");

/** @brief RFC 9777 sec 9.2 [Query Interval], "Default value: 125 seconds", in milliseconds. */
#ifndef IDEMIP_MLD6_QUERY_INTERVAL_MS
#define IDEMIP_MLD6_QUERY_INTERVAL_MS 125000u
#endif

/** @brief RFC 9777 sec 9.3 [Query Response Interval], "Default value: 10000 (10 seconds)". */
#ifndef IDEMIP_MLD6_QUERY_RESPONSE_MS
#define IDEMIP_MLD6_QUERY_RESPONSE_MS 10000u
#endif

/**
 * @brief RFC 9777 sec 9.11 [Unsolicited Report Interval], "Default value: 1 second", in milliseconds.
 *
 * sec 6.1 schedules each State Change Report retransmission "at intervals chosen at random from the
 * range (0, [Unsolicited Report Interval])".
 */
#ifndef IDEMIP_MLD6_UNSOLICITED_MS
#define IDEMIP_MLD6_UNSOLICITED_MS 1000u
#endif

// RFC 4443 sec 2.4 (f): "an IPv6 node MUST limit the rate of ICMPv6 error messages it originates ...
// A recommended method for implementing the rate-limiting function is a token bucket, limiting the
// average rate of transmission to N ... but allowing up to B error messages to be transmitted in a
// burst". The section prints the defaults this build takes: "in a small/mid-size device, the possible
// defaults could be B=10, N=10/s."

// RFC 1812 sec 4.3.2.8: "A router which sends ICMP Source Quench messages MUST be able to limit the
// rate at which the messages can be generated. A router SHOULD also be able to limit the rate at
// which it sends other sorts of ICMP error messages (Destination Unreachable, Redirect, Time
// Exceeded, Parameter Problem). The rate limit parameters SHOULD be settable as part of the
// configuration of the router." It names no mechanism to use - Count-based, Timer-based and
// Bandwidth-based are the three it lists - and leaves the rest to "the implementor's discretion", so
// the IPv4 bucket takes the shape and the defaults RFC 4443 sec 2.4 (f) prints for IPv6, "B=10,
// N=10/s".

/**
 * @brief The TOS octet of an ICMPv4 error message, which @c IcmpInIo::tos reports.
 *
 * RFC 1812 sec 4.3.2.5: the error messages "SHOULD have their precedence value set to 6 (INTERNETWORK CONTROL) or 7
 * (NETWORK CONTROL)", and it "MAY be settable". RFC 1122 sec 3.2.2 has the TOS bits below it at zero. The value is the
 * codepoint CS6 of RFC 2474 sec 4.2.2.1, and the ECN field in the low two bits is zero.
 */
#ifndef IDEMIP_ICMP4_ERR_TOS
#define IDEMIP_ICMP4_ERR_TOS 0xC0u
#endif

/**
 * @brief The octets that the internet datagram of an ICMPv4 error message has at most.
 *
 * RFC 1812 sec 4.3.2.3: the datagram "SHOULD contain as much of the original datagram as possible without the length of
 * the ICMP datagram exceeding 576 bytes." The count has 20 octets for the internet header of the message itself. A
 * lower value makes the quote shorter. 96 octets hold the longest header of a quote and the 8 octets behind it.
 */
#ifndef IDEMIP_ICMP4_ERR_DATAGRAM_MAX
#define IDEMIP_ICMP4_ERR_DATAGRAM_MAX 576u
#endif

/** @brief Error messages the IPv4 bucket holds for a burst. */
#ifndef IDEMIP_ICMP4_ERR_BUCKET
#define IDEMIP_ICMP4_ERR_BUCKET 10u
#endif

/** @brief Error messages a second refills, as messages per second. */
// RFC 1812 sec 4.3.2.8: "The rate limit parameters SHOULD be settable as part of the configuration of the router."
#ifndef IDEMIP_ICMP4_ERR_RATE_PER_S
#define IDEMIP_ICMP4_ERR_RATE_PER_S 10u
#endif

/**
 * @brief Milliseconds between two refilled tokens, so the bucket needs no divide to age.
 *
 * RFC 1812 sec 4.3.2.8: "The rate limit parameters SHOULD be settable as part of the configuration of the router."
 */
#ifndef IDEMIP_ICMP4_ERR_TOKEN_MS
#define IDEMIP_ICMP4_ERR_TOKEN_MS (1000u / IDEMIP_ICMP4_ERR_RATE_PER_S)
#endif

EMBED_STATIC_ASSERT(IDEMIP_ICMP4_ERR_RATE_PER_S != 0u && IDEMIP_ICMP4_ERR_RATE_PER_S <= 1000u &&
                        (1000u / IDEMIP_ICMP4_ERR_RATE_PER_S) == IDEMIP_ICMP4_ERR_TOKEN_MS,
                    "IDEMIP_ICMP4_ERR_TOKEN_MS must be the gap of IDEMIP_ICMP4_ERR_RATE_PER_S, which is 1 to 1000");
EMBED_STATIC_ASSERT(IDEMIP_ICMP4_ERR_BUCKET != 0u && IDEMIP_ICMP4_ERR_BUCKET <= 255u,
                    "IDEMIP_ICMP4_ERR_BUCKET must be 1 to 255: a bucket of zero sends no error");

/** @brief RFC 4443 sec 2.4 (f) B, error messages the bucket holds for a burst. */
#ifndef IDEMIP_ICMP6_ERR_BUCKET
#define IDEMIP_ICMP6_ERR_BUCKET 10u
#endif

/** @brief RFC 4443 sec 2.4 (f) N, error messages a second refills, as messages per second. */
#ifndef IDEMIP_ICMP6_ERR_RATE_PER_S
#define IDEMIP_ICMP6_ERR_RATE_PER_S 10u
#endif

/** @brief Milliseconds between two refilled tokens, so the bucket needs no divide to age. */
#ifndef IDEMIP_ICMP6_ERR_TOKEN_MS
#define IDEMIP_ICMP6_ERR_TOKEN_MS (1000u / IDEMIP_ICMP6_ERR_RATE_PER_S)
#endif

EMBED_STATIC_ASSERT(IDEMIP_ICMP6_ERR_RATE_PER_S != 0u &&
                        (1000u / IDEMIP_ICMP6_ERR_RATE_PER_S) == IDEMIP_ICMP6_ERR_TOKEN_MS,
                    "IDEMIP_ICMP6_ERR_TOKEN_MS must be the millisecond gap RFC 4443 sec 2.4 (f)'s N implies");
EMBED_STATIC_ASSERT(IDEMIP_ICMP6_ERR_BUCKET != 0u,
                    "RFC 4443 sec 2.4 (f) allows a burst of B messages: a bucket of zero originates none");

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

/** @brief TCBs (RFC 9293 sec 3.3.1), each one connection. */
#ifndef IDEMIP_TCP_PCBS
#define IDEMIP_TCP_PCBS 5u
#endif

/** @brief Listening bindings, each one local port in the LISTEN state. */
#ifndef IDEMIP_TCP_LISTEN_PCBS
#define IDEMIP_TCP_LISTEN_PCBS 8u
#endif

/** @brief TCP segments held across all connections. */
#ifndef IDEMIP_TCP_SEGS
#define IDEMIP_TCP_SEGS 16u
#endif

/**
 * @brief The most segments of new data that one call sends for a connection.
 *
 * A peer can offer an MSS of one octet, so its window alone puts no useful limit on the segments. What is left goes at
 * the next step of the tick: TcpOut.wait has no wait while a segment can go. The default has room for the initial
 * window of RFC 6928 sec 2, which is ten segments.
 */
#ifndef IDEMIP_TCP_BURST_SEGS
#define IDEMIP_TCP_BURST_SEGS 16u
#endif
EMBED_STATIC_ASSERT(IDEMIP_TCP_BURST_SEGS >= 1u && IDEMIP_TCP_BURST_SEGS <= 255u,
                    "IDEMIP_TCP_BURST_SEGS must be 1 to 255, because the count is one octet");

/** @brief Out-of-order segments held per connection. Each pins a receive descriptor. */
#ifndef IDEMIP_TCP_OOSEQ_SEGS
#define IDEMIP_TCP_OOSEQ_SEGS ((EMBED_WORD_BITS == 16) ? 2u : 4u)
#endif

/** @brief The Maximum Segment Size that this host sends (RFC 9293 sec 3.7.1). */
#ifndef IDEMIP_TCP_MSS
#define IDEMIP_TCP_MSS 536u
#endif

/** @brief The receive window of a connection, in octets (RFC 9293 sec 3.8.6). */
#ifndef IDEMIP_TCP_WND
#define IDEMIP_TCP_WND (4u * IDEMIP_TCP_MSS)
#endif

/**
 * @brief RFC 9293 sec 3.8.3's R2 for a data segment, counted as retransmissions, which clause (a)
 * allows: "R1 and R2 might be measured in time units or as a count of retransmissions".
 *
 * SHLD-11: "The value of R2 SHOULD correspond to at least 100 seconds." RFC 6298 (5.5) doubles RTO on
 * each expiry from IDEMIP_TCP_RTO_INIT_MS, bounded by IDEMIP_TCP_RTO_MAX_MS, so the twelfth expiry
 * falls far past that.
 */
#ifndef IDEMIP_TCP_MAXRTX
#define IDEMIP_TCP_MAXRTX 12u
#endif

/**
 * @brief The same threshold while the SYN is unacknowledged.
 *
 * RFC 9293 sec 3.8.3 MUST-23: "R2 for a SYN segment MUST be set large enough to provide
 * retransmission of the segment for at least 3 minutes." With RTO starting at
 * IDEMIP_TCP_RTO_INIT_MS and doubling under the IDEMIP_TCP_RTO_MAX_MS bound, the expiries fall at
 * 1, 3, 7, 15, 31, 63, 123 and 183 seconds, so the eighth is the first at or past 180.
 */
#ifndef IDEMIP_TCP_SYNMAXRTX
#define IDEMIP_TCP_SYNMAXRTX 8u
#endif

/**
 * @brief RFC 9293 sec 3.8.3's R1, counted as retransmissions of the same segment.
 *
 * Clause (b): "When the number of transmissions of the same segment reaches or exceeds threshold R1,
 * pass negative advice (see Section 3.3.1.4 of [19]) to the IP layer, to trigger dead-gateway
 * diagnosis." SHLD-10: "The value of R1 SHOULD correspond to at least 3 retransmissions, at the current
 * RTO". Clause (c) puts R2 above it, so a per-connection R2 from 1 to R1 is refused.
 */
#ifndef IDEMIP_TCP_R1
#define IDEMIP_TCP_R1 3u
#endif
EMBED_STATIC_ASSERT(IDEMIP_TCP_R1 >= 3u, "RFC 9293 sec 3.8.3 SHLD-10: IDEMIP_TCP_R1 must be at least 3");
EMBED_STATIC_ASSERT(IDEMIP_TCP_MAXRTX > IDEMIP_TCP_R1 && IDEMIP_TCP_SYNMAXRTX > IDEMIP_TCP_R1,
                    "RFC 9293 sec 3.8.3 (c): R2 must be greater than R1");

/**
 * @brief RFC 4821 sec 7.2: the initial search_low of packetization layer path MTU discovery, in octets
 * of the whole IP packet.
 *
 * "It is RECOMMENDED that search_low be initially set to an MTU size that is likely to work over a
 * very wide range of environments. Given today's technologies, a value of 1024 bytes is probably safe
 * enough. The initial value for search_low SHOULD be configurable." An IPv6 flow takes the RFC 8200
 * sec 5 minimum link MTU of 1280 where it is higher.
 */
#ifndef IDEMIP_TCP_PLPMTU_LOW
#define IDEMIP_TCP_PLPMTU_LOW 1024u
#endif
EMBED_STATIC_ASSERT(IDEMIP_TCP_PLPMTU_LOW >= 68u && IDEMIP_TCP_PLPMTU_LOW <= 65535u,
                    "IDEMIP_TCP_PLPMTU_LOW must be from the RFC 791 minimum of 68 to 65535");

/**
 * @brief RFC 4821 sec 7.3: the probe size range at which probing has converged, in octets.
 *
 * "Each Packetization Layer MUST determine when probing has converged, that is, when the probe size
 * range is small enough that further probing is no longer worth its cost."
 */
#ifndef IDEMIP_TCP_PLPMTU_CONVERGED
#define IDEMIP_TCP_PLPMTU_CONVERGED 16u
#endif
EMBED_STATIC_ASSERT(IDEMIP_TCP_PLPMTU_CONVERGED >= 1u, "IDEMIP_TCP_PLPMTU_CONVERGED must be at least 1");

/**
 * @brief RFC 4821 sec 7.3: the timer that resets search_high after probing converged.
 *
 * "The value for this timer MUST NOT be less than 5 minutes and is recommended to be 10 minutes".
 */
#ifndef IDEMIP_TCP_PLPMTU_RAISE_MS
#define IDEMIP_TCP_PLPMTU_RAISE_MS 600000u
#endif
EMBED_STATIC_ASSERT(IDEMIP_TCP_PLPMTU_RAISE_MS >= 300000u,
                    "RFC 4821 sec 7.3: IDEMIP_TCP_PLPMTU_RAISE_MS must not be less than 5 minutes");

/**
 * @brief RFC 4821 sec 7.8: the losses that take a larger MTU back.
 *
 * The section has "loss rate is higher than 10%" as its example. The losses count until ten packets for each one of
 * them are acknowledged, and the MTU is then verified.
 */
#ifndef IDEMIP_TCP_PLPMTU_VERIFY_LOSSES
#define IDEMIP_TCP_PLPMTU_VERIFY_LOSSES 3u
#endif
EMBED_STATIC_ASSERT(IDEMIP_TCP_PLPMTU_VERIFY_LOSSES >= 1u && IDEMIP_TCP_PLPMTU_VERIFY_LOSSES <= 255u,
                    "IDEMIP_TCP_PLPMTU_VERIFY_LOSSES must be 1 to 255, because the count is one octet");

/** @brief Milliseconds between two TCP timer ticks. */
#ifndef IDEMIP_TCP_TMR_INTERVAL_MS
#define IDEMIP_TCP_TMR_INTERVAL_MS 250u
#endif

/**
 * @brief RFC 9293 sec 3.4.2: "For this specification the MSL is taken to be 2 minutes. This is an
 * engineering choice, and may be changed if experience indicates it is desirable to do so."
 *
 * sec 3.6 MUST-13 lingers a TIME-WAIT connection for twice this.
 */
#ifndef IDEMIP_TCP_MSL_MS
#define IDEMIP_TCP_MSL_MS 120000u
#endif

/**
 * @brief RFC 7323 sec 5.5: an implementation of PAWS includes "a mechanism to 'invalidate' the
 * TS.Recent value when a connection is idle for more than 24 days".
 *
 * 24 days of milliseconds. sec 5.5 takes the worst case of the sec 4 clock range, where "the time to
 * wrap the sign bit will be between 24.8 days and 24800 days".
 */
#ifndef IDEMIP_TCP_TS_RECENT_MAX_MS
#define IDEMIP_TCP_TS_RECENT_MAX_MS 2073600000u
#endif

/**
 * @brief RFC 6298 (2.1): "the sender SHOULD set RTO <- 1 second" until a round-trip time has been
 * measured.
 */
#ifndef IDEMIP_TCP_RTO_INIT_MS
#define IDEMIP_TCP_RTO_INIT_MS 1000u
#endif

/** @brief RFC 6298 (2.4): "if it is less than 1 second, then the RTO SHOULD be rounded up to 1
 * second". */
#ifndef IDEMIP_TCP_RTO_MIN_MS
#define IDEMIP_TCP_RTO_MIN_MS 1000u
#endif

/** @brief RFC 6298 (2.5): "A maximum value MAY be placed on RTO provided it is at least 60
 * seconds." */
#ifndef IDEMIP_TCP_RTO_MAX_MS
#define IDEMIP_TCP_RTO_MAX_MS 60000u
#endif

/**
 * @brief RFC 6298 sec 4's clock granularity G, in milliseconds, which "RTO <- SRTT + max (G,
 * K*RTTVAR)" floors the variance term at. The tick this stack retransmits on is
 * IDEMIP_TCP_TMR_INTERVAL_MS, so that is the granularity.
 */
#ifndef IDEMIP_TCP_RTO_G_MS
#define IDEMIP_TCP_RTO_G_MS IDEMIP_TCP_TMR_INTERVAL_MS
#endif

/** @brief RFC 6298 (2.2): "RTO <- SRTT + max (G, K*RTTVAR) where K = 4", a shift by two. */
#define IDEMIP_TCP_RTO_K_SHIFT 2u

/** @brief RFC 6298 (2.3) alpha, 1/8, a shift by three. */
#define IDEMIP_TCP_RTO_ALPHA_SHIFT 3u

/** @brief RFC 6298 (2.3) beta, 1/4, a shift by two. */
#define IDEMIP_TCP_RTO_BETA_SHIFT 2u

/**
 * @brief RFC 5961 sec 7: "in any 5 second window, no more than 10 challenge ACKs should be sent",
 * and "The values for both the time and number of ACKs SHOULD be tunable by the system
 * administrator".
 * Each connection has its own count (RFC 5961 erratum 4772).
 */
#ifndef IDEMIP_TCP_CHALLENGE_ACKS
#define IDEMIP_TCP_CHALLENGE_ACKS 10u
#endif

/**
 * @brief The per-connection offset of the RFC 7323 timestamp clock, TcpIsn.ts_offset: 1 on, 0 off.
 *
 * RFC 7323 sec 7: a clock that comes directly from the uptime "may unintentionally leak this information to an
 * attacker", and it is "RECOMMENDED to generate a random, per-connection offset". With 0 the entry is ERR.
 */
#ifndef IDEMIP_ENABLE_TCP_TS_OFFSET
#define IDEMIP_ENABLE_TCP_TS_OFFSET 1
#endif

/**
 * @brief The ICMP errors of a TCP connection, by RFC 9293 sec 3.9.2.2 and RFC 5927: 1 on, 0 off.
 *
 * Dispatch finds the connection that an ICMP error quotes, and gives the verdict in DispatchIo::tcp_icmp. With 0, the
 * application does so from the message.
 */
#ifndef IDEMIP_ENABLE_TCP_ICMP
#define IDEMIP_ENABLE_TCP_ICMP 1
#endif

/**
 * @brief Whether a hard ICMP error ends a connection in a synchronized state: 1 it does, 0 the application hears of it.
 *
 * The RFCs differ. RFC 1122 sec 3.2.2.1 has a transport accept a Port Unreachable for the same purpose as a reset, and
 * RFC 9293 SHLD-26 has a hard error abort the connection. RFC 5927 sec 5.2 has it as a soft error, because an attacker
 * that sees no segment can send one. RFC 5961 makes a reset match RCV.NXT, and no ICMP message can do that. A
 * connection that is not in a synchronized state always ends.
 */
#ifndef IDEMIP_TCP_ICMP_HARD_ABORTS
#define IDEMIP_TCP_ICMP_HARD_ABORTS 0
#endif

/**
 * @brief The persist timer of TcpOut: 1 on, 0 off.
 *
 * It sends the zero-window probes of RFC 9293 sec 3.8.6.1 (MUST-36), and it is the override timeout of sec 3.8.6.2.1
 * rule (4). With 0, persist_arm and persist_expire report ERR, and the caller owns the two timeouts. A connection that
 * does not probe hangs when the ACK that opens the window is lost.
 */
#ifndef IDEMIP_ENABLE_TCP_PERSIST
#define IDEMIP_ENABLE_TCP_PERSIST 1
#endif

/**
 * @brief The silly window syndrome avoidance of the receiver, TcpOut.wnd_open: 1 on, 0 off.
 *
 * RFC 9293 sec 3.8.6.2.2 MUST-39. With 0, the entry reports ERR, and the caller opens RCV.WND by its own rule.
 */
#ifndef IDEMIP_ENABLE_TCP_RCV_SWS
#define IDEMIP_ENABLE_TCP_RCV_SWS 1
#endif

/**
 * @brief The urgent mechanism of the sender, TcpOut.urgent: 1 on, 0 off.
 *
 * RFC 9293 sec 3.8.5 MUST-30. A new application does not use it (SHLD-13). With 0, the entry reports ERR, and the
 * caller sets the URG bit and the Urgent Pointer by its own rule. The receiver takes urgent data with 0 also.
 */
#ifndef IDEMIP_ENABLE_TCP_URGENT
#define IDEMIP_ENABLE_TCP_URGENT 1
#endif

/**
 * @brief Counters of 64 bits, the high capacity groups of RFC 4293 sec 5: 1 on, 0 off.
 *
 * They are mandatory for a system above 20 Mbps, where an octet counter of 32 bits can wrap in an hour. With 0, each
 * counter has 32 bits, and the counter set takes half of the memory.
 */
#ifndef IDEMIP_ENABLE_STATS_HC
#define IDEMIP_ENABLE_STATS_HC 1
#endif

/**
 * @brief The icmpMsgStatsTable of RFC 4293 sec 5, ICMP messages by their type: 1 on, 0 off.
 *
 * RFC 4293 sec 3.2.10 requires the table for all entities. It is 2048 octets for each IP version, a Counter32 for each
 * of the 256 types each way. A table with fewer rows cannot count each type that a peer can send.
 */
#ifndef IDEMIP_ENABLE_ICMP_MSG_STATS
#define IDEMIP_ENABLE_ICMP_MSG_STATS 1
#endif

/**
 * @brief ICMP Extended Echo, RFC 8335: 1 on, 0 off.
 *
 * With 1, src/icmp/icmp_probe.h can answer a query for the state of an interface. It answers none until the caller sets
 * it on and permits a prefix, as RFC 8335 sec 8 has it. With 0, a request is an ICMP message of an unknown type.
 */
#ifndef IDEMIP_ENABLE_ICMP_PROBE
#define IDEMIP_ENABLE_ICMP_PROBE 1
#endif

/**
 * @brief The ICMP errors for the datagrams that the receive path drops: 1 on, 0 off.
 *
 * With 1, Dispatch.input builds the message that RFC 1122 sec 3.2.2, RFC 4443 sec 3 or RFC 8200 sec 4 has for the drop.
 * With 0, each of these drops is silent.
 */
#ifndef IDEMIP_ENABLE_ICMP_ERRORS
#define IDEMIP_ENABLE_ICMP_ERRORS 1
#endif

/**
 * @brief The send path of IPv4 and IPv6, src/core/output.h: 1 on, 0 off.
 *
 * With 1, a payload and a destination are what a caller gives, and the unit does each step to the transmit ring. With
 * 0, the units of those steps are still there, and a caller runs them.
 */
#ifndef IDEMIP_ENABLE_IP_OUTPUT
#define IDEMIP_ENABLE_IP_OUTPUT 1
#endif

/**
 * @brief The Router Advertisements of an IPv4 router, RFC 1256: 1 on, 0 off.
 *
 * RFC 1812 sec 4.3.3.10 has a router send them, and src/icmp/irdp_router.h does. An interface sends none until the
 * caller starts it. With 0, or with IDEMIP_ENABLE_IPV4 at 0, the build has no irdp_router.
 */
#ifndef IDEMIP_ENABLE_IRDP_ROUTER
#define IDEMIP_ENABLE_IRDP_ROUTER 1
#endif

/**
 * @brief The default router list that a host learns from Router Advertisements, RFC 1256 sec 5: 1 on, 0 off.
 *
 * src/icmp/irdp_host.h has it. It is without effect until the caller starts it on an interface, because the messages
 * have no authentication (sec 7). With 0, or with IDEMIP_ENABLE_IPV4 at 0, the build has no irdp_host.
 */
#ifndef IDEMIP_ENABLE_IRDP_HOST
#define IDEMIP_ENABLE_IRDP_HOST 1
#endif

/**
 * @brief The routers in the list of one interface.
 *
 * RFC 1256 sec 5.3: "It is desirable to retain more than one default router address in the list". Each one takes a row
 * of the routing table, IDEMIP_IP4_ROUTES.
 */
#ifndef IDEMIP_IRDP_HOST_ROUTERS
#define IDEMIP_IRDP_HOST_ROUTERS 4u
#endif
EMBED_STATIC_ASSERT(IDEMIP_IRDP_HOST_ROUTERS >= 1u && IDEMIP_IRDP_HOST_ROUTERS < 255u,
                    "IDEMIP_IRDP_HOST_ROUTERS must be 1 to 254: a place in the list is one octet");

/** @brief The prefixes that can send an ICMP Extended Echo Request (RFC 8335 sec 8). */
#ifndef IDEMIP_ICMP_PROBE_PERMITS
#define IDEMIP_ICMP_PROBE_PERMITS 4u
#endif

/**
 * @brief The most octets of an interface name, a multiple of 4.
 *
 * RFC 8335 sec 2.1 pads the name in a request to 32 bits, and a row has the name with its padding.
 */
#ifndef IDEMIP_ICMP_PROBE_NAME_BYTES
#define IDEMIP_ICMP_PROBE_NAME_BYTES 16u
#endif

/**
 * @brief The rate limit of RFC 8335 sec 8: the requests that get an answer in one burst, and the milliseconds that
 * bring back one of them.
 */
#ifndef IDEMIP_ICMP_PROBE_BUCKET
#define IDEMIP_ICMP_PROBE_BUCKET 10u
#endif
#ifndef IDEMIP_ICMP_PROBE_TOKEN_MS
#define IDEMIP_ICMP_PROBE_TOKEN_MS 100u
#endif

/**
 * @brief The transport options of UDP, RFC 9868: 1 on, 0 off.
 *
 * With 0, a receiver ignores the octets after the UDP Length, as RFC 9868 sec 14 has it for one without the options.
 */
#ifndef IDEMIP_ENABLE_UDP_OPTIONS
#define IDEMIP_ENABLE_UDP_OPTIONS 1
#endif

/**
 * @brief The options that a receiver reads in one datagram, with no NOP and no EOL. A datagram with more has none.
 *
 * RFC 9868 sec 25.3: "The number of non-zero TLVs allowed in such cases MUST be at least as many as the number of
 * concurrent options supported with an additional few to account for unexpected unknown options". This library has
 * eight kinds.
 *
 * RFC 9868 sec 25.3: "The number of non-zero TLVs allowed in such cases MUST be at least as many as the number of
 * concurrent options supported with an additional few to account for unexpected unknown options but SHOULD also
 * consider being adaptive and based on the implementation to avoid locking in that limit globally."
 */
#ifndef IDEMIP_UDP_OPTIONS_LIMIT
#define IDEMIP_UDP_OPTIONS_LIMIT 16u
#endif
EMBED_STATIC_ASSERT(IDEMIP_UDP_OPTIONS_LIMIT >= 11u,
                    "IDEMIP_UDP_OPTIONS_LIMIT must be 11 at least: the eight kinds of RFC 9868 here and a few more");

/**
 * @brief A new connection from TIME-WAIT, by RFC 6191 and RFC 9293 sec 3.6.1: 1 on, 0 off.
 *
 * A SYN that is newer than the old connection opens a new one at the listener before the two segment lifetimes end.
 * With 0, each SYN to a connection in TIME-WAIT gets the challenge ACK of RFC 5961 sec 4.2.
 *
 * With 1, a SYN that opens nothing gets it too. RFC 6191 sec 2 has "silently drop" there, but RFC 9293 sec 3.10.7.4
 * has the ACK as a MUST.
 */
#ifndef IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE
#define IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE 1
#endif

/**
 * @brief Accurate ECN feedback in TCP, RFC 9768: 1 on, 0 off.
 *
 * A connection with ECN then asks for AccECN in its SYN, and falls back to RFC 3168 with a peer that has that alone.
 * With 0, a connection with ECN has the feedback of RFC 3168, one signal in a round trip.
 */
#ifndef IDEMIP_ENABLE_TCP_ACCECN
#define IDEMIP_ENABLE_TCP_ACCECN 1
#endif

/**
 * @brief The report of data that came two times, RFC 2883 (D-SACK): 1 on, 0 off.
 *
 * The first block of the SACK option then names the octets that this end had already. The peer learns that it sent them
 * again for no reason, and RFC 8985 adapts its reordering window to that.
 *
 * A build with IDEMIP_ENABLE_TCP_ACCECN needs it. RFC 9768 sec 3.1.1: "If SACK is implemented with AccECN, Duplicate
 * Selective Acknowledgement (D-SACK) [RFC2883] MUST also be implemented."
 */
#ifndef IDEMIP_ENABLE_TCP_DSACK
#define IDEMIP_ENABLE_TCP_DSACK 1
#endif
EMBED_STATIC_ASSERT(IDEMIP_ENABLE_TCP_DSACK || !IDEMIP_ENABLE_TCP_ACCECN,
                    "IDEMIP_ENABLE_TCP_ACCECN needs IDEMIP_ENABLE_TCP_DSACK (RFC 9768 sec 3.1.1)");

/**
 * @brief The IPv4 source route options of RFC 791 sec 3.1: 1 on, 0 off.
 *
 * RFC 1122 sec 3.2.1.8 (c) has a host send and receive source routes as a MUST, and RFC 9293 sec 3.9.2.1 has the same
 * for a TCP connection (MUST-51 to MUST-53). A connection that a routed SYN opens answers along the reverse route.
 *
 * With 0, dispatch drops each datagram that has a source route, and TcpPcb.route reports ERR. RFC 6274 sec 3.13.2.3
 * asks for this drop as the default, because a route takes a datagram past the rules of a firewall.
 */
#ifndef IDEMIP_ENABLE_IP4_SOURCE_ROUTE
#define IDEMIP_ENABLE_IP4_SOURCE_ROUTE 1
#endif

/**
 * @brief The security options of IPv4, RFC 1108: 1 on, 0 off.
 *
 * An interface with parameters from @c Netif.set_security gives each datagram a label, and drops one that is out of its
 * range. It puts the label in what it sends. A TCP connection has the label of its first segment. An interface with no
 * parameters does not process the option.
 *
 * With 0, @c ip4_security is not there, and each datagram goes through with its option unchanged.
 */
#ifndef IDEMIP_ENABLE_IP4_SECURITY
#define IDEMIP_ENABLE_IP4_SECURITY 1
#endif

/**
 * @brief The protection authority flags that are assigned, as the two octets of the option.
 *
 * RFC 1108 sec 2.4 Table 2 has GENSER, SIOP-ESI, SCI, NSA and DOE. A datagram with another flag is an error "until such
 * time as such bits are assigned". A build for more of them adds their bits. The low-order bit of each octet is no
 * flag.
 */
#ifndef IDEMIP_IP4_SECURITY_AUTHORITIES
#define IDEMIP_IP4_SECURITY_AUTHORITIES 0xF800u
#endif

/**
 * @brief The destinations that asked for a label with an ICMP error, which the send path remembers.
 *
 * RFC 1108 sec 2.7.3: "a system which allows transmission of both labelled and unlabelled datagrams must maintain state
 * information (a cache) so that the system can associate the use of labels with specific destinations". With each row
 * in use, the one with the longest time since its last datagram goes.
 */
#ifndef IDEMIP_IP4_SECURITY_DESTS
#define IDEMIP_IP4_SECURITY_DESTS 4u
#endif
EMBED_STATIC_ASSERT(
    IDEMIP_IP4_SECURITY_DESTS > 0u && IDEMIP_IP4_SECURITY_DESTS < 256u,
    "IDEMIP_IP4_SECURITY_DESTS is 1 through 255: a build with no label has IDEMIP_ENABLE_IP4_SECURITY at 0");

/** @brief Seconds without a datagram after which the send path forgets such a destination. */
#ifndef IDEMIP_IP4_SECURITY_DEST_S
#define IDEMIP_IP4_SECURITY_DEST_S 600u
#endif

/**
 * @brief The options of a forwarded IPv4 datagram, RFC 1812 sec 5.3.13: 1 on, 0 off.
 *
 * A router MUST take the next step of a source route, and MUST record itself in the Record Route and Internet Timestamp
 * options. The caller has a rule for each of the three, because RFC 7126 has reasons to drop them.
 *
 * RFC 1122 sec 3.2.2.6 has the last two in an Echo Reply too. The caller writes them, on an interface that has
 * @c DispatchIfArgs::echo_options.
 *
 * With 0, @c ip4_forward_options is not there, a router sends each option on unchanged, and an Echo Reply has neither.
 */
#ifndef IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
#define IDEMIP_ENABLE_IP4_FORWARD_OPTIONS 1
#endif

/**
 * @brief The source address validation of RFC 1812 sec 5.3.8, by the four methods of RFC 3704 sec 2.2 to sec 2.5: 1 on,
 * 0 off.
 *
 * A router SHOULD have the filter, and it MUST be off by default. The caller asks for it on each interface that needs
 * it: @c Ip4Route.reverse_path compares a source address with the routing table, and @c Ip4ForwardArgs::source_failed
 * takes the answer.
 *
 * With 0, @c Ip4Route.reverse_path reports ERR.
 */
#ifndef IDEMIP_ENABLE_IP4_REVERSE_PATH
#define IDEMIP_ENABLE_IP4_REVERSE_PATH 1
#endif

/**
 * @brief The source address validation of a forwarded IPv6 packet, RFC 2827 by the strict method of RFC 3704 sec 2.2:
 * 1 on, 0 off.
 *
 * RFC 7084 sec 4.5 S-2 has a router between a site and a provider support it. The check is off on each interface until
 * the caller asks for it with @c ForwardIfArgs::check_source6. The source of a packet that fails gets the error of RFC
 * 4443 sec 3.1 with code 5.
 */
#ifndef IDEMIP_ENABLE_IP6_REVERSE_PATH
#define IDEMIP_ENABLE_IP6_REVERSE_PATH 1
#endif

/**
 * @brief The dead gateway detection of RFC 1122 sec 3.3.1.4 in the routing table: 1 on, 0 off.
 *
 * The IP layer MUST detect the failure of a gateway and take another one (sec 3.3.1.5). With IDEMIP_ENABLE_IP_OUTPUT,
 * the send path gives the advice to @c Ip4Route.advise and sends each probe. Without it, the caller does, by
 * @c Ip4RouteAsk::addr. With 0, @c Ip4Route.advise reports ERR and each gateway stays in use.
 */
#ifndef IDEMIP_ENABLE_IP4_DEAD_GATEWAY
#define IDEMIP_ENABLE_IP4_DEAD_GATEWAY 1
#endif

/**
 * @brief More than one IPv4 address for an interface: 1 on, 0 off.
 *
 * RFC 791 sec 3.2: "there must be a mapping between internet host addresses and network/host interfaces that allows
 * several internet addresses to correspond to one interface." @c Netif.add_addr4 adds one. With 0, it reports BUSY.
 */
#ifndef IDEMIP_ENABLE_IP4_SECONDARY
#define IDEMIP_ENABLE_IP4_SECONDARY 1
#endif

/** @brief The IPv4 addresses that an interface can have, with the one of @c Netif.set_addr4. */
#if !IDEMIP_ENABLE_IPV4 || !IDEMIP_ENABLE_IP4_SECONDARY
#undef IDEMIP_IP4_ADDRESSES
#define IDEMIP_IP4_ADDRESSES 1u
#elif !defined(IDEMIP_IP4_ADDRESSES)
#define IDEMIP_IP4_ADDRESSES 3u
#endif
EMBED_STATIC_ASSERT(IDEMIP_IP4_ADDRESSES >= 1u && IDEMIP_IP4_ADDRESSES <= 255u,
                    "IDEMIP_IP4_ADDRESSES must be from 1 to 255: a slot has an octet for its number");

/**
 * @brief The unicast answers of a router to a Router Solicitation, RFC 7772 sec 5.1: 1 on, 0 off.
 *
 * "Router manufacturers SHOULD allow network administrators to configure the routers" for them, which is
 * @c IdemIpRaCfg::answer_unicast. With 0 that member has no effect, and each answer goes to the all-nodes group.
 */
#ifndef IDEMIP_ENABLE_RA_UNICAST
#define IDEMIP_ENABLE_RA_UNICAST 1
#endif

/**
 * @brief The DNS Search List option in the messages of a router, RFC 8106 sec 5.2: 1 on, 0 off.
 *
 * RFC 7084 sec 4.3 L-11 has a router support it. The list is @c IdemIpRaCfg::search. With 0, bind refuses a
 * configuration that has one.
 */
#ifndef IDEMIP_ENABLE_RA_SEARCH_LIST
#define IDEMIP_ENABLE_RA_SEARCH_LIST 1
#endif

/**
 * @brief The 6rd tunnel (RFC 5969), for the IPv6 of a site through an IPv4 network: 1 on, 0 off.
 *
 * RFC 7084 sec 4.4.1: "The CE router SHOULD support 6rd functionality." It needs both versions of IP.
 */
#ifndef IDEMIP_ENABLE_SIXRD
#define IDEMIP_ENABLE_SIXRD 1
#endif
#define IDEMIP_RUNS_SIXRD (IDEMIP_ENABLE_SIXRD && IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IPV6)
/** @brief The build has sixrd_if, the interface of the tunnel. */
#define IDEMIP_RUNS_SIXRD_IF (IDEMIP_RUNS_SIXRD && IDEMIP_ENABLE_IP_OUTPUT)

/**
 * @brief The octets of the longest IPv6 packet that goes into the tunnel.
 *
 * RFC 5969 sec 9.1: "Absent more specific information, the 6rd Tunnel MTU SHOULD default to 1280 bytes." A network
 * whose IPv4 MTU is 1500 octets everywhere can have 1480.
 */
#ifndef IDEMIP_SIXRD_MTU
#define IDEMIP_SIXRD_MTU 1280u
#endif
EMBED_STATIC_ASSERT(IDEMIP_SIXRD_MTU >= 1280u && IDEMIP_SIXRD_MTU <= 1480u,
                    "IDEMIP_SIXRD_MTU must be 1280 to 1480 (RFC 4213 sec 3.2.1)");

/**
 * @brief The B4 element of DS-Lite (RFC 6333), for the IPv4 of a site through the IPv6 network of its provider: 1 on, 0
 * off.
 *
 * RFC 7084 sec 4.4.2: "The IPv6 CE router SHOULD implement DS-Lite functionality." It needs both versions of IP.
 */
#ifndef IDEMIP_ENABLE_DSLITE
#define IDEMIP_ENABLE_DSLITE 1
#endif
#define IDEMIP_RUNS_DSLITE (IDEMIP_ENABLE_DSLITE && IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IPV6)
/** @brief The build has dslite_if, the interface of the tunnel. */
#define IDEMIP_RUNS_DSLITE_IF (IDEMIP_RUNS_DSLITE && IDEMIP_ENABLE_IP_OUTPUT)
/** @brief The octets of the longest datagram of IPv4 that goes into the tunnel, which is one of an Ethernet link. */
#define IDEMIP_DSLITE_MTU 1500u
/** @brief The time to the next question for the address of the AFTR, after one that no server answered. */
#ifndef IDEMIP_DSLITE_RETRY_MS
#define IDEMIP_DSLITE_RETRY_MS 60000u
#endif
/** @brief The time to the next look at an answer that is on its way. */
#ifndef IDEMIP_DSLITE_LOOK_MS
#define IDEMIP_DSLITE_LOOK_MS 100u
#endif
EMBED_STATIC_ASSERT(IDEMIP_DSLITE_RETRY_MS >= 1u && IDEMIP_DSLITE_RETRY_MS < 0x80000000u &&
                        IDEMIP_DSLITE_LOOK_MS >= 1u && IDEMIP_DSLITE_LOOK_MS < 0x80000000u,
                    "IDEMIP_DSLITE_RETRY_MS and IDEMIP_DSLITE_LOOK_MS must be less than half of the millisecond clock");

/**
 * @brief The limits of RFC 8504 sec 5.3 on the options of an IPv6 packet that arrives at its destination: 1 on, 0 off.
 *
 * A packet over a limit is "silently discarded". With 0, the node processes as many options as a packet holds.
 */
#ifndef IDEMIP_ENABLE_IP6_OPTION_LIMITS
#define IDEMIP_ENABLE_IP6_OPTION_LIMITS 1
#endif

/**
 * @name The limits on one Hop-by-Hop Options or Destination Options header, RFC 8504 sec 5.3. 0 is no limit.
 * @brief The first three have the numbers of the section. It has a header of any length and an unknown option accepted
 * by default, so the last two are 0.
 *  @{ */
#ifndef IDEMIP_IP6_OPT_PAD1_MAX
#define IDEMIP_IP6_OPT_PAD1_MAX 7u ///< the Pad1 options in a row
#endif
#ifndef IDEMIP_IP6_OPT_PADN_MAX
#define IDEMIP_IP6_OPT_PADN_MAX 7u ///< the octets of one PadN option
#endif
// RFC 8504 sec 5.3: "the maximum number SHOULD be configurable, and the default value SHOULD be set to 8."
#ifndef IDEMIP_IP6_OPT_COUNT_MAX
#define IDEMIP_IP6_OPT_COUNT_MAX 8u ///< the options that are not padding
#endif
// RFC 8504 sec 5.3: "This value SHOULD be configurable, and the default is to accept options of any length."
#ifndef IDEMIP_IP6_OPT_HEADER_MAX
#define IDEMIP_IP6_OPT_HEADER_MAX 0u ///< the octets of the header
#endif
// RFC 8504 sec 5.3: "This SHOULD be configurable where the default is to accept unknown options and process them per
// [RFC8200]."
#ifndef IDEMIP_IP6_OPT_KNOWN_ONLY
#define IDEMIP_IP6_OPT_KNOWN_ONLY 0 ///< 1 takes no option that this node does not know
#endif
/** @} */
EMBED_STATIC_ASSERT(IDEMIP_IP6_OPT_PAD1_MAX <= 255u && IDEMIP_IP6_OPT_PADN_MAX <= 255u &&
                        IDEMIP_IP6_OPT_COUNT_MAX <= 255u && IDEMIP_IP6_OPT_HEADER_MAX <= 2048u,
                    "a limit on options is one octet, and an options header has 2048 octets at most");

/**
 * @brief The known-local unique local addresses of RFC 10076 sec 3.3 in the address selection: 1 on, 0 off.
 *
 * A node "MUST" give the unique local prefixes that it knows are local a precedence above the global addresses. The
 * section has the support "default to on", and "a mechanism SHOULD be supported to administratively toggle the
 * behavior": that is @c Ip6SelectIo::known_local_off.
 *
 * The prefixes come from the Router Advertisements and from the addresses of the node. Without
 * IDEMIP_ENABLE_ND6_SOURCE_ROUTER no record has the Prefix Information options, so those that gave no address do not
 * count.
 *
 * With 0, each unique local address has the fc00::/7 row, and @c Ip6Select.known_local_add reports ERR.
 */
#ifndef IDEMIP_ENABLE_IP6_KNOWN_LOCAL
#define IDEMIP_ENABLE_IP6_KNOWN_LOCAL 1
#endif

/**
 * @brief The choice between a temporary and a public source address (RFC 6724 sec 5 rule 7): 1 on, 0 off.
 *
 * RFC 6724 sec 5: "Implementations MUST provide a mechanism allowing an application to reverse the sense of this
 * preference and prefer public addresses over temporary addresses". The @c prefer operand of a send, of a TCP open and
 * of a sort has it, and it holds for that call alone. @c Ip6SelectIo::public_first is the Privacy Preference flag of
 * the administrator.
 *
 * With 0, a temporary address is always the first one, and an application that needs another address names it.
 */
#ifndef IDEMIP_ENABLE_IP6_SOURCE_PREFERENCE
#define IDEMIP_ENABLE_IP6_SOURCE_PREFERENCE 1
#endif

/**
 * @brief The host rules of RFC 4604 for source-specific multicast (RFC 4607) in IGMP and MLD: 1 on, 0 off.
 *
 * A listen with no source for a group in the source-specific range is ERR (RFC 4604 sec 2.1), so no record of EXCLUDE
 * mode goes out for one (sec 2.2.2). @c IgmpIo::ssm_older and @c Mld6Io::ssm_older report an older Query that the
 * caller logs. @c IgmpIo::compat_off and @c Mld6Io::compat_off disable the Host Compatibility Mode (RFC 9776 sec 7.2.1,
 * RFC 9777 sec 8.2.1).
 *
 * With 0, a source-specific group is a group as any other.
 */
#ifndef IDEMIP_ENABLE_SSM
#define IDEMIP_ENABLE_SSM 1
#endif

/**
 * @brief The source-specific range of IPv4: a group is in it when its bits under the mask are these.
 *
 * RFC 4604 sec 2: "If this configuration option exists, it MUST default to the IANA-allocated SSM range." That is
 * 232/8 (RFC 4607 sec 1).
 */
#ifndef IDEMIP_IGMP_SSM_GROUP
#define IDEMIP_IGMP_SSM_GROUP 0xE8000000u
#endif
#ifndef IDEMIP_IGMP_SSM_MASK
#define IDEMIP_IGMP_SSM_MASK 0xFF000000u
#endif
EMBED_STATIC_ASSERT((IDEMIP_IGMP_SSM_GROUP & ~IDEMIP_IGMP_SSM_MASK) == 0u,
                    "IDEMIP_IGMP_SSM_GROUP has a bit that IDEMIP_IGMP_SSM_MASK does not test");

/**
 * @brief The source-specific range of IPv6, over the first 32 bits of the group. The default is FF3x::/32 (RFC 4607
 *        sec 1), where the mask skips the four bits of the scope.
 */
#ifndef IDEMIP_MLD6_SSM_GROUP
#define IDEMIP_MLD6_SSM_GROUP 0xFF300000u
#endif
#ifndef IDEMIP_MLD6_SSM_MASK
#define IDEMIP_MLD6_SSM_MASK 0xFFF0FFFFu
#endif
EMBED_STATIC_ASSERT((IDEMIP_MLD6_SSM_GROUP & ~IDEMIP_MLD6_SSM_MASK) == 0u,
                    "IDEMIP_MLD6_SSM_GROUP has a bit that IDEMIP_MLD6_SSM_MASK does not test");

/**
 * @brief The TCP Authentication Option of RFC 5925, TcpAo: 1 on, 0 off.
 *
 * No connection has the option until the application adds a key for it. With 0, no segment has the option, and a check
 * has each segment as one without it.
 */
#ifndef IDEMIP_ENABLE_TCP_AO
#define IDEMIP_ENABLE_TCP_AO 1
#endif

/** @brief The Master Key Tuples of RFC 5925 sec 3.1 that TcpAo holds. A rollover of a key has two of them at once. */
#ifndef IDEMIP_TCP_AO_KEYS
#define IDEMIP_TCP_AO_KEYS 4u
#endif

/** @brief The octets of the longest master key. RFC 5926 sec 3.1 has a key of any length. */
#ifndef IDEMIP_TCP_AO_KEY_MAX
#define IDEMIP_TCP_AO_KEY_MAX 80u
#endif

/**
 * @brief The window RFC 5961 sec 7 counts those challenge ACKs in, in milliseconds.
 *
 * RFC 5961 sec 7: "The time limit SHOULD be tunable to help timeout brute force attacks faster than a potential
 * legitimate flood of RSTs."
 */
#ifndef IDEMIP_TCP_CHALLENGE_WINDOW_MS
#define IDEMIP_TCP_CHALLENGE_WINDOW_MS 5000u
#endif

/**
 * @brief RFC 9293 sec 3.8.6.2.1 (3) Fs, "a fraction whose recommended value is 1/2", as a shift.
 *
 * The rule sends when "min(D,U) >= Fs * Max(SND.WND)", so half of the largest window seen is that
 * window shifted right by one.
 */
#define IDEMIP_TCP_SWS_FS_SHIFT 1u

/**
 * @brief RFC 9293 sec 3.8.6.2.2 Fr, "a fraction whose recommended value is 1/2", as a shift.
 *
 * The right edge of the receive window moves when the space it gains is at least "min( Fr * RCV.BUFF, Eff.snd.MSS )".
 */
#define IDEMIP_TCP_SWS_FR_SHIFT 1u

/**
 * @brief The override timeout of RFC 9293 sec 3.8.6.2.1 rule (4), in milliseconds.
 *
 * "The override timeout should be in the range 0.1 - 1.0 seconds."
 */
#ifndef IDEMIP_TCP_SWS_OVERRIDE_MS
#define IDEMIP_TCP_SWS_OVERRIDE_MS 200u
#endif
EMBED_STATIC_ASSERT(IDEMIP_TCP_SWS_OVERRIDE_MS >= 100u && IDEMIP_TCP_SWS_OVERRIDE_MS <= 1000u,
                    "RFC 9293 sec 3.8.6.2.1: IDEMIP_TCP_SWS_OVERRIDE_MS must be from 100 to 1000");

/** @brief RFC 5681 sec 3.2: "the arrival of 3 duplicate ACKs" is the fast retransmit threshold. */
#define IDEMIP_TCP_DUPACK_THRESH 3u

/**
 * @brief RFC 8985 sec 6.2 step 4: "RACK persists using the inflated RACK.reo_wnd for up to 16 loss
 * recoveries, after which it resets RACK.reo_wnd to its starting value".
 */
#define IDEMIP_TCP_RACK_REO_PERSIST 16u

/**
 * @brief RFC 8985 sec 7.2: "when there is no SRTT estimate available, the PTO SHOULD be 1 second", in
 * milliseconds.
 */
#define IDEMIP_TCP_TLP_PTO_INIT_MS 1000u

/** @brief RFC 5681 sec 3.1: the SMSS above which the initial window IW is 2 segments. */
#define IDEMIP_TCP_IW_SMSS_HI 2190u

/** @brief RFC 5681 sec 3.1: the SMSS at or below which IW is 4 segments, 3 above it. */
#define IDEMIP_TCP_IW_SMSS_LO 1095u

/**
 * @brief RFC 5681 sec 3.1's initial ssthresh, "set arbitrarily high (e.g., to the size of the
 *        largest possible advertised window)".
 *
 * RFC 7323 sec 2.2 scales a 16-bit Window field by at most Rcv.Wind.Shift, so the largest window a
 * peer can advertise is 0xFFFF shifted left by IDEMIP_TCP_WS_MAX.
 */
#define IDEMIP_TCP_SSTHRESH_INIT (0xFFFFu << IDEMIP_TCP_WS_MAX)

/**
 * @brief RFC 6298 (5.7)'s floor: "the RTO MUST be re-initialized to 3 seconds when data transmission
 *        begins" after the timer expired awaiting the ACK of a SYN.
 */
#define IDEMIP_TCP_RTO_SYN_FLOOR_MS 3000u

/**
 * @brief The idle interval before the first keep-alive probe, in milliseconds, where the application
 *        turns keep-alives on and gives no interval.
 *
 * RFC 9293 sec 3.8.4: "This interval MUST be configurable (MUST-27) and MUST default to no less than
 * two hours (MUST-28)." Two hours is 7200000 milliseconds.
 */
#ifndef IDEMIP_TCP_KEEP_IDLE_MS
#define IDEMIP_TCP_KEEP_IDLE_MS 7200000u
#endif

/**
 * @brief The interval between two keep-alive probes that get no answer, in milliseconds, where the
 *        application gives none. RFC 9293 sec 3.8.4 sets no value for it.
 */
#ifndef IDEMIP_TCP_KEEP_INTVL_MS
#define IDEMIP_TCP_KEEP_INTVL_MS 75000u
#endif

/**
 * @brief The keep-alive probes that get no answer before the connection is dead, where the
 *        application gives no count.
 *
 * RFC 9293 sec 3.8.4: "it MUST NOT interpret failure to respond to any specific probe as a dead
 * connection (MUST-29)." So the count is two or more.
 */
#ifndef IDEMIP_TCP_KEEP_CNT
#define IDEMIP_TCP_KEEP_CNT 9u
#endif

EMBED_STATIC_ASSERT(IDEMIP_TCP_KEEP_IDLE_MS >= 7200000u,
                    "RFC 9293 sec 3.8.4 MUST-28: IDEMIP_TCP_KEEP_IDLE_MS must be two hours or more");
EMBED_STATIC_ASSERT(IDEMIP_TCP_KEEP_INTVL_MS != 0u, "IDEMIP_TCP_KEEP_INTVL_MS must be more than zero");
EMBED_STATIC_ASSERT(IDEMIP_TCP_KEEP_CNT >= 2u && IDEMIP_TCP_KEEP_CNT <= 255u,
                    "RFC 9293 sec 3.8.4 MUST-29: IDEMIP_TCP_KEEP_CNT must be from 2 to 255");

/**
 * @brief The longest delay of the acknowledgment for in-order data, in milliseconds. Zero sends an
 *        acknowledgment for each data segment at once.
 *
 * RFC 9293 sec 3.8.6.3: "A TCP endpoint SHOULD implement a delayed ACK (SHLD-18), but an ACK should
 * not be excessively delayed; in particular, the delay MUST be less than 0.5 seconds (MUST-40)."
 * TcpPcb.opt turns the delay off on one connection.
 */
#ifndef IDEMIP_TCP_DELACK_MS
#define IDEMIP_TCP_DELACK_MS 200u
#endif
EMBED_STATIC_ASSERT(IDEMIP_TCP_DELACK_MS < 500u,
                    "RFC 9293 sec 3.8.6.3 MUST-40: IDEMIP_TCP_DELACK_MS must be less than 500");

/**
 * @brief The SACKed ranges the RFC 6675 sec 4 scoreboard of one connection holds.
 *
 * RFC 2018 sec 3 puts four blocks at most in one option, so four ranges hold each block of one ACK.
 * A range that does not fit takes the place of the highest range. Where it is the highest range
 * itself, the scoreboard does not keep it. SACK information is advisory, so a range that the
 * scoreboard does not keep makes the sender more careful and never wrong.
 */
#ifndef IDEMIP_TCP_SACK_RANGES
#define IDEMIP_TCP_SACK_RANGES 4u
#endif
EMBED_STATIC_ASSERT(IDEMIP_TCP_SACK_RANGES >= 1u && IDEMIP_TCP_SACK_RANGES <= 16u,
                    "IDEMIP_TCP_SACK_RANGES must be from 1 to 16");

/** @brief UDP bindings. */
#ifndef IDEMIP_UDP_PCBS
#define IDEMIP_UDP_PCBS 8u
#endif

/**
 * @brief UDP datagrams that one socket puts together from fragments at one time (RFC 9868 sec 11.4).
 *
 * This and the three sizes below are those of one borrow of src/udp/udp_reass.h, and each socket that takes fragments
 * has its own.
 *
 * RFC 9868 sec 25.4: "Implementations concerned with the potential for UDP fragmentation introducing a vulnerability
 * SHOULD implement limits on the number of pending fragments."
 */
#ifndef IDEMIP_UDP_REASS_DATAGRAMS
#define IDEMIP_UDP_REASS_DATAGRAMS 2u
#endif

/** @brief Fragments of one datagram, the MRDS segs of RFC 9868 sec 11.6. Its least value is 2. */
// RFC 9868 sec 11.6: "Endpoints supporting UDP Options MUST support a local MRDS segs value of at least 2."
#ifndef IDEMIP_UDP_REASS_FRAGS
#define IDEMIP_UDP_REASS_FRAGS 8u
#endif

/**
 * @brief Octets of one datagram with its UDP header and its options, the MRDS size of RFC 9868 sec 11.6.
 *
 * Its least value is 2926 for IPv4 and 2886 for IPv6.
 *
 * RFC 9868 sec 11.6: "Endpoints supporting UDP Options MUST support a local MRDS size of at least 2,926 bytes for IPv4
 * and 2,886 bytes for IPv6."
 */
#ifndef IDEMIP_UDP_REASS_BYTES
#define IDEMIP_UDP_REASS_BYTES 2926u
#endif

/** @brief Milliseconds that the fragments wait for the rest, no more than 2 minutes (RFC 9868 sec 11.4). */
// RFC 9868 sec 11.4: "The default UDP reassembly expiration timeout SHOULD be no more than 2 minutes."
#ifndef IDEMIP_UDP_REASS_MAXAGE_MS
#define IDEMIP_UDP_REASS_MAXAGE_MS 60000u
#endif

/**
 * @brief The groups of each UDP binding (RFC 9776 sec 3.1, RFC 9777 sec 4.1, RFC 4607 sec 4.2): 1 on, 0 off.
 *
 * src/udp/udp_group.h has a record for each binding, group and interface, and makes the record of the interface from
 * them. A datagram to a group then goes to each binding that takes it from its source, and to no other. With 0, or with
 * @c DispatchUdp::group at null, it goes to the one binding that matches best.
 */
#ifndef IDEMIP_ENABLE_UDP_GROUPS
#define IDEMIP_ENABLE_UDP_GROUPS 1
#endif
/** @brief The build has the groups of each UDP binding. */
#define IDEMIP_RUNS_UDP_GROUPS                                                                                         \
    (IDEMIP_ENABLE_UDP && (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6) && IDEMIP_ENABLE_UDP_GROUPS)

/** @brief The records of all the UDP bindings: one for each binding, group and interface. */
#ifndef IDEMIP_UDP_GROUP_RECORDS
#define IDEMIP_UDP_GROUP_RECORDS 8u
#endif
EMBED_STATIC_ASSERT(IDEMIP_UDP_GROUP_RECORDS >= 1u && IDEMIP_UDP_GROUP_RECORDS <= 254u,
                    "IDEMIP_UDP_GROUP_RECORDS must be 1 to 254: a row index is one octet, and 255 names none");

/**
 * @brief The octets of the source list of one record. An IPv4 source has 4 of them and an IPv6 one 16.
 *
 * RFC 9776 sec 2 has 64 sources as the least limit of a list, which is the default for IPv4.
 */
#ifndef IDEMIP_UDP_GROUP_SOURCE_BYTES
#define IDEMIP_UDP_GROUP_SOURCE_BYTES 256u
#endif
EMBED_STATIC_ASSERT(IDEMIP_UDP_GROUP_SOURCE_BYTES >= 16u && IDEMIP_UDP_GROUP_SOURCE_BYTES <= 1020u &&
                        (IDEMIP_UDP_GROUP_SOURCE_BYTES & (IDEMIP_ALIGN - 1u)) == 0u,
                    "IDEMIP_UDP_GROUP_SOURCE_BYTES must be 16 to 1020, and a multiple of IDEMIP_ALIGN");

/** @brief Raw IP protocol bindings (RFC 1122 sec 3.2). */
#ifndef IDEMIP_RAW_PCBS
#define IDEMIP_RAW_PCBS 2u
#endif

/**
 * @brief Octets of secret the RFC 6528 sec 3 ISN generator keys its PRF with.
 *
 * "ISN = M + F(localip, localport, remoteip, remoteport, secretkey)", and of the key: "Key lengths
 * of 128 bits should be adequate."
 */
#ifndef IDEMIP_TCP_ISN_SECRET_BYTES
#define IDEMIP_TCP_ISN_SECRET_BYTES 16u
#endif

/**
 * @brief Octets the RFC 6528 sec 3 connection-id block spans in the borrow.
 *
 * The PRF input is the concatenation of localip, localport, remoteip, remoteport and secretkey: 16,
 * 2, 16, 2 and IDEMIP_TCP_ISN_SECRET_BYTES octets, 52 in all, taken at a power of two so an index
 * into it is a shift.
 */
#ifndef IDEMIP_TCP_ISN_BLOCK_BYTES
#define IDEMIP_TCP_ISN_BLOCK_BYTES 64u
#endif

/**
 * @brief Octets the PRF's own working set spans in the borrow.
 *
 * RFC 6528 sec 3: "The PRF could be implemented as a cryptographic hash of the concatenation of the
 * connection-id and some secret data". Sized at what ProtoCore's SHA-256 golden takes,
 * PROTOCORE_SHA256_BORROW being 256.
 */
#ifndef IDEMIP_TCP_ISN_HASH_BYTES
#define IDEMIP_TCP_ISN_HASH_BYTES 256u
#endif

// ---------------------------------------------------------------------------
// Cryptography
// ---------------------------------------------------------------------------

/**
 * @brief The block compression of the hashes: 0 takes the software rounds, 1 takes an accelerator.
 *
 * With 1, the library has no software rounds, and the program defines the table of sha_engine.h.
 */
#ifndef IDEMIP_SHA_ENGINE
#define IDEMIP_SHA_ENGINE 0
#endif

/**
 * @brief The cipher of AES: 0 takes the software cipher, 1 takes an accelerator.
 *
 * With 1, the library has no software cipher, and the program defines the table of aes_engine.h.
 */
#ifndef IDEMIP_AES_ENGINE
#define IDEMIP_AES_ENGINE 0
#endif

/**
 * @brief FIPS 180-4 SHA-512, SHA-384, SHA-512/224 and SHA-512/256: 1 compiled in, 0 left out.
 *
 * No unit of the stack uses it. A program that uses the hash gives 1.
 */
#ifndef IDEMIP_ENABLE_SHA512
#define IDEMIP_ENABLE_SHA512 0
#endif

/** @brief RFC 1320 MD4, for the NT hash of NTLM: 1 compiled in, 0 left out. */
#ifndef IDEMIP_ENABLE_MD4
#define IDEMIP_ENABLE_MD4 0
#endif

/** @brief FIPS 202 SHA-3 and SHAKE: 1 compiled in, 0 left out. */
#ifndef IDEMIP_ENABLE_SHA3
#define IDEMIP_ENABLE_SHA3 0
#endif

/** @brief SP 800-38A counter mode over AES: 1 compiled in, 0 left out. */
#ifndef IDEMIP_ENABLE_AES_CTR
#define IDEMIP_ENABLE_AES_CTR 0
#endif

/** @brief SP 800-38D AES-GCM: 1 compiled in, 0 left out. */
#ifndef IDEMIP_ENABLE_AES_GCM
#define IDEMIP_ENABLE_AES_GCM 0
#endif

/** @brief SP 800-38C AES-CCM: 1 compiled in, 0 left out. */
#ifndef IDEMIP_ENABLE_AES_CCM
#define IDEMIP_ENABLE_AES_CCM 0
#endif

/** @brief RFC 8439 ChaCha20 and Poly1305, and the packet cipher of OpenSSH: 1 compiled in, 0 left out. */
#ifndef IDEMIP_ENABLE_CHACHA20_POLY1305
#define IDEMIP_ENABLE_CHACHA20_POLY1305 0
#endif

/** @brief RFC 5869 HKDF and the HKDF-Expand-Label of RFC 8446: 1 compiled in, 0 left out. */
#ifndef IDEMIP_ENABLE_HKDF
#define IDEMIP_ENABLE_HKDF 0
#endif

/** @brief SP 800-108 KDF in counter mode over HMAC-SHA-256: 1 compiled in, 0 left out. */
#ifndef IDEMIP_ENABLE_KDF_COUNTER
#define IDEMIP_ENABLE_KDF_COUNTER 0
#endif
/**
 * @brief The most blocks of one output of the KDF in counter mode, 32 octets each.
 *
 * SP 800-108 sec 4: "When using the counter mode, n shall not be larger than 2r-1". The counter has 32 bits, and each
 * block hashes the whole input again. So this limit bounds the time of a call. The default is the limit of HKDF, RFC
 * 5869 sec 2.3.
 */
#ifndef IDEMIP_KDF_COUNTER_BLOCKS_MAX
#define IDEMIP_KDF_COUNTER_BLOCKS_MAX 255u
#endif
EMBED_STATIC_ASSERT(IDEMIP_KDF_COUNTER_BLOCKS_MAX >= 1u && IDEMIP_KDF_COUNTER_BLOCKS_MAX <= 2047u,
                    "IDEMIP_KDF_COUNTER_BLOCKS_MAX must be 1 to 2047, so that the octets fit a word of 16 bits");

/** @brief SP 800-90B entropy source with its health tests: 1 compiled in, 0 left out. */
#ifndef IDEMIP_ENABLE_ENTROPY_SOURCE
#define IDEMIP_ENABLE_ENTROPY_SOURCE 0
#endif

/**
 * @brief SP 800-90B sec 3: the min-entropy of one sample of the noise source, in eighths of a bit, 1 to 64.
 *
 * A sample is one octet. The assessment of the noise source gives the number. The default is one bit for each octet.
 */
#ifndef IDEMIP_NOISE_MIN_ENTROPY
#define IDEMIP_NOISE_MIN_ENTROPY 8u
#endif

/** @brief SP 800-90A HMAC_DRBG with SHA-512: 1 compiled in, 0 left out. */
#ifndef IDEMIP_ENABLE_HMAC_DRBG
#define IDEMIP_ENABLE_HMAC_DRBG 0
#endif

/** @brief SP 800-90A sec 10.1 Table 2: the requests from one seed, 1 to 2^48. */
#ifndef IDEMIP_HMAC_DRBG_RESEED_INTERVAL
#define IDEMIP_HMAC_DRBG_RESEED_INTERVAL 4096u
#endif

/** @brief SP 800-90A sec 11.3.3: the seeds of a generator between two known-answer tests, 1 or more. */
#ifndef IDEMIP_HMAC_DRBG_TEST_INTERVAL
#define IDEMIP_HMAC_DRBG_TEST_INTERVAL 1024u
#endif

/** @brief Random octets from the key stream of ChaCha20: 1 compiled in, 0 left out. */
#ifndef IDEMIP_ENABLE_CHACHA20_RNG
#define IDEMIP_ENABLE_CHACHA20_RNG 0
#endif

/** @brief The octets that the ChaCha20 generator gives from one key of the platform. */
#ifndef IDEMIP_RNG_RESEED_BYTES
#define IDEMIP_RNG_RESEED_BYTES 1048576u
#endif

/** @brief RFC 7748 X25519: 1 compiled in, 0 left out. */
#ifndef IDEMIP_ENABLE_X25519
#define IDEMIP_ENABLE_X25519 0
#endif

/** @brief RFC 8032 Ed25519: 1 compiled in, 0 left out. */
#ifndef IDEMIP_ENABLE_ED25519
#define IDEMIP_ENABLE_ED25519 0
#endif

/**
 * @brief The product of two big numbers: 0 takes the software product, 1 takes an accelerator.
 *
 * With 1, the library has no software product, and the program defines the table of modn_engine.h.
 */
#ifndef IDEMIP_MODN_ENGINE
#define IDEMIP_MODN_ENGINE 0
#endif

/**
 * @brief The bits of a secret exponent that one step of a power takes: 1, 2 or 4.
 *
 * A larger value needs fewer products and a larger table. The table has (2^value + 1) numbers: 4352 octets for 4 and
 * 768 octets for 1, with a modulus of 2048 bits.
 */
#ifndef IDEMIP_MODN_WINDOW
#define IDEMIP_MODN_WINDOW 4u
#endif

/** @brief RFC 3526 Diffie-Hellman group 14: 1 compiled in, 0 left out. */
#ifndef IDEMIP_ENABLE_DH_GROUP14
#define IDEMIP_ENABLE_DH_GROUP14 0
#endif

/** @brief RFC 8017 RSA signatures: 1 compiled in, 0 left out. */
#ifndef IDEMIP_ENABLE_RSA
#define IDEMIP_ENABLE_RSA 0
#endif

/** @brief The most bits of an RSA modulus: a multiple of 64 from 2048 to 4096. The working sets have its size. */
#ifndef IDEMIP_RSA_BITS_MAX
#define IDEMIP_RSA_BITS_MAX 4096u
#endif

/** @brief FIPS 186-5 ECDSA on the curve P-256: 1 compiled in, 0 left out. */
#ifndef IDEMIP_ENABLE_ECDSA_P256
#define IDEMIP_ENABLE_ECDSA_P256 0
#endif

/** @brief RFC 5903 Diffie-Hellman on the curve P-256: 1 compiled in, 0 left out. */
#ifndef IDEMIP_ENABLE_ECDH_P256
#define IDEMIP_ENABLE_ECDH_P256 0
#endif

/** @brief FIPS 203 ML-KEM-768: 1 compiled in, 0 left out. */
#ifndef IDEMIP_ENABLE_ML_KEM
#define IDEMIP_ENABLE_ML_KEM 0
#endif

/** @brief FIPS 204 ML-DSA signatures: 1 compiled in, 0 left out. */
#ifndef IDEMIP_ENABLE_ML_DSA
#define IDEMIP_ENABLE_ML_DSA 0
#endif

/** @brief The proof of each twiddle constant of ML-KEM and ML-DSA at its use, against a fault: 1 compiled in, 0 left
 * out. src/crypto/pqc/twiddle.h has what it proves. */
#ifndef IDEMIP_ENABLE_TWIDDLE_CHECK
#define IDEMIP_ENABLE_TWIDDLE_CHECK 0
#endif

/** @brief FIPS 205 SLH-DSA signatures: 1 compiled in, 0 left out. */
#ifndef IDEMIP_ENABLE_SLH_DSA
#define IDEMIP_ENABLE_SLH_DSA 0
#endif

/** @brief RFC 8554 and RFC 9858 LMS and HSS verifier: 1 compiled in, 0 left out. */
#ifndef IDEMIP_ENABLE_LMS
#define IDEMIP_ENABLE_LMS 0
#endif

/** @brief sntrup761 of Streamlined NTRU Prime: 1 compiled in, 0 left out. */
#ifndef IDEMIP_ENABLE_SNTRUP761
#define IDEMIP_ENABLE_SNTRUP761 0
#endif

// ---------------------------------------------------------------------------
// Services
// ---------------------------------------------------------------------------

/** @brief Outstanding DNS queries (RFC 1035). */
#ifndef IDEMIP_DNS_QUERIES
#define IDEMIP_DNS_QUERIES 4u
#endif

/** @brief Cached DNS answers. */
#ifndef IDEMIP_DNS_ENTRIES
#define IDEMIP_DNS_ENTRIES 8u
#endif

/**
 * @brief Addresses held for each name: one row of these for each question and each cached answer.
 *
 * RFC 1123 sec 6.1.4.2 has a lookup give all the addresses of a name. DnsIo::more tells of a name with more than this.
 * A response of 2048 octets has 72 addresses of IPv6 at most.
 */
#ifndef IDEMIP_DNS_ADDRESSES
#define IDEMIP_DNS_ADDRESSES 16u
#endif
EMBED_STATIC_ASSERT(IDEMIP_DNS_ADDRESSES >= 1u && IDEMIP_DNS_ADDRESSES <= 254u,
                    "IDEMIP_DNS_ADDRESSES must be 1 to 254, because the count is one octet");

/** @brief DNS servers held, from DHCP or RFC 8106 RDNSS. */
#ifndef IDEMIP_DNS_SERVERS
#define IDEMIP_DNS_SERVERS 4u
#endif

/**
 * @brief Octets one held name spans, terminator included.
 *
 * RFC 1035 sec 2.3.4 size limits: "names 255 octets or less". The terminator makes 256.
 */
#ifndef IDEMIP_DNS_NAME_MAX
#define IDEMIP_DNS_NAME_MAX 256u
#endif

/** @brief Names held: one per outstanding query, one per cached answer. */
#define IDEMIP_DNS_NAMES (IDEMIP_DNS_QUERIES + IDEMIP_DNS_ENTRIES)

/**
 * @brief RFC 6891 EDNS(0) in the stub resolver: 1 on, 0 off.
 *
 * RFC 8504 sec 7 asks every stub resolver for "Extension Mechanisms for DNS (EDNS(0)) [RFC6891] to
 * allow for DNS packet sizes larger than 512 octets", so it is on.
 */
#ifndef IDEMIP_ENABLE_DNS_EDNS
#define IDEMIP_ENABLE_DNS_EDNS 1
#endif

/**
 * @brief The RFC 6891 sec 6.2.3 requestor's UDP payload size each question gives in its OPT record.
 *
 * sec 6.2.3: "The requestor SHOULD place a value in this field that it can actually receive." So it is
 * at most the UDP payload that the receive buffer and reassembly hold. 1232 octets, the IPv6 minimum
 * link MTU of 1280 less the IPv6 and UDP headers, causes no fragmentation.
 */
#ifndef IDEMIP_DNS_EDNS_UDP_SIZE
#define IDEMIP_DNS_EDNS_UDP_SIZE 1232u
#endif

/**
 * @brief Milliseconds that a question which has its end waits for the lookup of its caller.
 *
 * Behind them a new question can take its slot. So a caller that gives up holds no slot of IDEMIP_DNS_QUERIES.
 */
#ifndef IDEMIP_DNS_UNREAD_MS
#define IDEMIP_DNS_UNREAD_MS 30000u
#endif

/**
 * @brief The PTR question of the stub resolver, which gives the host name of an address: 1 on, 0 off.
 *
 * RFC 8504 sec 7 asks the stub resolver of each node for "reverse addressing in ip6.arpa using PTR records
 * [RFC3596]", and RFC 1035 sec 3.5 has the same for an IPv4 address. With 0, the resolver asks for addresses alone.
 */
#ifndef IDEMIP_ENABLE_DNS_PTR
#define IDEMIP_ENABLE_DNS_PTR 1
#endif

/** @brief PTR questions at one time. Each has IDEMIP_DNS_NAME_MAX octets for the name in its answer. */
#ifndef IDEMIP_DNS_PTRS
#define IDEMIP_DNS_PTRS 1u
#endif

/** @brief Milliseconds between two retry sweeps. */
#ifndef IDEMIP_DNS_TMR_INTERVAL_MS
#define IDEMIP_DNS_TMR_INTERVAL_MS 1000u
#endif

/** @brief The request retransmission tick (RFC 2131 sec 4.1). */
#ifndef IDEMIP_DHCP4_FINE_TIMER_MS
#define IDEMIP_DHCP4_FINE_TIMER_MS 500u
#endif

/** @brief The T1 and T2 lease tick (RFC 2131 sec 4.4.5). */
#ifndef IDEMIP_DHCP4_COARSE_TIMER_MS
#define IDEMIP_DHCP4_COARSE_TIMER_MS 60000u
#endif

/** @brief The retransmission tick (RFC 9915 sec 15). */
#ifndef IDEMIP_DHCP6_TIMER_MS
#define IDEMIP_DHCP6_TIMER_MS 500u
#endif

/**
 * @brief The rate limit of the messages of a DHCPv6 client (RFC 9915 sec 14.1).
 *
 * "A DHCPv6 client MUST limit the rate of DHCP messages it transmits or retransmits." The section
 * recommends a token bucket: "A transmission rate limit SHOULD be configurable. A possible default could be
 * 20 messages in 20 seconds." The first value is the messages of a full bucket, and the second one is the
 * milliseconds that give one message back. One client serves one interface, and the section has "the limit
 * MUST be enforced on a per-interface basis".
 */
#ifndef IDEMIP_DHCP6_RATE_BUCKET
#define IDEMIP_DHCP6_RATE_BUCKET 20u
#endif
#ifndef IDEMIP_DHCP6_RATE_TOKEN_MS
#define IDEMIP_DHCP6_RATE_TOKEN_MS 1000u
#endif
EMBED_STATIC_ASSERT(IDEMIP_DHCP6_RATE_BUCKET >= 1u && IDEMIP_DHCP6_RATE_BUCKET <= 1000u,
                    "IDEMIP_DHCP6_RATE_BUCKET is outside 1 to 1000");
EMBED_STATIC_ASSERT(IDEMIP_DHCP6_RATE_TOKEN_MS >= 1u && IDEMIP_DHCP6_RATE_TOKEN_MS <= 1000000u,
                    "IDEMIP_DHCP6_RATE_TOKEN_MS is outside 1 to 1000000");

/**
 * @brief Octets one held DUID spans (RFC 9915 sec 11.1).
 *
 * "The length of the DUID (not including the type code) is at least 1 octet and at most 128
 * octets", so 130 with the 2-octet type code. A client holds the server's, which arrives opaque.
 */
#ifndef IDEMIP_DHCP6_DUID_MAX
#define IDEMIP_DHCP6_DUID_MAX 130u
#endif

/**
 * @brief RFC 4361 node-specific client identifiers for DHCPv4: 1 on, 0 off.
 *
 * RFC 4361 sec 6.1: "DHCPv4 clients MUST send a 'client identifier' option containing an Identity
 * Association Unique Identifier, as defined in section 10 of RFC 3315, and a DHCP Unique Identifier,
 * as defined in section 9 of RFC 3315." RFC 6842 sec 3 then has the client "compare that client
 * identifier to the one it is configured to send", so it is on. With 0, the client sends none, and
 * a reply that carries one does not match.
 */
#ifndef IDEMIP_ENABLE_DHCP4_CLIENT_ID
#define IDEMIP_ENABLE_DHCP4_CLIENT_ID 1
#endif

/**
 * @brief RFC 8925 IPv6-Only Preferred option for DHCPv4: 1 on, 0 off.
 *
 * RFC 8925 sec 3.2: "DHCPv4 clients running on IPv6-only-capable hosts SHOULD include the IPv6-Only
 * Preferred option code in the Parameter Request List in DHCPDISCOVER and DHCPREQUEST messages for
 * interfaces so enabled". The interface states its capability in IdemIpDhcp4Cfg::v6only. With 0, the
 * client asks for no option 108 and ignores one, and bind refuses a configuration that sets v6only.
 */
#ifndef IDEMIP_ENABLE_DHCP4_V6ONLY
#define IDEMIP_ENABLE_DHCP4_V6ONLY 1
#endif

/**
 * @brief RFC 4039 Rapid Commit option for DHCPv4: 1 on, 0 off.
 *
 * RFC 4039 sec 3: "A client and server only use this option when configured to do so." The interface
 * asks for the two-message exchange in IdemIpDhcp4Cfg::rapid_commit. With 0, the client sends no
 * option 80 and ignores one, and bind refuses a configuration that sets rapid_commit.
 */
#ifndef IDEMIP_ENABLE_DHCP4_RAPID_COMMIT
#define IDEMIP_ENABLE_DHCP4_RAPID_COMMIT 1
#endif

/**
 * @brief RFC 4702 Client FQDN option for DHCPv4: 1 on, 0 off.
 *
 * RFC 4702 sec 2: "Clients MAY send the Client FQDN option, setting appropriate Flags values, in both
 * their DHCPDISCOVER and DHCPREQUEST messages." The interface asks for it in
 * IdemIpDhcp4Cfg::fqdn_update. With 0, the client sends no option 81 and ignores one, and bind refuses
 * a configuration that sets fqdn_update.
 */
#ifndef IDEMIP_ENABLE_DHCP4_FQDN
#define IDEMIP_ENABLE_DHCP4_FQDN 1
#endif

/**
 * @brief RFC 2132 sec 9.13 vendor class identifier of the DHCPv4 client: 1 on, 0 off.
 *
 * RFC 2132 sec 9.13: "This option is used by DHCP clients to optionally identify the vendor type and
 * configuration of a DHCP client." The interface gives the identifier in IdemIpDhcp4Cfg::vendor_class. With 0,
 * the client sends no option 60, and bind refuses a configuration that has an identifier.
 */
#ifndef IDEMIP_ENABLE_DHCP4_VENDOR_CLASS
#define IDEMIP_ENABLE_DHCP4_VENDOR_CLASS 1
#endif

/**
 * @brief The DHCPINFORM of a static address (RFC 2131 sec 3.4): 1 on, 0 off.
 *
 * With 1, Ip4Config.inform asks a server for the name servers and the routes of the network of a static address. With
 * 0, Ip4Config has no such entry.
 */
#ifndef IDEMIP_ENABLE_DHCP4_INFORM
#define IDEMIP_ENABLE_DHCP4_INFORM 1
#endif

/**
 * @brief RFC 3203 DHCPFORCERENEW with the RFC 6704 authentication: 1 on, 0 off.
 *
 * RFC 6704 sec 3: "The Forcerenew message MUST be authenticated using either [RFC3118] or the proposed
 * Forcerenew Nonce Authentication protocol." This client uses the second, whose key comes in the
 * DHCPACK. The interface asks for it in IdemIpDhcp4Cfg::forcerenew. With 0, the client sends no option
 * 145 and discards each DHCPFORCERENEW, and bind refuses a configuration that sets forcerenew.
 */
#ifndef IDEMIP_ENABLE_DHCP4_FORCERENEW
#define IDEMIP_ENABLE_DHCP4_FORCERENEW 1
#endif

/**
 * @brief RFC 7844 anonymity profiles for the DHCPv4 and DHCPv6 clients: 1 on, 0 off.
 *
 * RFC 7844 sec 5: "Implementers SHOULD provide a way for clients to control when the anonymity profiles are used and
 * when standard behavior is preferred." The interface asks for the profile in IdemIpDhcp4Cfg::anonymous and in
 * IdemIpDhcp6Cfg::anonymous. With 0, bind refuses a configuration that sets one.
 *
 * RFC 8504 sec 6.5: "DHCPv6 client anonymity profiles SHOULD be supported as described in [RFC7844] to minimize the
 * disclosure of identifying information."
 */
#ifndef IDEMIP_ENABLE_DHCP_ANONYMITY
#define IDEMIP_ENABLE_DHCP_ANONYMITY 1
#endif

/**
 * @brief RFC 9915 prefix delegation: 1 on, 0 off.
 *
 * RFC 9915 sec 18.2.1: the client uses "IA_PD options (see Section 21.21) to request prefix delegation."
 * The interface asks for it in IdemIpDhcp6Cfg::prefix_delegation. With 0, the client sends no IA_PD
 * option and ignores one, and bind refuses a configuration that sets prefix_delegation.
 */
#ifndef IDEMIP_ENABLE_DHCP6_PD
#define IDEMIP_ENABLE_DHCP6_PD 1
#endif

/**
 * @brief The Reconfigure message of RFC 9915 sec 18.2.11 with the authentication of sec 20.4: 1 on, 0 off.
 *
 * RFC 7084 sec 4.2 WAA-4 has a router support it. The interface asks for it in IdemIpDhcp6Cfg::reconfigure. With 0, the
 * client discards each Reconfigure, and bind refuses a configuration that sets it.
 */
#ifndef IDEMIP_ENABLE_DHCP6_RECONFIGURE
#define IDEMIP_ENABLE_DHCP6_RECONFIGURE 1
#endif

/**
 * @brief RFC 6603 Prefix Exclude option: 1 on, 0 off.
 *
 * RFC 6603 sec 4.1: the option "is used to exclude exactly one prefix from a delegated prefix." A client
 * that asks for a prefix then also asks for this option, and Dhcp6Prefix::excluded gives the result. With 0,
 * or with IDEMIP_ENABLE_DHCP6_PD at 0, the client does not ask for the option and ignores one.
 */
#ifndef IDEMIP_ENABLE_DHCP6_PD_EXCLUDE
#define IDEMIP_ENABLE_DHCP6_PD_EXCLUDE 1
#endif

/**
 * @brief The DNS Search List of an interface, RFC 8106 sec 6.1: 1 on, 0 off.
 *
 * src/nd/dnssl.h keeps the names that the routers of the link give, and the application puts one behind a short name.
 * With 0, or with IDEMIP_ENABLE_IPV6 at 0, the build has no dnssl, and a host passes over the option.
 */
#ifndef IDEMIP_ENABLE_DNSSL
#define IDEMIP_ENABLE_DNSSL 1
#endif

/**
 * @brief The NAT64 prefixes of an interface: 1 on, 0 off.
 *
 * RFC 8781 puts a prefix in a Router Advertisement, and RFC 7050 finds one with a DNS query. A host with no
 * IPv4 address then reaches an IPv4 address through the IPv6 address that src/nd/nat64.h makes of it. With 0,
 * or with IDEMIP_ENABLE_IPV6 at 0, the build has no nat64.
 */
#ifndef IDEMIP_ENABLE_NAT64
#define IDEMIP_ENABLE_NAT64 1
#endif

/**
 * @brief The DNS query for the NAT64 prefixes that a host sends by itself (RFC 7050): 1 on, 0 off.
 *
 * RFC 7050 sec 6: "A node SHOULD implement a configuration knob for disabling the Pref64::/n discovery feature." With
 * 0, or without the resolver, a host has the prefixes of its routers alone.
 */
#ifndef IDEMIP_ENABLE_NAT64_DNS
#define IDEMIP_ENABLE_NAT64_DNS 1
#endif

/**
 * @brief The seconds until the next query, after an answer with no NAT64 prefix.
 *
 * RFC 7050 sec 3: "In the case of a negative response (NXDOMAIN, NODATA), the node MUST obey the Time to Live (TTL)
 * [RFC1035] of the response before resending the AAAA resource record query." The resolver does not read the SOA record
 * that has this time. RFC 2308 sec 5 has one to three hours as a good value and more than one day as a bad one, so one
 * day covers it. A new link has its query at once.
 */
#ifndef IDEMIP_NAT64_RETRY_S
#define IDEMIP_NAT64_RETRY_S 86400u
#endif
EMBED_STATIC_ASSERT(IDEMIP_NAT64_RETRY_S >= 3600u && IDEMIP_NAT64_RETRY_S <= 604800u,
                    "IDEMIP_NAT64_RETRY_S must be one hour to one week");

/**
 * @brief Temporary addresses on or off for one prefix (RFC 8981 sec 3.7): 1 on, 0 off.
 *
 * @c NdpBindArgs::temporary_rules has the prefixes. With 0, @c NdpFlags::temporary is the setting of each prefix.
 */
#ifndef IDEMIP_ENABLE_ND6_TEMPORARY_RULES
#define IDEMIP_ENABLE_ND6_TEMPORARY_RULES 1
#endif

/**
 * @brief Neighbor Discovery and address configuration that run by themselves (RFC 4861, RFC 4862): 1 on, 0 off.
 *
 * src/nd/ndp.h runs nd6, dad, slaac, iid, rdnss and nat64 of one interface. Dispatch gives it each message, and the
 * tick gives it the clock. With 0, or with IDEMIP_ENABLE_IPV6 or IDEMIP_ENABLE_IP_OUTPUT at 0, the build has no ndp,
 * and the caller runs those units.
 */
#ifndef IDEMIP_ENABLE_NDP
#define IDEMIP_ENABLE_NDP 1
#endif

/**
 * @brief The addresses of an IPv4 interface that run by themselves (RFC 5227, RFC 2131, RFC 3927): 1 on, 0 off.
 *
 * src/netif/ip4_config.h runs acd, dhcp4, autoip and irdp_host of one interface. Dispatch gives it each ARP packet and
 * each DHCP message, and the tick gives it the clock. With 0, or with IDEMIP_ENABLE_IPV4 or IDEMIP_ENABLE_IP_OUTPUT at
 * 0, the build has no ip4_config, and the caller runs those units.
 */
#ifndef IDEMIP_ENABLE_IP4_CONFIG
#define IDEMIP_ENABLE_IP4_CONFIG 1
#endif

/**
 * @brief The DHCPv6 client of an interface that runs by itself (RFC 9915): 1 on, 0 off.
 *
 * src/netif/ip6_config.h runs dhcp6 of one interface by the flags of the routers. Dispatch gives it each DHCPv6
 * message, and the tick gives it the clock. With 0, or with IDEMIP_ENABLE_IPV6, IDEMIP_ENABLE_UDP,
 * IDEMIP_ENABLE_IP_OUTPUT or IDEMIP_ENABLE_NDP at 0, the build has no ip6_config, and the caller runs that unit.
 */
#ifndef IDEMIP_ENABLE_IP6_CONFIG
#define IDEMIP_ENABLE_IP6_CONFIG 1
#endif
/** @brief The build has ip6_config. */
#define IDEMIP_RUNS_IP6_CONFIG                                                                                         \
    (IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_NDP &&                        \
     IDEMIP_ENABLE_IP6_CONFIG)

/**
 * @brief The subnets of the prefixes that a server delegated (RFC 7084 sec 4.3, RFC 9096): 1 on, 0 off.
 *
 * src/netif/ip6_subnets.h gives each interface of a router its prefix of 64 bits out of each delegated prefix, with an
 * address there and with the options of its Router Advertisements. With 0, or with IDEMIP_ENABLE_DHCP6_PD or
 * IDEMIP_ENABLE_ND6_ROUTER at 0, or in a build with no ip6_config, the build has none, and the caller subnets them.
 */
#ifndef IDEMIP_ENABLE_IP6_SUBNETS
#define IDEMIP_ENABLE_IP6_SUBNETS 1
#endif

/**
 * @brief The unique local prefix that a router makes for itself (RFC 4193 sec 3.2, RFC 7084 sec 4.3 ULA-1): 1 on, 0
 * off.
 *
 * With 0, @c Ip6Subnets.generate reports ERR. A prefix that the caller has goes to @c Ip6Subnets.learn in each build.
 */
#ifndef IDEMIP_ENABLE_IP6_LOCAL_PREFIX
#define IDEMIP_ENABLE_IP6_LOCAL_PREFIX 1
#endif
/** @brief The build has ip6_subnets. */
#define IDEMIP_RUNS_IP6_SUBNETS                                                                                        \
    (IDEMIP_RUNS_IP6_CONFIG && IDEMIP_ENABLE_DHCP6_PD && IDEMIP_ENABLE_ND6_ROUTER && IDEMIP_ENABLE_IP6_SUBNETS)

/**
 * @brief The prefixes that ip6_subnets has, those whose time is over among them.
 *
 * An old prefix keeps its place until a new one needs it, so that a packet from one of its addresses still gets the
 * error of RFC 7084 sec 4.3 L-14.
 */
#ifndef IDEMIP_IP6_SUBNETS_PREFIXES
#define IDEMIP_IP6_SUBNETS_PREFIXES 4u
#endif

/** @brief The time to the next try after a table of the interface had no room for a subnet, in milliseconds. */
#ifndef IDEMIP_IP6_SUBNETS_RETRY_MS
#define IDEMIP_IP6_SUBNETS_RETRY_MS 10000u
#endif

/**
 * @brief The sender of user datagrams (RFC 768, RFC 3828, RFC 9868): 1 on, 0 off.
 *
 * src/udp/udp_out.h gives a datagram of a binding its header, its checksum, its options and its UDP fragments, and
 * hands it to the send path. With 0, or with IDEMIP_ENABLE_UDP or IDEMIP_ENABLE_IP_OUTPUT at 0, the caller builds each
 * datagram.
 */
#ifndef IDEMIP_ENABLE_UDP_OUTPUT
#define IDEMIP_ENABLE_UDP_OUTPUT 1
#endif
/** @brief The build has the sender of user datagrams. */
#define IDEMIP_RUNS_UDP_OUTPUT                                                                                         \
    (IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_IP_OUTPUT && (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6) &&                     \
     IDEMIP_ENABLE_UDP_OUTPUT)

/**
 * @brief The most octets of the IP payload of one UDP fragment that src/udp/udp_out.h makes (RFC 9868 sec 11.4).
 *
 * The default is an IPv4 packet of 1500 octets. A path that takes more gets fragments of this size.
 */
#ifndef IDEMIP_UDP_OUT_FRAME_BYTES
#define IDEMIP_UDP_OUT_FRAME_BYTES 1480u
#endif
// The UDP header, the OCS, a terminal FRAG option, each other option of a fragment, and data.
EMBED_STATIC_ASSERT(IDEMIP_UDP_OUT_FRAME_BYTES >= 128u && IDEMIP_UDP_OUT_FRAME_BYTES <= 65515u,
                    "IDEMIP_UDP_OUT_FRAME_BYTES must be 128 to 65515, the most that an IPv4 packet carries");

/**
 * @brief The stub resolver that runs by itself (RFC 1035, RFC 5452, RFC 8106): 1 on, 0 off.
 *
 * src/dns/resolver.h runs the questions of dns.h with the servers of DHCP and of the routers. Dispatch gives it each
 * answer, and the tick gives it the clock. With 0, or with IDEMIP_ENABLE_UDP or IDEMIP_ENABLE_IP_OUTPUT at 0, the build
 * has no resolver, and the caller runs dns.
 */
#ifndef IDEMIP_ENABLE_RESOLVER
#define IDEMIP_ENABLE_RESOLVER 1
#endif
/** @brief The build has the resolver. */
#define IDEMIP_RUNS_RESOLVER                                                                                           \
    (IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_IP_OUTPUT && (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6) &&                     \
     IDEMIP_ENABLE_RESOLVER)
/** @brief The build has the query for the NAT64 prefixes. */
#define IDEMIP_RUNS_NAT64_DNS                                                                                          \
    (IDEMIP_RUNS_RESOLVER && IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_NDP && IDEMIP_ENABLE_NAT64 && IDEMIP_ENABLE_NAT64_DNS)

/**
 * @brief The servers that the resolver knows, from each source and each interface.
 *
 * RFC 8106 sec 5.3.1: "the ability to store a total of at least three RDNSS addresses (or DNSSL domain names) from the
 * multiple sources is RECOMMENDED." The first IDEMIP_DNS_SERVERS of them have the questions.
 */
#ifndef IDEMIP_RESOLVER_SERVERS
#define IDEMIP_RESOLVER_SERVERS 8u
#endif
/** @brief The servers that one source on one interface can have there. More of them have no place. */
#ifndef IDEMIP_RESOLVER_SERVERS_EACH
#define IDEMIP_RESOLVER_SERVERS_EACH 3u
#endif
/**
 * @brief The octets of the stream that the resolver holds from a name server over TCP. It is the receive window too.
 *
 * RFC 7766 sec 5 has a stub resolver use TCP, where an answer can be longer than a datagram. A message and its length
 * of 2 octets must fit here, and a longer one ends the connection.
 */
#ifndef IDEMIP_RESOLVER_STREAM_BYTES
#define IDEMIP_RESOLVER_STREAM_BYTES 2048u
#endif
/**
 * @brief The time after which a connection to a name server with no news ends, in milliseconds.
 *
 * RFC 7766 sec 6.2.3 has the client keep the idle time of a session short. A try has 32 seconds at most, so a
 * connection with no octet for this time has no question that waits.
 */
#ifndef IDEMIP_RESOLVER_TCP_MS
#define IDEMIP_RESOLVER_TCP_MS 40000u
#endif
EMBED_STATIC_ASSERT(
    IDEMIP_RESOLVER_STREAM_BYTES >= 514u && IDEMIP_RESOLVER_STREAM_BYTES <= 65535u && IDEMIP_RESOLVER_TCP_MS >= 1000u &&
        IDEMIP_RESOLVER_TCP_MS < 0x80000000u,
    "IDEMIP_RESOLVER_STREAM_BYTES must hold a message of 512 octets, and IDEMIP_RESOLVER_TCP_MS must be "
    "a second to half of the clock");
EMBED_STATIC_ASSERT(IDEMIP_RESOLVER_SERVERS_EACH >= 1u && IDEMIP_RESOLVER_SERVERS_EACH <= IDEMIP_RESOLVER_SERVERS &&
                        IDEMIP_RESOLVER_SERVERS <= 64u,
                    "IDEMIP_RESOLVER_SERVERS must be 1 to 64, and it must hold the servers of one source");

/**
 * @brief The least time between two exchanges that a change of the prefixes of the link starts, in milliseconds.
 *
 * RFC 9915 sec 18.2.12: "a client MUST rate-limit such initiation attempts to avoid flooding a server with requests
 * when there are link issues (for example, only doing one of these at most every 30 seconds)."
 */
#ifndef IDEMIP_IP6_CONFIG_REFRESH_MS
#define IDEMIP_IP6_CONFIG_REFRESH_MS 30000u
#endif
EMBED_STATIC_ASSERT(IDEMIP_IP6_CONFIG_REFRESH_MS < 0x80000000u,
                    "IDEMIP_IP6_CONFIG_REFRESH_MS must be less than half of the millisecond clock");

/**
 * @brief The time that an interface waits for an address of DHCP before it takes a link-local one, in milliseconds.
 *
 * RFC 3927 sec 2.11 has the two at the same time, and no time between them. The default covers a start of 10 seconds
 * at most (RFC 2131 sec 4.4.1), and the messages of the first retransmissions.
 */
#ifndef IDEMIP_IP4_CONFIG_LOCAL_WAIT_MS
#define IDEMIP_IP4_CONFIG_LOCAL_WAIT_MS 32000u
#endif

/**
 * @brief The time that a link-local address stays after the interface has a routable one, in milliseconds.
 *
 * RFC 3927 sec 1.9: "The host SHOULD continue to use the IPv4 Link-Local address for communications already underway".
 * The default is two times the Maximum Segment Lifetime of RFC 9293 sec 3.4.2, which ends each connection that closes.
 */
#ifndef IDEMIP_IP4_CONFIG_LOCAL_KEEP_MS
#define IDEMIP_IP4_CONFIG_LOCAL_KEEP_MS 240000u
#endif
EMBED_STATIC_ASSERT(IDEMIP_IP4_CONFIG_LOCAL_WAIT_MS < 0x80000000u && IDEMIP_IP4_CONFIG_LOCAL_KEEP_MS < 0x80000000u,
                    "a time of ip4_config must be less than half of the millisecond clock");

/**
 * @brief The forwarding path of a router (RFC 1812 sec 5.2.1, RFC 8200 sec 3): 1 on, 0 off.
 *
 * src/core/forward.h routes each datagram for another host, and gives it to the send path. A node with no such unit
 * bound to dispatch forwards nothing, as RFC 1122 sec 3.3.4.2 has it for a host. With 0, or with
 * IDEMIP_ENABLE_IP_OUTPUT at 0, the build has no such unit, and each node is a host.
 */
#ifndef IDEMIP_ENABLE_FORWARD
#define IDEMIP_ENABLE_FORWARD 1
#endif

/** @brief The multicast router part of IGMP and MLD (RFC 9776 sec 6, RFC 9777 sec 7). */
#ifndef IDEMIP_ENABLE_QUERIER
#define IDEMIP_ENABLE_QUERIER 1
#endif
// The queries go by the send path, and the unit of forward.h sends the datagrams of a group.
#define IDEMIP_RUNS_QUERIER                                                                                            \
    (IDEMIP_ENABLE_QUERIER && IDEMIP_ENABLE_FORWARD && IDEMIP_ENABLE_IP_OUTPUT &&                                      \
     (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6))

/**
 * @brief The P flag of a Prefix Information Option, "DHCPv6-PD Preferred" (RFC 9762): 1 on, 0 off.
 *
 * src/nd/pd_preferred.h keeps the prefixes that have it, @c SlaacPrefixArgs::pd_preferred has SLAAC pass over one, a
 * router sets it with @c RaItemArgs::pd_preferred, and @c Dhcp6.hold ends the requests when the last one goes.
 *
 * With 0, or with IDEMIP_ENABLE_IPV6 at 0, the build has no pd_preferred. SLAAC then ignores the flag, no router sets
 * it, and @c Dhcp6.hold reports ERR.
 */
#ifndef IDEMIP_ENABLE_PD_PREFERRED
#define IDEMIP_ENABLE_PD_PREFERRED 1
#endif

/**
 * @brief The Router Advertisements of a router: 1 on, 0 off.
 *
 * RFC 4861 sec 6.2 has a router send them, and src/nd/ra.h does. An interface sends none until the caller
 * starts it. With 0, or with IDEMIP_ENABLE_IPV6 at 0, the build has no ra.
 */
#ifndef IDEMIP_ENABLE_ND6_ROUTER
#define IDEMIP_ENABLE_ND6_ROUTER 1
#endif

/**
 * @brief RFC 9937 Proportional Rate Reduction: 1 on, 0 off.
 *
 * RFC 9937 sec 5 states PRR as a modification to the RFC 6675 recovery, and "It is most accurate with
 * SACK [RFC2018]". PRR sets cwnd on each ACK of an RFC 6675 recovery, and cwnd goes to ssthresh at its
 * end. A connection without SACK keeps RFC 6582. With 0, cwnd is ssthresh through the whole recovery,
 * as RFC 6675 step (4.2) sets it.
 */
#ifndef IDEMIP_ENABLE_TCP_PRR
#define IDEMIP_ENABLE_TCP_PRR 1
#endif

/**
 * @brief The RFC 6864 Identification source of src/ip/ip4_ident.h: 1 on, 0 off.
 *
 * RFC 6864 sec 4.3: "Sources emitting non-atomic datagrams MUST NOT repeat IPv4 ID values within one
 * MDL for a given source address/destination address/protocol tuple." With 0, the module is absent,
 * and the caller gives each non-atomic datagram its Identification by that rule.
 */
#ifndef IDEMIP_ENABLE_IP4_IDENT
#define IDEMIP_ENABLE_IP4_IDENT 1
#endif

/**
 * @brief The IPv4 Identification under the keyed permutation of src/permute.h: 1 on, 0 off.
 *
 * RFC 9416 sec 4 names as a flaw "employing trivial algorithms (e.g., global counters) that result in predictable
 * identifiers", and RFC 6274 sec 3.5.2.2 lets the field "be set according to a pseudo-random number generator". A
 * node that sees the value of a counter can count the datagrams that the host sends to others, and can forge a
 * fragment of one. With 1, ip4_ident needs a key. With 0, it gives the plain counter, and each take costs no hash.
 */
#ifndef IDEMIP_ENABLE_IP4_IDENT_PERMUTE
#define IDEMIP_ENABLE_IP4_IDENT_PERMUTE 1
#endif

/**
 * @brief The maximum datagram lifetime of RFC 6864, in milliseconds.
 *
 * RFC 6864 sec 1: the MDL "is typically interpreted as two minutes". A value of the Identification
 * comes back no earlier than this after it went.
 */
#ifndef IDEMIP_IP4_IDENT_MDL_MS
#define IDEMIP_IP4_IDENT_MDL_MS 120000u
#endif

/**
 * @brief The 16-bit Identification space is 1 << IDEMIP_IP4_IDENT_BLOCK_SHIFT blocks, 1 to 5.
 *
 * The context keeps the millisecond of the last value of each block, four octets a block. A larger
 * shift lets a value come back closer to one MDL after it went.
 */
#ifndef IDEMIP_IP4_IDENT_BLOCK_SHIFT
#define IDEMIP_IP4_IDENT_BLOCK_SHIFT 4u
#endif

/**
 * @brief The RFC 7739 Identification source of src/ip/ip6_ident.h: 1 on, 0 off.
 *
 * RFC 8504 sec 5.1: "nodes SHOULD avoid using predictable Fragment Identification values in Fragment headers, as
 * discussed in [RFC7739]." With 0, or with IDEMIP_ENABLE_IPV6 at 0, the module is absent, and the caller gives
 * each packet that it fragments an Identification by that rule.
 */
#ifndef IDEMIP_ENABLE_IP6_IDENT
#define IDEMIP_ENABLE_IP6_IDENT 1
#endif

/**
 * @brief The RFC 4884 length attribute on a received ICMP error message: 1 on, 0 off.
 *
 * With 1, src/icmp/icmp_ext.h splits each ICMPv4 Destination Unreachable, Time Exceeded and Parameter
 * Problem, and each ICMPv6 Destination Unreachable and Time Exceeded, into its "original datagram"
 * field and its ICMP Extension Structure. With 0, the module is absent, the field runs to the end of
 * the message, and the structure is never reported.
 */
#ifndef IDEMIP_ENABLE_ICMP_MULTIPART
#define IDEMIP_ENABLE_ICMP_MULTIPART 1
#endif

/**
 * @brief The RFC 6936 sec 4 zero UDP checksum mode of a binding: 1 on, 0 off.
 *
 * With 1, src/udp/udp_pcb.h lets a binding enable a zero Checksum for transmission, and an IPv6
 * binding enable it for reception. Every binding opens with both off, so RFC 6935 sec 5's default
 * mode holds until the application asks. With 0, set_opts refuses either, and an IPv6 datagram with
 * a zero Checksum is always discarded.
 */
#ifndef IDEMIP_ENABLE_UDP_ZERO_CKSUM
#define IDEMIP_ENABLE_UDP_ZERO_CKSUM 1
#endif

/**
 * @brief The RFC 9293 sec 3.7.1 effective send MSS entry of tcp_out: 1 on, 0 off.
 *
 * With 1, TcpOut.mss gives Eff.snd.MSS for a segment with its TCP and IP options, and the MSS Option
 * value RFC 6691 sec 2 gives from the fixed headers. With 0, the entry reports ERR, and the caller
 * computes both itself.
 */
#ifndef IDEMIP_ENABLE_TCP_EFF_MSS
#define IDEMIP_ENABLE_TCP_EFF_MSS 1
#endif

/**
 * @brief RFC 8985 RACK-TLP loss detection on a connection with SACK: 1 on, 0 off.
 *
 * RFC 8985 sec 1 says RACK-TLP "is RECOMMENDED as an alternative to" the duplicate acknowledgment
 * counting of RFC 5681 and RFC 6675, and sec 9.2 says "the algorithm [RFC6675] MUST NOT be used with
 * RACK-TLP". With 1, each SACK connection records the transmission time of each data segment, finds
 * losses by time, and sends a loss probe before the RTO. Its recovery retransmits what RACK marked
 * lost. tcp_in also reports the RFC 2883 D-SACK block that RACK adapts its reordering window to. With
 * 0, the entries of RACK-TLP report ERR, and a SACK connection keeps RFC 6675.
 */
#ifndef IDEMIP_ENABLE_TCP_RACK
#define IDEMIP_ENABLE_TCP_RACK 1
#endif

/**
 * @brief The data segments that RACK-TLP tracks on one connection, 2 to 255.
 *
 * RFC 8985 sec 4 has the sender keep the time of the last transmission of each data segment, finer than a quarter of
 * the smallest round trip. The program gives it in TcpOutRackArgs::now_ticks, from the clock that embed_clock.h
 * selects. Each segment takes fourteen octets of the TCB. A connection with every slot in use sends no new data until
 * an acknowledgment frees one.
 */
#ifndef IDEMIP_TCP_RACK_SEGS
#define IDEMIP_TCP_RACK_SEGS 16u
#endif
EMBED_STATIC_ASSERT(IDEMIP_TCP_RACK_SEGS >= 2u && IDEMIP_TCP_RACK_SEGS <= 255u,
                    "IDEMIP_TCP_RACK_SEGS must be 2..255, an index one octet holds");

/**
 * @brief The window of the RACK.min_RTT filter, in milliseconds.
 *
 * RFC 8985 sec 6.2 step 1: "The sender SHOULD track a windowed min-filtered estimate of recent RTT
 * measurements that can adapt when migrating to significantly longer paths". A minimum older than
 * this gives way to the next sample.
 */
#ifndef IDEMIP_TCP_RACK_MIN_RTT_WIN_MS
#define IDEMIP_TCP_RACK_MIN_RTT_WIN_MS 300000u
#endif

/**
 * @brief TLP.max_ack_delay, in milliseconds.
 *
 * RFC 8985 sec 7.2: "when the FlightSize is one segment, the sender MAY inflate the PTO by
 * TLP.max_ack_delay to accommodate a potentially delayed acknowledgment", and "The actual value of
 * TLP.max_ack_delay is implementation specific." RFC 9293 sec 3.8.6.3 MUST-40 keeps a delayed
 * acknowledgment below 500 milliseconds.
 */
#ifndef IDEMIP_TCP_TLP_MAX_ACK_DELAY_MS
#define IDEMIP_TCP_TLP_MAX_ACK_DELAY_MS 200u
#endif

/**
 * @brief RFC 9438 CUBIC congestion control: 1 on, 0 off.
 *
 * With 1, congestion avoidance takes the cubic window increase function of RFC 9438 sec 4.2 with its
 * Reno-friendly region, and each congestion event sets ssthresh to 0.7 of FlightSize by sec 4.6.
 * Slow start is the one of IDEMIP_ENABLE_TCP_HYSTART, which sec 4.10 names: "CUBIC SHOULD use the
 * HyStart++ slow start algorithm [RFC9406]". With 0, congestion avoidance and each reduction stay the
 * ones of RFC 5681.
 */
#ifndef IDEMIP_ENABLE_TCP_CUBIC
#define IDEMIP_ENABLE_TCP_CUBIC 1
#endif

/**
 * @brief The RFC 9438 sec 4.7 fast convergence of CUBIC: 1 on, 0 off.
 *
 * RFC 9438 sec 4.7: "the following fast convergence mechanism SHOULD be implemented", and "In network
 * environments with only a single CUBIC flow and without any other traffic, fast convergence SHOULD
 * be disabled."
 */
#ifndef IDEMIP_TCP_CUBIC_FAST_CONVERGENCE
#define IDEMIP_TCP_CUBIC_FAST_CONVERGENCE 1u
#endif

/**
 * @brief RFC 9406 HyStart++ in the first slow start of a connection: 1 on, 0 off.
 *
 * With 1, cc_init starts RFC 9406 sec 4.2. Each ACK adds min(N, L*SMSS) to cwnd. A rise of the minimum
 * RTT of a round by RttThresh starts Conservative Slow Start (CSS), and CSS_ROUNDS rounds of CSS end
 * slow start with ssthresh at cwnd. A congestion event ends HyStart++ too. sec 4.3: "An implementation
 * SHOULD use HyStart++ only for the initial slow start", so each later slow start is the one of RFC
 * 5681. With 0, every slow start is the one of RFC 5681.
 */
#ifndef IDEMIP_ENABLE_TCP_HYSTART
#define IDEMIP_ENABLE_TCP_HYSTART 1
#endif

/**
 * @brief RFC 9937 sec 6.4 pacing of the TCP segments: 1 on, 0 off.
 *
 * RFC 9937 sec 6.4: "It is RECOMMENDED that implementations use pacing to reduce the burstiness of data traffic." With
 * 1, a connection that has a round-trip time sends its window over that time, and the tick sends each segment when its
 * time comes. With 0, a connection sends all that its window permits at once.
 */
#ifndef IDEMIP_ENABLE_TCP_PACING
#define IDEMIP_ENABLE_TCP_PACING 1
#endif

/**
 * @brief The segments that a paced connection can send with no wait between them, 1 to 255.
 *
 * It bounds the burst after an idle time and at the end of a recovery. The default is the initial window of RFC 6928
 * sec 2, which is ten segments. The clock counts milliseconds, so a burst is not less than the octets that the rate has
 * in one millisecond.
 */
#ifndef IDEMIP_TCP_PACING_BURST
#define IDEMIP_TCP_PACING_BURST 10u
#endif
EMBED_STATIC_ASSERT(IDEMIP_TCP_PACING_BURST >= 1u && IDEMIP_TCP_PACING_BURST <= 255u,
                    "IDEMIP_TCP_PACING_BURST must be 1..255, because a burst of no segment sends nothing");

/**
 * @brief The rate of a paced connection, in percent of cwnd in each round-trip time.
 *
 * A rate of 100 or less can hold back what cwnd permits, so each value is more than 100. Slow start doubles cwnd in a
 * round trip, so its rate is not less than 200.
 */
#ifndef IDEMIP_TCP_PACING_SLOW_START
#define IDEMIP_TCP_PACING_SLOW_START 200u
#endif
#ifndef IDEMIP_TCP_PACING_AVOIDANCE
#define IDEMIP_TCP_PACING_AVOIDANCE 125u
#endif
EMBED_STATIC_ASSERT(IDEMIP_TCP_PACING_SLOW_START >= 200u && IDEMIP_TCP_PACING_SLOW_START <= 1000u,
                    "IDEMIP_TCP_PACING_SLOW_START must be 200..1000, because slow start doubles cwnd in a round trip");
EMBED_STATIC_ASSERT(IDEMIP_TCP_PACING_AVOIDANCE > 100u && IDEMIP_TCP_PACING_AVOIDANCE <= 1000u,
                    "IDEMIP_TCP_PACING_AVOIDANCE must be 101..1000, because a lower rate holds the window back");

/**
 * @brief RFC 9406 sec 4.3 L, the segments of one ACK that grow cwnd: "L = infinity if paced, L = 8 if
 * non-paced". 0 is infinity.
 *
 * The send path paces its segments with IDEMIP_ENABLE_TCP_PACING, so the default is then 0, and 8 without it. A caller
 * of the entries of tcp_out that has a send path of its own, with no pace, sets 8.
 */
#ifndef IDEMIP_TCP_HYSTART_L
#define IDEMIP_TCP_HYSTART_L ((IDEMIP_ENABLE_TCP_PACING && IDEMIP_ENABLE_IP_OUTPUT) ? 0u : 8u)
#endif
EMBED_STATIC_ASSERT(IDEMIP_TCP_HYSTART_L <= 255u, "IDEMIP_TCP_HYSTART_L must be 0..255, with 0 for infinity");

/**
 * @brief The RFC 9406 sec 4.3 constants. "It is RECOMMENDED that a HyStart++ implementation use the
 * following constants", and "An implementation MAY tune them for different network characteristics."
 *
 * MIN_RTT_THRESH and MAX_RTT_THRESH are in milliseconds. "The minimum value of CSS_GROWTH_DIVISOR MUST
 * be at least 2."
 */
#ifndef IDEMIP_TCP_HYSTART_MIN_RTT_THRESH_MS
#define IDEMIP_TCP_HYSTART_MIN_RTT_THRESH_MS 4u
#endif
#ifndef IDEMIP_TCP_HYSTART_MAX_RTT_THRESH_MS
#define IDEMIP_TCP_HYSTART_MAX_RTT_THRESH_MS 16u
#endif
#ifndef IDEMIP_TCP_HYSTART_MIN_RTT_DIVISOR
#define IDEMIP_TCP_HYSTART_MIN_RTT_DIVISOR 8u
#endif
#ifndef IDEMIP_TCP_HYSTART_N_RTT_SAMPLE
#define IDEMIP_TCP_HYSTART_N_RTT_SAMPLE 8u
#endif
#ifndef IDEMIP_TCP_HYSTART_CSS_GROWTH_DIVISOR
#define IDEMIP_TCP_HYSTART_CSS_GROWTH_DIVISOR 4u
#endif
#ifndef IDEMIP_TCP_HYSTART_CSS_ROUNDS
#define IDEMIP_TCP_HYSTART_CSS_ROUNDS 5u
#endif
EMBED_STATIC_ASSERT(IDEMIP_TCP_HYSTART_MIN_RTT_THRESH_MS <= IDEMIP_TCP_HYSTART_MAX_RTT_THRESH_MS,
                    "IDEMIP_TCP_HYSTART_MIN_RTT_THRESH_MS must not pass IDEMIP_TCP_HYSTART_MAX_RTT_THRESH_MS");
EMBED_STATIC_ASSERT(IDEMIP_TCP_HYSTART_MIN_RTT_DIVISOR >= 1u, "IDEMIP_TCP_HYSTART_MIN_RTT_DIVISOR must be at least 1");
EMBED_STATIC_ASSERT(IDEMIP_TCP_HYSTART_N_RTT_SAMPLE >= 1u && IDEMIP_TCP_HYSTART_N_RTT_SAMPLE <= 255u,
                    "IDEMIP_TCP_HYSTART_N_RTT_SAMPLE must be 1..255");
EMBED_STATIC_ASSERT(IDEMIP_TCP_HYSTART_CSS_GROWTH_DIVISOR >= 2u,
                    "RFC 9406 sec 4.3: IDEMIP_TCP_HYSTART_CSS_GROWTH_DIVISOR must be at least 2");
EMBED_STATIC_ASSERT(IDEMIP_TCP_HYSTART_CSS_ROUNDS >= 1u && IDEMIP_TCP_HYSTART_CSS_ROUNDS <= 255u,
                    "IDEMIP_TCP_HYSTART_CSS_ROUNDS must be 1..255");

/**
 * @brief RFC 7413 TCP Fast Open: 1 compiled in, 0 left out.
 *
 * With 1, a listener can take data on a SYN that carries a valid Fast Open cookie, and a client can
 * keep the cookies that servers give it. Neither runs until the application asks for it. sec 4.2:
 * "FastOpenEnabled: default is off. It MUST be turned on explicitly by the application." With 0, the
 * Fast Open option is ignored on each segment, and no SYN carries it.
 */
#ifndef IDEMIP_ENABLE_TCP_FASTOPEN
#define IDEMIP_ENABLE_TCP_FASTOPEN 1
#endif

/**
 * @brief The octets of the Fast Open cookie that a server gives. RFC 7413 sec 4.1.1: the cookie is
 * "0, or 4 to 16 bytes", and its Length "MUST be even".
 *
 * The cookie is the first octets of a SHA-256 MAC. sec 4.1.2 gives an example that truncates "to 64
 * bits", so the default is 8.
 */
#ifndef IDEMIP_TCP_FASTOPEN_COOKIE_BYTES
#define IDEMIP_TCP_FASTOPEN_COOKIE_BYTES 8u
#endif
EMBED_STATIC_ASSERT(IDEMIP_TCP_FASTOPEN_COOKIE_BYTES >= 4u && IDEMIP_TCP_FASTOPEN_COOKIE_BYTES <= 16u &&
                        (IDEMIP_TCP_FASTOPEN_COOKIE_BYTES & 1u) == 0u,
                    "RFC 7413 sec 4.1.1: IDEMIP_TCP_FASTOPEN_COOKIE_BYTES must be even and 4..16");

/**
 * @brief The period of the counter that a Fast Open cookie takes, as a shift of the millisecond clock.
 *
 * RFC 7413 sec 4.1.2: "The cookie expires after a certain amount of time", which can be done by
 * "including a timestamp when generating the cookie". A check takes the counter of now and of the
 * period before it. Thus a cookie holds for one period at the least, and for two at the most. The
 * default of 25 is a period of 9.3 hours.
 */
#ifndef IDEMIP_TCP_FASTOPEN_TIME_SHIFT
#define IDEMIP_TCP_FASTOPEN_TIME_SHIFT 25u
#endif
EMBED_STATIC_ASSERT(IDEMIP_TCP_FASTOPEN_TIME_SHIFT <= 31u, "IDEMIP_TCP_FASTOPEN_TIME_SHIFT must be 0..31");

/**
 * @brief RFC 7413 sec 4.2's "preset system limit" on PendingFastOpenRequests, for each listener.
 *
 * "If this variable goes over a preset system limit, the server MUST disable TFO for all new connection
 * requests until PendingFastOpenRequests drops below the system limit." A listener takes a Fast Open
 * request only while it holds fewer than this many Fast Open connections in SYN-RECEIVED.
 */
#ifndef IDEMIP_TCP_FASTOPEN_PENDING_MAX
#define IDEMIP_TCP_FASTOPEN_PENDING_MAX 4u
#endif
EMBED_STATIC_ASSERT(IDEMIP_TCP_FASTOPEN_PENDING_MAX >= 1u && IDEMIP_TCP_FASTOPEN_PENDING_MAX <= 255u,
                    "IDEMIP_TCP_FASTOPEN_PENDING_MAX must be 1..255");

/**
 * @brief The entries of the client cookie cache of RFC 7413 sec 4.1.3.
 *
 * "The client MUST cache cookies from servers for later Fast Open connections", and sec 4.1.3.1: "The
 * client MUST cache negative responses from the server". One entry holds the cookie of one address
 * pair, or the negative response of one path. A full cache gives up its oldest entry.
 */
#ifndef IDEMIP_TCP_FASTOPEN_CACHE
#define IDEMIP_TCP_FASTOPEN_CACHE 8u
#endif
EMBED_STATIC_ASSERT(IDEMIP_TCP_FASTOPEN_CACHE >= 1u && IDEMIP_TCP_FASTOPEN_CACHE <= 255u,
                    "IDEMIP_TCP_FASTOPEN_CACHE must be 1..255");

/**
 * @brief The milliseconds for which a negative response stops Fast Open on its path.
 *
 * RFC 7413 sec 4.1.3.1: "For any negative responses, the client SHOULD disable Fast Open on the
 * specific path (the source and destination IP addresses and ports) at least temporarily." The default
 * is one hour.
 */
#ifndef IDEMIP_TCP_FASTOPEN_OFF_MS
#define IDEMIP_TCP_FASTOPEN_OFF_MS 3600000u
#endif
EMBED_STATIC_ASSERT(IDEMIP_TCP_FASTOPEN_OFF_MS >= 1u && IDEMIP_TCP_FASTOPEN_OFF_MS <= 0x7FFFFFFFu,
                    "IDEMIP_TCP_FASTOPEN_OFF_MS must be 1..2^31-1, a span that the wrapping clock can measure");

/**
 * @brief The addresses and routes one DHCPv4 message reports.
 *
 * RFC 2132 sec 3.8 and sec 8.3 list servers "in order of preference", so the client keeps the first
 * IDEMIP_DHCP4_DNS_MAX and IDEMIP_DHCP4_NTP_MAX. RFC 3442 has the client "install the routes
 * specified in the option", and a table with more than IDEMIP_DHCP4_ROUTE_MAX is not reported.
 */
#ifndef IDEMIP_DHCP4_DNS_MAX
#define IDEMIP_DHCP4_DNS_MAX 3u
#endif
#ifndef IDEMIP_DHCP4_NTP_MAX
#define IDEMIP_DHCP4_NTP_MAX 2u
#endif
#ifndef IDEMIP_DHCP4_ROUTE_MAX
#define IDEMIP_DHCP4_ROUTE_MAX 8u
#endif

/**
 * @brief Octets of the domain name of an RFC 4702 option 81 that one DHCPv4 message reports.
 *
 * RFC 1035 sec 2.3.4 limits a name to "255 octets or less", so the default holds each name. A longer
 * name than this count is reported by its length alone.
 */
#ifndef IDEMIP_DHCP4_FQDN_MAX
#define IDEMIP_DHCP4_FQDN_MAX 255u
#endif

/**
 * @brief The RFC 5908 time sources one Reply reports.
 *
 * RFC 5908 sec 5: "The OPTION_NTP_SERVER option can appear multiple times in a DHCPv6 message." Each
 * valid instance gives one source, and the client reports the first of them up to this count.
 */
#ifndef IDEMIP_DHCP6_NTP_MAX
#define IDEMIP_DHCP6_NTP_MAX 4u
#endif

/**
 * @brief Timeouts the list carries at once.
 *
 * One deadline for each active service, summed over the enabled features: one for TCP; three under IPv4 for
 * reassembly, ARP and IGMP; four under IPv6 for ND, reassembly, MLD and DAD; one for DNS; and four
 * per interface for ACD, AutoIP, DHCPv4 and DHCPv6.
 */
#ifndef IDEMIP_TIMEOUTS
#define IDEMIP_TIMEOUTS                                                                                                \
    ((IDEMIP_ENABLE_TCP * 1u) + (IDEMIP_ENABLE_IPV4 * 3u) + (IDEMIP_ENABLE_IPV6 * 4u) + 1u + (IDEMIP_NETIF_COUNT * 4u))
#endif

// ---------------------------------------------------------------------------
// The borrow contract
// ---------------------------------------------------------------------------
/*
 * One IDEMIP_<UNIT>_BORROW per stateful unit, the way PROTOCORE_SHA256_BORROW is stated in
 * protocore_config.h. Each is a FORMULA over the counts above, never a number, so changing a count
 * resizes the borrow and no offset drifts.
 *
 * Three kinds of term appear in one:
 *
 *   IDEMIP_<UNIT>_CTX_BYTES        the running context, the region a unit keeps outside any table.
 *                                  A guess, kept generous. The unit's .c carries
 *                                  EMBED_STATIC_ASSERT(EMBED_SIZEOF(<Unit>Ctx) <= IDEMIP_<UNIT>_CTX_BYTES), so a
 *                                  context that outgrows it fails the build naming this macro.
 *   IDEMIP_<UNIT>_<T>_ENTRY_SHIFT  the width of one entry in table T, as a shift. THE ENTRY STRUCT
 *                                  IN THE .c MUST BE PADDED TO 1 << SHIFT, and the .c must assert
 *                                  EMBED_SIZEOF(entry) == (1u << SHIFT), so an index is (i << SHIFT) and
 *                                  never (i * EMBED_SIZEOF). Each width below is the field list the RFC
 *                                  names, rounded up to a power of two.
 *   a count                        from the sections above, so capacity and footprint move together.
 *
 * The borrow IS the instance, so a unit whose state the RFC puts on one interface has one borrow per
 * interface and the caller takes IDEMIP_NETIF_COUNT of them. Those are marked PER INTERFACE and
 * enter IDEMIP_TOTAL_BORROW scaled. No unit anywhere holds an instance table or a live count.
 */

// --- netif: RFC 1122 sec 3.3.1, RFC 4862 sec 5.5.4 -----------------------------------------------
// One entry per interface: the IPv4 address, mask and gateway RFC 1122 sec 3.3.1 routes an outbound
// datagram by, the MTU the link reports and the MTU a Router Advertisement revised, the hardware
// address, the flags, the checksum-offload mask, and the address of the phy borrow this interface is
// bound through. The IPv6 addresses are their own table, IDEMIP_IP6_ADDRESSES per interface, each
// holding the address, its state, and the preferred and valid lifetimes RFC 4862 sec 5.5.4 ages it
// by.
#ifndef IDEMIP_NETIF_ENTRY_SHIFT
#define IDEMIP_NETIF_ENTRY_SHIFT 6u
#endif
// The slot carries the RFC 4862 sec 5.5.4 stamp on the 64-bit millisecond clock, which is what lets a
// lifetime the RFC states in 32-bit seconds be aged without rounding to a second.
#ifndef IDEMIP_NETIF_ADDR6_ENTRY_SHIFT
#define IDEMIP_NETIF_ADDR6_ENTRY_SHIFT 6u
#endif
// The region ahead of the two tables carries the operand block as well as the context, the operands
// living in the borrow rather than on the namespace: 160 octets of NetifIo, then 32 for NetifCtx.
#ifndef IDEMIP_NETIF_CTX_BYTES
#define IDEMIP_NETIF_CTX_BYTES (192u + (16u * IDEMIP_ENABLE_IPV4 * IDEMIP_ENABLE_IP4_SECURITY))
#endif
// The IPv4 addresses that an interface has with its first one. Each entry has an address and its mask.
#define IDEMIP_NETIF_ADDR4_ENTRY_SHIFT 3u
#define IDEMIP_NETIF_ADDR4_BYTES                                                                                       \
    IDEMIP_ROUND_UP((IDEMIP_NETIF_COUNT * (IDEMIP_IP4_ADDRESSES - 1u)) << IDEMIP_NETIF_ADDR4_ENTRY_SHIFT, IDEMIP_ALIGN)
#define IDEMIP_NETIF_BORROW                                                                                            \
    (IDEMIP_NETIF_CTX_BYTES + (IDEMIP_NETIF_COUNT << IDEMIP_NETIF_ENTRY_SHIFT) +                                       \
     ((IDEMIP_NETIF_COUNT * IDEMIP_IP6_ADDRESSES) << IDEMIP_NETIF_ADDR6_ENTRY_SHIFT) + IDEMIP_NETIF_ADDR4_BYTES)

// --- loopif: RFC 1122 sec 3.2.1.3, RFC 4291 sec 2.5.3 --------------------------------------------
// The context holds the two loopback addresses: RFC 1122 sec 3.2.1.3 case (g) "{ 127, <any> }
// Internal host loopback address", and RFC 4291 sec 2.5.3 "The unicast address 0:0:0:0:0:0:0:1 is
// called the loopback address". A looped frame has no DMA buffer to sit in, so the borrow carries
// IDEMIP_LOOPIF_FRAMES of them, each region wide enough for the 1500 octets RFC 8200 sec 5 requires
// a node to accept plus the Ethernet II header, at a power of two.
#ifndef IDEMIP_LOOPIF_FRAME_SHIFT
#define IDEMIP_LOOPIF_FRAME_SHIFT 11u
#endif
// The region ahead of the frame regions carries the operand block as well as the context: 88 octets
// of LoopifIo, then 64 for LoopifCtx.
#ifndef IDEMIP_LOOPIF_CTX_BYTES
#define IDEMIP_LOOPIF_CTX_BYTES 152u
#endif
#define IDEMIP_LOOPIF_BORROW (IDEMIP_LOOPIF_CTX_BYTES + (IDEMIP_LOOPIF_FRAMES << IDEMIP_LOOPIF_FRAME_SHIFT))

// --- dma: PER INTERFACE --------------------------------------------------------------------------
// One ring pair belongs to one MAC, so this borrow is per interface. The receive side is a ring of
// MMgr, with a loculus for each buffer, and two octets for each: its pins, and whether the tick has
// it. A transmit entry holds the address of the frame buffer, the length and the flags. The buffers
// themselves are the driver's, reached through phy.h's claim entries, so no frame octet is in this
// borrow.
#ifndef IDEMIP_DMA_DESC_ENTRY_SHIFT
#define IDEMIP_DMA_DESC_ENTRY_SHIFT 4u
#endif
// The region ahead of the two rings carries the operand block as well as the context: 48 octets of
// DmaIo, then 48 for DmaCtx.
#ifndef IDEMIP_DMA_CTX_BYTES
#define IDEMIP_DMA_CTX_BYTES 96u
#endif
#define IDEMIP_DMA_RING_BYTES IDEMIP_ROUND_UP(EMBED_SIZEOF(mmgr_ring), IDEMIP_ALIGN)
#define IDEMIP_DMA_HOLD_BYTES IDEMIP_ROUND_UP(IDEMIP_RX_DESCRIPTORS * 2u, IDEMIP_ALIGN)
#define IDEMIP_DMA_BORROW                                                                                              \
    (IDEMIP_DMA_CTX_BYTES + IDEMIP_DMA_RING_BYTES + IDEMIP_DMA_HOLD_BYTES +                                            \
     (IDEMIP_TX_DESCRIPTORS << IDEMIP_DMA_DESC_ENTRY_SHIFT))
EMBED_STATIC_ASSERT(
    MMGR_RING_LOCULI >= IDEMIP_RX_DESCRIPTORS,
    "MMGR_RING_LOCULI is below IDEMIP_RX_DESCRIPTORS, and each receive buffer needs a lock: set it for the "
    "whole program, MMgr too, or lower IDEMIP_RX_DESCRIPTORS");

// --- vlan: IEEE 802.1Q C-Tag, corroborated in RFC 6325 sec 4.1 and RFC 7042 App B.2 --------------
// vlan holds no table, so this region is the whole borrow and carries the operand block of vlan.h as
// well as the context. The block is the frame a parse reads and the frame a build writes, the three
// tag fields RFC 6325 sec 4.1.1 Figure 8 draws, and what the call reports: 72 octets on a target with
// 8-octet pointers. The context behind it is the mark clear leaves, 8 more.
#ifndef IDEMIP_VLAN_CTX_BYTES
#define IDEMIP_VLAN_CTX_BYTES 96u
#endif
#define IDEMIP_VLAN_BORROW (IDEMIP_VLAN_CTX_BYTES)

// --- ethip6: RFC 2464 ----------------------------------------------------------------------------
// ethip6 holds no table either. The operand block is the sec 7 multicast destination and the sec 4
// built-in address a call names, with the three answers it writes: the 6-octet Ethernet multicast
// address, the 8-octet interface identifier, and the 16-octet link-local address, 48 octets in all on
// a target with 8-octet pointers. The context behind it is the mark clear leaves, 8 more.
#ifndef IDEMIP_ETHIP6_CTX_BYTES
#define IDEMIP_ETHIP6_CTX_BYTES 64u
#endif
#define IDEMIP_ETHIP6_BORROW (IDEMIP_ETHIP6_CTX_BYTES)

// --- arp_table: RFC 826 --------------------------------------------------------------------------
// RFC 826 puts "the <protocol type, sender protocol address, sender hardware address> triplet" in
// the table, which over IPv4 on Ethernet is 2, 4 and 6 octets; an entry adds the state, the
// interface it was learned on, the head of its pending list, and the millisecond it was last used.
// A pending entry holds the pinned receive descriptor, the frame length, the protocol address it
// waits on, the table entry it waits on, its deadline, and the next index.
#ifndef IDEMIP_ARP_ENTRY_SHIFT
#define IDEMIP_ARP_ENTRY_SHIFT 5u
#endif
#ifndef IDEMIP_ARP_PENDING_ENTRY_SHIFT
#define IDEMIP_ARP_PENDING_ENTRY_SHIFT 4u
#endif
// The head region: the arp_table.h operand block, then the private context. The assert in arp_table.c refuses a size
// that does not hold the two.
#ifndef IDEMIP_ARP_CTX_BYTES
#define IDEMIP_ARP_CTX_BYTES 136u
#endif
#define IDEMIP_ARP_BORROW                                                                                              \
    (IDEMIP_ARP_CTX_BYTES + (IDEMIP_ARP_ENTRIES << IDEMIP_ARP_ENTRY_SHIFT) +                                           \
     (IDEMIP_ARP_PENDING << IDEMIP_ARP_PENDING_ENTRY_SHIFT))

// --- ip4_route: RFC 1122 sec 3.3.1 ---------------------------------------------------------------
// An entry holds the destination, the mask, the next hop, the interface index, the flags, the
// metric, the RFC 1191 path MTU with the millisecond it was learned, and the RFC 1122 sec 3.3.1.4 state of the gateway.
#ifndef IDEMIP_IP4_ROUTE_ENTRY_SHIFT
#define IDEMIP_IP4_ROUTE_ENTRY_SHIFT 5u
#endif
// The head region: the ip4_route.h operand block, then the private context. An assert in ip4_route.c compares
// their sizes with this one.
#ifndef IDEMIP_IP4_ROUTE_CTX_BYTES
#define IDEMIP_IP4_ROUTE_CTX_BYTES 144u
#endif
#define IDEMIP_IP4_ROUTE_BORROW (IDEMIP_IP4_ROUTE_CTX_BYTES + (IDEMIP_IP4_ROUTES << IDEMIP_IP4_ROUTE_ENTRY_SHIFT))

// --- ip4_forward: RFC 1812 sec 5.2.1.2 -----------------------------------------------------------
// No table: an RFC 1812 sec 5.2.1.2 decision is a function of one datagram and the route the caller
// already looked up, so the borrow is the ip4_forward.h operand block and the sec 5.3.5.2 and sec
// 5.3.7 switches. EMBED_SIZEOF(Ip4ForwardIo) is 80 on a 64-bit host and the context is 8, so the assert in
// ip4_forward.c holds at 128.
#ifndef IDEMIP_IP4_FORWARD_CTX_BYTES
#define IDEMIP_IP4_FORWARD_CTX_BYTES 128u
#endif
#define IDEMIP_IP4_FORWARD_BORROW (IDEMIP_IP4_FORWARD_CTX_BYTES)

// --- ip4_reass: RFC 791 sec 3.2, RFC 815 ---------------------------------------------------------
// Three tables. A datagram entry keys on the RFC 791 sec 3.2 buffer identifier, "the concatenation
// of the source, destination, protocol, and identification fields", and carries its deadline, its
// running total length, and the heads of its fragment and hole lists. A fragment entry holds the
// pinned receive descriptor, the fragment offset, the length, the header length and the next index.
// A hole entry is RFC 815's own eight octets: "To store hole.first and hole.last will presumably
// require two octets each. An additional two octets will be required to thread together the entries
// on the hole descriptor list. This leaves at least two more octets to deal with implementation
// idiosyncrasies."
#ifndef IDEMIP_IP4_REASS_DATAGRAM_ENTRY_SHIFT
#define IDEMIP_IP4_REASS_DATAGRAM_ENTRY_SHIFT 5u
#endif
#ifndef IDEMIP_IP4_REASS_FRAG_ENTRY_SHIFT
#define IDEMIP_IP4_REASS_FRAG_ENTRY_SHIFT 4u
#endif
#ifndef IDEMIP_IP4_REASS_HOLE_ENTRY_SHIFT
#define IDEMIP_IP4_REASS_HOLE_ENTRY_SHIFT 3u
#endif
// The head region: the ip4_reass.h operand block, then the private context. The assert in ip4_reass.c refuses a size
// that does not hold the two.
#ifndef IDEMIP_IP4_REASS_CTX_BYTES
#define IDEMIP_IP4_REASS_CTX_BYTES (72u + (8u * IDEMIP_ENABLE_IPV4 * IDEMIP_ENABLE_IP4_SECURITY))
#endif
#define IDEMIP_IP4_REASS_BORROW                                                                                        \
    (IDEMIP_IP4_REASS_CTX_BYTES + (IDEMIP_IP4_REASS_DATAGRAMS << IDEMIP_IP4_REASS_DATAGRAM_ENTRY_SHIFT) +              \
     (IDEMIP_IP4_REASS_FRAGS << IDEMIP_IP4_REASS_FRAG_ENTRY_SHIFT) +                                                   \
     (IDEMIP_IP4_REASS_HOLES << IDEMIP_IP4_REASS_HOLE_ENTRY_SHIFT))

// --- ip4_frag: RFC 791 sec 3.2 -------------------------------------------------------------------
// The RFC 791 sec 3.2 fragmentation procedure holds no table: the split it walks is one datagram's,
// so the region is the operand block of ip4_frag.h and the cursor behind it. EMBED_SIZEOF(Ip4FragIo) is 56
// on a target with 8-octet pointers, and the cursor is 40: where the datagram lies, the original and
// the reduced header lengths step (9) computes, the "NFB*8" octets steps (3) and (4) size, and how
// far the walk has come.
#ifndef IDEMIP_IP4_FRAG_CTX_BYTES
#define IDEMIP_IP4_FRAG_CTX_BYTES 128u
#endif
#define IDEMIP_IP4_FRAG_BORROW (IDEMIP_IP4_FRAG_CTX_BYTES)

// --- ip4_ident: RFC 6864 -------------------------------------------------------------------------
// The Identification source holds no table, so the region is the operand block of ip4_ident.h and
// the context behind it. The block is 12 octets, which the alignment rounds to 16. The context is
// the mark, the block bits, four octets a block and the counter: 76 with its pad at the default
// shift of 4, so the two take 92 of 96. IDEMIP_ENABLE_IP4_IDENT_PERMUTE adds the pointer to the key, the
// key and the pass, 28 octets, and the work region of permute.h.
// With the feature off, the module is absent and takes no octet.
#ifndef IDEMIP_IP4_IDENT_CTX_BYTES
#define IDEMIP_IP4_IDENT_CTX_BYTES                                                                                     \
    (32u + (4u << IDEMIP_IP4_IDENT_BLOCK_SHIFT) + (32u * IDEMIP_ENABLE_IP4_IDENT_PERMUTE))
#endif
#ifndef IDEMIP_IP4_IDENT_PERMUTE_BYTES
#define IDEMIP_IP4_IDENT_PERMUTE_BYTES (184u * IDEMIP_ENABLE_IP4_IDENT_PERMUTE)
#endif
#define IDEMIP_IP4_IDENT_BORROW                                                                                        \
    ((IDEMIP_IP4_IDENT_CTX_BYTES + IDEMIP_IP4_IDENT_PERMUTE_BYTES) * IDEMIP_ENABLE_IP4_IDENT)

// --- acd: RFC 5227, PER INTERFACE ----------------------------------------------------------------
// RFC 5227 sec 2.1 through sec 2.4 run one machine over one address: the address being probed, the
// state, the probes or announcements sent, the next deadline, the millisecond of the last defense,
// and the conflicts counted against MAX_CONFLICTS.
//
// acd holds no table, so this region is the whole borrow and carries the operand block of acd.h as
// well as the context: EMBED_SIZEOF(AcdIo) is 64 on a target with 8-octet pointers and the context is 32,
// so the assert in acd.c holds at 128.
#ifndef IDEMIP_ACD_CTX_BYTES
#define IDEMIP_ACD_CTX_BYTES 128u
#endif
#define IDEMIP_ACD_BORROW (IDEMIP_ACD_CTX_BYTES)

// --- autoip: RFC 3927, PER INTERFACE -------------------------------------------------------------
// The selected 169.254/16 address, the state, and the count of addresses tried. The probing and
// defending is ACD's, in its own borrow.
//
// autoip holds no table either, so this region carries the operand block of autoip.h as well as the
// context: EMBED_SIZEOF(AutoIpIo) is 48 and the context is 20, so the assert in autoip.c holds at 96.
#ifndef IDEMIP_AUTOIP_CTX_BYTES
#define IDEMIP_AUTOIP_CTX_BYTES 96u
#endif
#define IDEMIP_AUTOIP_BORROW (IDEMIP_AUTOIP_CTX_BYTES)

// --- igmp: RFC 9776 and RFC 2236 -----------------------------------------------------------------
// One table across interfaces: the count is the multicast groups that the interfaces can be members
// of at the same time. An entry holds the group address, the interface index, the RFC 2236 sec 6
// state and flag, the RFC 1112 reference count, the RFC 9776 filter mode and source list, the sources
// a Query recorded, the sec 5.1 retransmission state, and two deadlines in milliseconds. The assert
// in igmp.c names the entry width that IDEMIP_IGMP_SOURCES needs.
#ifndef IDEMIP_IGMP_ENTRY_SHIFT
#define IDEMIP_IGMP_ENTRY_SHIFT 10u
#endif
// Spans the operand block and the context together, as IDEMIP_PHY_BORROW does: igmp.h puts IgmpIo at
// offset zero and the context behind it, which holds the RFC 9776 sec 7.2.1 timers and the sec 5.2
// interface timer of each interface. The assert in igmp.c holds at this value on a target with
// 8-octet pointers.
#ifndef IDEMIP_IGMP_CTX_BYTES
#define IDEMIP_IGMP_CTX_BYTES 288u
#endif
// The message that igmp.c builds for the send path. One Report has the 8 octets of its header, and for each group a
// record of 8 octets and the sources. A State-Change Report has two records of one group. 552 octets are the most, and
// a longer response goes in more than one Report (RFC 9776 sec 4.2.17).
#ifndef IDEMIP_IGMP_REPORT_BYTES
#define IDEMIP_IGMP_REPORT_BYTES                                                                                       \
    (((8u + ((IDEMIP_IGMP_GROUPS + 1u) * (8u + (4u * IDEMIP_IGMP_SOURCES)))) < 552u)                                   \
         ? (8u + ((IDEMIP_IGMP_GROUPS + 1u) * (8u + (4u * IDEMIP_IGMP_SOURCES))))                                      \
         : 552u)
#endif
EMBED_STATIC_ASSERT(IDEMIP_IGMP_REPORT_BYTES >= 24u + (8u * IDEMIP_IGMP_SOURCES) && IDEMIP_IGMP_REPORT_BYTES <= 552u,
                    "IDEMIP_IGMP_REPORT_BYTES must have room for one State-Change Report, and fit 576 octets with the "
                    "IPv4 header and the Router Alert option");
// The most Reports that one General Query gets. Each one but the last has so many records or more.
#define IDEMIP_IGMP_ANSWER_RECORDS ((IDEMIP_IGMP_REPORT_BYTES - 8u) / (8u + (4u * IDEMIP_IGMP_SOURCES)))
#define IDEMIP_IGMP_ANSWERS ((IDEMIP_IGMP_GROUPS + IDEMIP_IGMP_ANSWER_RECORDS - 1u) / IDEMIP_IGMP_ANSWER_RECORDS)
#define IDEMIP_IGMP_REPORT_ROOM (IDEMIP_ENABLE_IP_OUTPUT ? IDEMIP_ROUND_UP(IDEMIP_IGMP_REPORT_BYTES, IDEMIP_ALIGN) : 0u)
#define IDEMIP_IGMP_BORROW                                                                                             \
    (IDEMIP_IGMP_CTX_BYTES + (IDEMIP_IGMP_GROUPS << IDEMIP_IGMP_ENTRY_SHIFT) + IDEMIP_IGMP_REPORT_ROOM)

// --- querier: RFC 9776 sec 6, RFC 9777 sec 7 -----------------------------------------------------
// A row has one group of one interface, with 24 octets for each source record.
#ifndef IDEMIP_QUERIER_ENTRY_SHIFT
#define IDEMIP_QUERIER_ENTRY_SHIFT 9u
#endif
#ifndef IDEMIP_QUERIER_CTX_BYTES
#define IDEMIP_QUERIER_CTX_BYTES 512u
#endif
// The table, and the Query that goes out: 28 octets of fields, and 16 for each source.
#define IDEMIP_QUERIER_BORROW                                                                                          \
    (IDEMIP_QUERIER_CTX_BYTES + (IDEMIP_QUERIER_GROUPS << IDEMIP_QUERIER_ENTRY_SHIFT) +                                \
     IDEMIP_ROUND_UP(28u + (16u * IDEMIP_QUERIER_SOURCES), IDEMIP_ALIGN))

// --- icmp_in: RFC 792, RFC 1122 sec 3.2.2 --------------------------------------------------------
// icmp_in holds no table, so this region is the whole borrow and carries the operand block of
// icmp_in.h as well as the context. The block is what an arriving message takes, what originating an
// error takes, and what a call reports: 160 octets on a target with 8-octet pointers. The context
// behind it is the mark clear leaves and the RFC 1812 sec 4.3.2.8 token bucket, 12 more.
#ifndef IDEMIP_ICMP_IN_CTX_BYTES
#define IDEMIP_ICMP_IN_CTX_BYTES 176u
#endif
#define IDEMIP_ICMP_IN_BORROW (IDEMIP_ICMP_IN_CTX_BYTES)

// --- icmp_probe: RFC 8335 --------------------------------------------------------------------------
// The operand block and the context, a row for each interface with its name and its Neighbor Cache, and a row for each
// permitted prefix. The values hold on a target with 8-octet pointers.
#ifndef IDEMIP_ICMP_PROBE_CTX_BYTES
#define IDEMIP_ICMP_PROBE_CTX_BYTES 288u
#endif
#define IDEMIP_ICMP_PROBE_IF_BYTES IDEMIP_ROUND_UP(IDEMIP_ICMP_PROBE_NAME_BYTES + 9u, 8u)
#define IDEMIP_ICMP_PROBE_PERMIT_BYTES 20u
#define IDEMIP_ICMP_PROBE_BORROW                                                                                       \
    (IDEMIP_ENABLE_ICMP_PROBE * (IDEMIP_ENABLE_IPV4 | IDEMIP_ENABLE_IPV6) *                                            \
     (IDEMIP_ICMP_PROBE_CTX_BYTES + (IDEMIP_NETIF_COUNT * IDEMIP_ICMP_PROBE_IF_BYTES) +                                \
      IDEMIP_ROUND_UP(IDEMIP_ICMP_PROBE_PERMITS * IDEMIP_ICMP_PROBE_PERMIT_BYTES, IDEMIP_ALIGN)))

// --- ip6_reass: RFC 8200 sec 4.5 -----------------------------------------------------------------
// The same three tables as IPv4, at IPv6 widths. RFC 8200 sec 4.5 matches the fragments of one
// packet by "the same IPv6 Source Address, IPv6 Destination Address, and Fragment Identification",
// 16, 16 and 4 octets, plus the deadline, the running total length, and the two list heads.
#ifndef IDEMIP_IP6_REASS_DATAGRAM_ENTRY_SHIFT
#define IDEMIP_IP6_REASS_DATAGRAM_ENTRY_SHIFT 6u
#endif
#ifndef IDEMIP_IP6_REASS_FRAG_ENTRY_SHIFT
#define IDEMIP_IP6_REASS_FRAG_ENTRY_SHIFT 4u
#endif
#ifndef IDEMIP_IP6_REASS_HOLE_ENTRY_SHIFT
#define IDEMIP_IP6_REASS_HOLE_ENTRY_SHIFT 3u
#endif
// Spans the operand block and the context together, as IDEMIP_PHY_BORROW does: ip6_reass.h puts
// Ip6ReassIo at offset zero and the context behind it, and the assert in ip6_reass.c fires naming
// this macro if either outgrows the pair.
#ifndef IDEMIP_IP6_REASS_CTX_BYTES
#define IDEMIP_IP6_REASS_CTX_BYTES 96u
#endif
#define IDEMIP_IP6_REASS_BORROW                                                                                        \
    (IDEMIP_IP6_REASS_CTX_BYTES + (IDEMIP_IP6_REASS_DATAGRAMS << IDEMIP_IP6_REASS_DATAGRAM_ENTRY_SHIFT) +              \
     (IDEMIP_IP6_REASS_FRAGS << IDEMIP_IP6_REASS_FRAG_ENTRY_SHIFT) +                                                   \
     (IDEMIP_IP6_REASS_HOLES << IDEMIP_IP6_REASS_HOLE_ENTRY_SHIFT))

// --- ip6_frag: RFC 8200 sec 4.5 ------------------------------------------------------------------
// Fragmentation is "performed only by source nodes, not by routers", and one source node splits one
// packet at a time, so this unit holds no table either. The region is the operand block of ip6_frag.h
// and the cursor behind it: where the packet lies, the octets the Per-Fragment headers span, the
// Next Header field of the last of them, the Identification, and how far the walk has come.
// EMBED_SIZEOF(Ip6FragIo) is 64 on a target with 8-octet pointers, and the cursor is 40.
#ifndef IDEMIP_IP6_FRAG_CTX_BYTES
#define IDEMIP_IP6_FRAG_CTX_BYTES 128u
#endif
#define IDEMIP_IP6_FRAG_BORROW (IDEMIP_IP6_FRAG_CTX_BYTES)
// --- ip6_ident: RFC 7739, ONE PER HOST ----------------------------------------------------------
// Spans the operand block and the context together: 16 and 28 octets on a target with 8-octet pointers.
#ifndef IDEMIP_IP6_IDENT_CTX_BYTES
#define IDEMIP_IP6_IDENT_CTX_BYTES 48u
#endif
// The work region of permute.h, which ip6_ident.c asserts this holds.
#ifndef IDEMIP_IP6_IDENT_PERMUTE_BYTES
#define IDEMIP_IP6_IDENT_PERMUTE_BYTES 184u
#endif
#define IDEMIP_IP6_IDENT_BORROW                                                                                        \
    (IDEMIP_ENABLE_IP6_IDENT * (IDEMIP_IP6_IDENT_CTX_BYTES + IDEMIP_IP6_IDENT_PERMUTE_BYTES))
// --- ip6_forward: RFC 8200 sec 3, RFC 4861 sec 8 -------------------------------------------------
// No table: an RFC 8200 sec 3 Hop Limit decision is a function of one packet and the route the caller
// already looked up, so the borrow is the ip6_forward.h operand block and the mark clear leaves.
// EMBED_SIZEOF(Ip6ForwardIo) is 64 on a 64-bit host and the context is 4, so the assert in ip6_forward.c
// holds at 128.
#ifndef IDEMIP_IP6_FORWARD_CTX_BYTES
#define IDEMIP_IP6_FORWARD_CTX_BYTES 128u
#endif
#define IDEMIP_IP6_FORWARD_BORROW (IDEMIP_IP6_FORWARD_CTX_BYTES)

// --- nd6: RFC 4861 sec 5.1, RFC 4862, PER INTERFACE ----------------------------------------------
// RFC 4861 sec 5.1: "Hosts will need to maintain the following pieces of information for each
// interface", then names the four. dad and slaac share this borrow, so the context carries their
// RFC 4862 sec 5.4 state as well.
//
//   neighbor cache    "keyed on the neighbor's on-link unicast IP address and contain such
//                     information as its link-layer address, a flag indicating whether the neighbor
//                     is a router..., a pointer to any queued packets..., the reachability state,
//                     the number of unanswered probes, and the time the next Neighbor
//                     Unreachability Detection event is scheduled": 16, 6, 1, 1, 1, 1 and 4 octets.
//   destination cache "maps a destination IP address to the IP address of the next-hop neighbor",
//                     with "the Path MTU (PMTU) and round-trip timers": 16, 16, 2 and 4, plus the
//                     shared neighbor index sec 5.1 requires.
//   prefix list       the prefix and "an associated invalidation timer value": 16 and 4, plus the
//                     prefix length and the interface index.
//   default router    "Router list entries point to entries in the Neighbor Cache" and each "has an
//                     associated invalidation timer value": an index, 4 octets, and the flags. RFC
//                     4191 sec 3.1 adds the preference and the sec 3.5 probe deadline, 4 octets.
//   route             RFC 4191 sec 3.1: "a prefix, prefix length, preference value, lifetime, and
//                     next-hop router": 16, 1, 1, 4 and 16, plus the sec 3.5 probe deadline.
//   pending           one pinned receive descriptor per held frame, with its length, the neighbor it
//                     waits on, its deadline and the next index.
#ifndef IDEMIP_ND6_NEIGHBOR_ENTRY_SHIFT
#define IDEMIP_ND6_NEIGHBOR_ENTRY_SHIFT 5u
#endif
#ifndef IDEMIP_ND6_DESTINATION_ENTRY_SHIFT
#define IDEMIP_ND6_DESTINATION_ENTRY_SHIFT 6u
#endif
#ifndef IDEMIP_ND6_PREFIX_ENTRY_SHIFT
#define IDEMIP_ND6_PREFIX_ENTRY_SHIFT 5u
#endif
#ifndef IDEMIP_ND6_ROUTER_ENTRY_SHIFT
#define IDEMIP_ND6_ROUTER_ENTRY_SHIFT 5u
#endif
#ifndef IDEMIP_ND6_ROUTE_ENTRY_SHIFT
#define IDEMIP_ND6_ROUTE_ENTRY_SHIFT 6u
#endif
#ifndef IDEMIP_ND6_PENDING_ENTRY_SHIFT
#define IDEMIP_ND6_PENDING_ENTRY_SHIFT 4u
#endif
#ifndef IDEMIP_ND6_ROUTER_PREFIX_ENTRY_SHIFT
#define IDEMIP_ND6_ROUTER_PREFIX_ENTRY_SHIFT 6u
#endif
// The RFC 8028 table takes its entries only in a build that has the feature.
#if IDEMIP_ENABLE_ND6_SOURCE_ROUTER
#define IDEMIP_ND6_ROUTER_PREFIX_SLOTS IDEMIP_ND6_NUM_ROUTER_PREFIXES
#else
#define IDEMIP_ND6_ROUTER_PREFIX_SLOTS 0u
#endif
// Spans the operand block, the context, and the RFC 4862 sec 5.4 state dad.c and slaac.c keep in this
// borrow. nd6.h puts Nd6Io at offset zero and the context behind it, and the assert in nd6.c fires
// naming this macro if the pair outgrows it.
#ifndef IDEMIP_ND6_CTX_BYTES
#define IDEMIP_ND6_CTX_BYTES 400u
#endif
#define IDEMIP_ND6_BORROW                                                                                              \
    (IDEMIP_ND6_CTX_BYTES + (IDEMIP_ND6_NUM_NEIGHBORS << IDEMIP_ND6_NEIGHBOR_ENTRY_SHIFT) +                            \
     (IDEMIP_ND6_NUM_DESTINATIONS << IDEMIP_ND6_DESTINATION_ENTRY_SHIFT) +                                             \
     (IDEMIP_ND6_NUM_PREFIXES << IDEMIP_ND6_PREFIX_ENTRY_SHIFT) +                                                      \
     (IDEMIP_ND6_NUM_ROUTERS << IDEMIP_ND6_ROUTER_ENTRY_SHIFT) +                                                       \
     (IDEMIP_ND6_NUM_ROUTES << IDEMIP_ND6_ROUTE_ENTRY_SHIFT) +                                                         \
     (IDEMIP_ND6_PENDING << IDEMIP_ND6_PENDING_ENTRY_SHIFT) +                                                          \
     (IDEMIP_ND6_ROUTER_PREFIX_SLOTS << IDEMIP_ND6_ROUTER_PREFIX_ENTRY_SHIFT))

// --- dad: RFC 4862 sec 5.4, PER INTERFACE --------------------------------------------------------
// sec 5.4: "Duplicate Address Detection MUST be performed on all unicast addresses prior to assigning
// them to an interface", so one machine runs per tentative address and the table is as wide as the
// interface's address list. An entry holds the tentative address, its state, the solicitations sent
// against DupAddrDetectTransmits and the ones received against the loopback semantics of sec 5.4.3,
// its RetransTimer, the sec 5.4.5 flag that says the identifier came from the hardware address, the
// RFC 9131 sec 6.1.2 advertisements sent after the procedure, the RFC 7527 sec 4.1 nonces and rounds,
// and the millisecond its next deadline falls on, at a power of two. The deadline is on the 64-bit
// millisecond clock, so a RetransTimer that a Router Advertisement set is served whole. dad.c asserts
// the width.
#ifndef IDEMIP_DAD_ENTRY_SHIFT
#define IDEMIP_DAD_ENTRY_SHIFT 6u
#endif
// Spans the operand block and the context together, as IDEMIP_PHY_BORROW does: dad.h puts DadIo at
// offset zero and the context behind it, holding the bound sec 5.1 configuration and the mark clear
// leaves. dad.c asserts that both fit.
#ifndef IDEMIP_DAD_CTX_BYTES
#define IDEMIP_DAD_CTX_BYTES 176u
#endif
#define IDEMIP_DAD_BORROW (IDEMIP_DAD_CTX_BYTES + (IDEMIP_IP6_ADDRESSES << IDEMIP_DAD_ENTRY_SHIFT))

// --- slaac: RFC 4862 sec 5.3, sec 5.5, PER INTERFACE ---------------------------------------------
// sec 5.2: "A host maintains a list of addresses together with their corresponding lifetimes." An
// entry holds the address, the prefix length it was formed at, which sec 5.5.3 (e) matches an
// advertised prefix against, what sec 2 makes it (preferred or deprecated), and the two sec 5.5.4
// deadlines with the flag each carries for RFC 4861 sec 4.6.2's all-ones infinity. A temporary
// address adds RFC 8981 sec 3.4's CREATION_TIME and DESYNC_FACTOR and two marks. That is 16, 1, 1, 8,
// 8, 8, 4 and 5 octets, at a power of two.
// The entry carries the RFC 4862 sec 5.5.4 deadlines on the 64-bit millisecond clock, which is
// what lets a lifetime the RFC states in 32-bit seconds be held without a bound.
#ifndef IDEMIP_SLAAC_ENTRY_SHIFT
#define IDEMIP_SLAAC_ENTRY_SHIFT 6u
#endif
// Spans the operand block and the context together: slaac.h puts SlaacIo at offset zero and the
// context behind it, which is the mark clear leaves and the two clock readings. EMBED_SIZEOF(SlaacIo) is 128
// on a target with 8-octet pointers and the context is 12, so the assert in slaac.c holds at 144.
#ifndef IDEMIP_SLAAC_CTX_BYTES
#define IDEMIP_SLAAC_CTX_BYTES 152u
#endif
#define IDEMIP_SLAAC_BORROW (IDEMIP_SLAAC_CTX_BYTES + (IDEMIP_IP6_ADDRESSES << IDEMIP_SLAAC_ENTRY_SHIFT))

// --- iid: RFC 7217 sec 5 and RFC 8981 sec 3.3.2, ONE PER HOST -------------------------------------
// The two secret keys are the host's, and RFC 7217 sec 5's Net_Iface tells one interface from
// another, so one generator serves every interface. iid.h puts IidIo at offset zero and the context
// behind it, which holds the mark and the two keys. EMBED_SIZEOF(IidIo) is 72 on a target with 8-octet
// pointers and the context is 40, so the assert in iid.c holds at 128.
#ifndef IDEMIP_IID_CTX_BYTES
#define IDEMIP_IID_CTX_BYTES 128u
#endif
// The PRF input: the prefix and its length, Net_Iface and Network_ID each behind its length, the
// time, DAD_Counter and the key. 16, 1, 17, 33, 4, 1 and IDEMIP_IID_SECRET_BYTES octets at the widest.
#ifndef IDEMIP_IID_BLOCK_BYTES
#define IDEMIP_IID_BLOCK_BYTES 128u
#endif
// The working set sha256.h digests in, which iid.c asserts this holds.
#ifndef IDEMIP_IID_HASH_BYTES
#define IDEMIP_IID_HASH_BYTES 160u
#endif
#define IDEMIP_IID_BORROW (IDEMIP_IID_CTX_BYTES + IDEMIP_IID_BLOCK_BYTES + IDEMIP_IID_HASH_BYTES)

// --- flow6: RFC 6437 sec 3, ONE PER HOST ----------------------------------------------------------
// One key labels every flow the host sources. flow6.h puts Flow6Io at offset zero and the context
// behind it, which holds the mark and the key. EMBED_SIZEOF(Flow6Io) is 40 on a target with 8-octet
// pointers and the context is 24, so the assert in flow6.c holds at 64.
#ifndef IDEMIP_FLOW6_CTX_BYTES
#define IDEMIP_FLOW6_CTX_BYTES 64u
#endif
/**
 * @brief Octets of the secret key the RFC 6437 flow label hash holds.
 *
 * sec 6: a hash "SHOULD include a step that makes the flow label value significantly difficult to
 * predict [RFC4086], even with knowledge of the algorithm being used." The key is that step.
 */
#ifndef IDEMIP_FLOW6_SECRET_BYTES
#define IDEMIP_FLOW6_SECRET_BYTES 16u
#endif
// The hash input: the destination and source addresses, the protocol, the two ports and the key. 16,
// 16, 1, 2, 2 and IDEMIP_FLOW6_SECRET_BYTES octets.
#ifndef IDEMIP_FLOW6_BLOCK_BYTES
#define IDEMIP_FLOW6_BLOCK_BYTES 64u
#endif
// The working set sha256.h digests in, which flow6.c asserts this holds.
#ifndef IDEMIP_FLOW6_HASH_BYTES
#define IDEMIP_FLOW6_HASH_BYTES 160u
#endif
#define IDEMIP_FLOW6_BORROW (IDEMIP_FLOW6_CTX_BYTES + IDEMIP_FLOW6_BLOCK_BYTES + IDEMIP_FLOW6_HASH_BYTES)

// --- rdnss: RFC 8106 sec 5.1, sec 6.1, PER INTERFACE ---------------------------------------------
// sec 6.1 keeps "the DNS Server List, which keeps the list of RDNSS addresses", each entry "a pair of
// an RDNSS address ... and Expiration-time": 16 and 4 octets, plus the flag carrying sec 5.1's
// all-ones infinity, at a power of two. sec 6.1 refreshes an entry when the option arrives "on the
// same interface as a previous RDNSS option", so the list is one interface's.
#ifndef IDEMIP_RDNSS_ENTRY_SHIFT
#define IDEMIP_RDNSS_ENTRY_SHIFT 5u
#endif
// Spans the operand block and the context together: rdnss.h puts RdnssIo at offset zero and the
// context behind it, which is the mark clear leaves. EMBED_SIZEOF(RdnssIo) is 80 on a target with 8-octet
// pointers and the context is 4, so the assert in rdnss.c holds at 96.
#ifndef IDEMIP_RDNSS_CTX_BYTES
#define IDEMIP_RDNSS_CTX_BYTES 112u
#endif
#define IDEMIP_RDNSS_BORROW (IDEMIP_RDNSS_CTX_BYTES + (IDEMIP_RDNSS_SERVERS << IDEMIP_RDNSS_ENTRY_SHIFT))

// --- dnssl: RFC 8106 sec 5.2, sec 6.1, PER INTERFACE ---------------------------------------------
// An entry is a name of 255 octets, its deadline, its length and a flag, on the alignment.
#define IDEMIP_DNSSL_ENTRY_BYTES 272u
// Spans the operand block and the context together.
#ifndef IDEMIP_DNSSL_CTX_BYTES
#define IDEMIP_DNSSL_CTX_BYTES 80u
#endif
#define IDEMIP_DNSSL_BORROW                                                                                            \
    (IDEMIP_ENABLE_DNSSL * (IDEMIP_DNSSL_CTX_BYTES + (IDEMIP_DNSSL_NAMES * IDEMIP_DNSSL_ENTRY_BYTES)))
EMBED_STATIC_ASSERT((IDEMIP_DNSSL_CTX_BYTES & (IDEMIP_ALIGN - 1u)) == 0u,
                    "IDEMIP_DNSSL_CTX_BYTES must be a multiple of IDEMIP_ALIGN: the list starts at its end");
EMBED_STATIC_ASSERT(IDEMIP_DNSSL_NAMES >= 1u && IDEMIP_DNSSL_NAMES <= 254u, "IDEMIP_DNSSL_NAMES must be 1 to 254");

// --- nat64: RFC 8781, RFC 7050, PER INTERFACE ----------------------------------------------------
// An entry is a prefix of 16 octets, its deadline, its length and two flags, at a power of two.
#ifndef IDEMIP_NAT64_ENTRY_SHIFT
#define IDEMIP_NAT64_ENTRY_SHIFT 5u
#endif
// Spans the operand block and the context together: 128 and 12 octets on a target with 8-octet pointers.
#ifndef IDEMIP_NAT64_CTX_BYTES
#define IDEMIP_NAT64_CTX_BYTES 152u
#endif
#define IDEMIP_NAT64_BORROW                                                                                            \
    (IDEMIP_ENABLE_NAT64 * (IDEMIP_NAT64_CTX_BYTES + (IDEMIP_NAT64_PREFIXES << IDEMIP_NAT64_ENTRY_SHIFT)))
EMBED_STATIC_ASSERT((IDEMIP_NAT64_CTX_BYTES & (IDEMIP_ALIGN - 1u)) == 0u,
                    "IDEMIP_NAT64_CTX_BYTES must be a multiple of IDEMIP_ALIGN: the list starts at its end");

// --- pd_preferred: RFC 9762 sec 7.1, PER INTERFACE -----------------------------------------------
// An entry is a prefix of 16 octets, its deadline, its length and two flags, at a power of two.
#ifndef IDEMIP_PD_PREFERRED_ENTRY_SHIFT
#define IDEMIP_PD_PREFERRED_ENTRY_SHIFT 5u
#endif
// Spans the operand block and the context together: 40 and 16 octets on a target with 8-octet pointers.
#ifndef IDEMIP_PD_PREFERRED_CTX_BYTES
#define IDEMIP_PD_PREFERRED_CTX_BYTES 56u
#endif
#define IDEMIP_PD_PREFERRED_BORROW                                                                                     \
    (IDEMIP_ENABLE_PD_PREFERRED *                                                                                      \
     (IDEMIP_PD_PREFERRED_CTX_BYTES + (IDEMIP_PD_PREFERRED_PREFIXES << IDEMIP_PD_PREFERRED_ENTRY_SHIFT)))
EMBED_STATIC_ASSERT((IDEMIP_PD_PREFERRED_CTX_BYTES & (IDEMIP_ALIGN - 1u)) == 0u,
                    "IDEMIP_PD_PREFERRED_CTX_BYTES must be a multiple of IDEMIP_ALIGN: the list starts at its end");

// --- ndp: RFC 4861 and RFC 4862, PER INTERFACE ---------------------------------------------------
// One row has one address and what is left of its tries.
#ifndef IDEMIP_NDP_ROW_ENTRY_SHIFT
#define IDEMIP_NDP_ROW_ENTRY_SHIFT 5u
#endif
/** @brief The messages of ndp that can wait: for a place in the ring, or for the delay of an anycast address. */
#ifndef IDEMIP_NDP_OWED
#define IDEMIP_NDP_OWED 2u
#endif
// Two addresses, the longest message with its option, and its length.
#ifndef IDEMIP_NDP_OWED_BYTES
#define IDEMIP_NDP_OWED_BYTES 72u
#endif
// Spans the operand block and the context together. The assert in ndp.c refuses a size that does not hold the two.
#ifndef IDEMIP_NDP_CTX_BYTES
#define IDEMIP_NDP_CTX_BYTES (432u + (16u * IDEMIP_RUNS_NAT64_DNS) + (32u * IDEMIP_ENABLE_ND6_TEMPORARY_RULES))
#endif
/**
 * @brief The Router Advertisement of an interface, which waits here for its place in the ring.
 *
 * It has the header, the link-layer address, the MTU, the options of the caller and each item, up to the 1240 octets
 * that a packet of the least link MTU has room for (RFC 8200 sec 5). Items past that go in one more message.
 */
#define IDEMIP_NDP_ADVERT_LEAST_BYTES (32u + IDEMIP_RA_OPTIONS_BYTES + 32u)
#ifndef IDEMIP_NDP_ADVERT_BYTES
#define IDEMIP_NDP_ADVERT_BYTES                                                                                        \
    ((IDEMIP_RA_OPTIONS_BYTES + (32u * (IDEMIP_RA_ITEMS + 1u)) < 1240u)                                                \
         ? (IDEMIP_RA_OPTIONS_BYTES + (32u * (IDEMIP_RA_ITEMS + 1u)))                                                  \
         : 1240u)
#endif
EMBED_STATIC_ASSERT(IDEMIP_NDP_ADVERT_BYTES >= IDEMIP_NDP_ADVERT_LEAST_BYTES && IDEMIP_NDP_ADVERT_BYTES <= 1240u,
                    "IDEMIP_NDP_ADVERT_BYTES must hold the options of the caller and one item, in 1240 octets at most");
EMBED_STATIC_ASSERT(((IDEMIP_NDP_ADVERT_BYTES | IDEMIP_RA_OPTIONS_BYTES) & 7u) == 0u,
                    "an option of Neighbor Discovery has a multiple of 8 octets");
#define IDEMIP_NDP_BORROW                                                                                              \
    (IDEMIP_ENABLE_NDP * IDEMIP_ENABLE_IP_OUTPUT *                                                                     \
     (IDEMIP_NDP_CTX_BYTES + (IDEMIP_IP6_ADDRESSES << IDEMIP_NDP_ROW_ENTRY_SHIFT) +                                    \
      (IDEMIP_NDP_OWED * IDEMIP_NDP_OWED_BYTES) + (IDEMIP_ENABLE_ND6_ROUTER * IDEMIP_NDP_ADVERT_BYTES)))
EMBED_STATIC_ASSERT(((IDEMIP_NDP_CTX_BYTES | IDEMIP_NDP_OWED_BYTES) & (IDEMIP_ALIGN - 1u)) == 0u,
                    "IDEMIP_NDP_CTX_BYTES and IDEMIP_NDP_OWED_BYTES must be multiples of IDEMIP_ALIGN");
EMBED_STATIC_ASSERT(IDEMIP_NDP_OWED >= 1u && IDEMIP_NDP_OWED < 255u, "IDEMIP_NDP_OWED must be 1 to 254");

// --- forward: RFC 1812 sec 5.2.1, RFC 8200 sec 3 -------------------------------------------------
// What the unit has of one interface: its Neighbor Discovery caches, and its switches.
#ifndef IDEMIP_FORWARD_IF_ENTRY_SHIFT
#define IDEMIP_FORWARD_IF_ENTRY_SHIFT 4u
#endif
// Spans the operand block and the context together, with the header of the datagram in hand. The assert in forward.c
// refuses a size that does not hold the two.
#ifndef IDEMIP_FORWARD_CTX_BYTES
#define IDEMIP_FORWARD_CTX_BYTES 352u
#endif
#define IDEMIP_FORWARD_BORROW                                                                                          \
    (IDEMIP_ENABLE_FORWARD * IDEMIP_ENABLE_IP_OUTPUT *                                                                 \
     (IDEMIP_FORWARD_CTX_BYTES + (IDEMIP_NETIF_COUNT << IDEMIP_FORWARD_IF_ENTRY_SHIFT)))
EMBED_STATIC_ASSERT((IDEMIP_FORWARD_CTX_BYTES & (IDEMIP_ALIGN - 1u)) == 0u,
                    "IDEMIP_FORWARD_CTX_BYTES must be a multiple of IDEMIP_ALIGN");

// --- irdp_router: RFC 1256 sec 4, PER INTERFACE --------------------------------------------------
// Spans the operand block and the timers together. The addresses stay with the caller.
#ifndef IDEMIP_IRDP_ROUTER_BYTES
#define IDEMIP_IRDP_ROUTER_BYTES 192u
#endif
#define IDEMIP_IRDP_ROUTER_BORROW (IDEMIP_ENABLE_IPV4 * IDEMIP_ENABLE_IRDP_ROUTER * IDEMIP_IRDP_ROUTER_BYTES)

// --- irdp_host: RFC 1256 sec 5, PER INTERFACE ----------------------------------------------------
// An entry is the address, the one that the caller knows, the preference level, the timer and the flags.
#ifndef IDEMIP_IRDP_HOST_ENTRY_SHIFT
#define IDEMIP_IRDP_HOST_ENTRY_SHIFT 5u
#endif
// Spans the operand block and the context together.
#ifndef IDEMIP_IRDP_HOST_CTX_BYTES
#define IDEMIP_IRDP_HOST_CTX_BYTES 128u
#endif
#define IDEMIP_IRDP_HOST_BORROW                                                                                        \
    (IDEMIP_ENABLE_IPV4 * IDEMIP_ENABLE_IRDP_HOST *                                                                    \
     (IDEMIP_IRDP_HOST_CTX_BYTES + (IDEMIP_IRDP_HOST_ROUTERS << IDEMIP_IRDP_HOST_ENTRY_SHIFT)))

// --- ra: RFC 4861 sec 6.2, PER INTERFACE ---------------------------------------------------------
// An item is an address of 16 octets, its two lifetimes, three deadlines and its fields, at a power of two.
#ifndef IDEMIP_RA_ITEM_SHIFT
#define IDEMIP_RA_ITEM_SHIFT 6u
#endif
// Spans the operand block and the context together: 144 and 48 octets on a target with 8-octet pointers.
#ifndef IDEMIP_RA_CTX_BYTES
#define IDEMIP_RA_CTX_BYTES 216u
#endif
// A waiting answer is an address of 16 octets, its deadline and its state.
#ifndef IDEMIP_RA_ANSWER_SHIFT
#define IDEMIP_RA_ANSWER_SHIFT 5u
#endif
#define IDEMIP_RA_BORROW                                                                                               \
    (IDEMIP_ENABLE_ND6_ROUTER * (IDEMIP_RA_CTX_BYTES + (IDEMIP_RA_ITEMS << IDEMIP_RA_ITEM_SHIFT) +                     \
                                 IDEMIP_ENABLE_RA_UNICAST * (IDEMIP_RA_ANSWERS << IDEMIP_RA_ANSWER_SHIFT)))
EMBED_STATIC_ASSERT((IDEMIP_RA_CTX_BYTES & (IDEMIP_ALIGN - 1u)) == 0u,
                    "IDEMIP_RA_CTX_BYTES must be a multiple of IDEMIP_ALIGN: the list starts at its end");

// Each of the dad, slaac and rdnss tables starts at the end of its context, so a context that is not a
// multiple of IDEMIP_ALIGN would misalign one.
EMBED_STATIC_ASSERT(((IDEMIP_DAD_CTX_BYTES | IDEMIP_SLAAC_CTX_BYTES | IDEMIP_RDNSS_CTX_BYTES) & (IDEMIP_ALIGN - 1u)) ==
                        0u,
                    "IDEMIP_DAD_CTX_BYTES, IDEMIP_SLAAC_CTX_BYTES and IDEMIP_RDNSS_CTX_BYTES must be multiples of "
                    "IDEMIP_ALIGN: a table starts at the end of its context");

// --- mld6: RFC 2710 and RFC 9777 -----------------------------------------------------------------
// One table across interfaces, as the IGMP table is. An entry holds the 16-octet group address, the
// interface index, the RFC 2710 state and flag, the RFC 9777 filter mode and source list, the
// sources a Query recorded, the sec 6.1 Retransmission List, and three deadlines in milliseconds.
// IDEMIP_MLD6_SOURCES of 2 makes that 167 octets, so the entry is 256. The assert in mld6.c names
// this shift when a larger source bound outgrows it.
#ifndef IDEMIP_MLD6_ENTRY_SHIFT
#define IDEMIP_MLD6_ENTRY_SHIFT 8u
#endif
// Spans the operand block and the context together, as IDEMIP_PHY_BORROW does: mld6.h puts Mld6Io at
// offset zero and the context behind it, and the assert in mld6.c fires naming this macro if either
// outgrows the pair. The context holds one 16-octet row per interface.
#ifndef IDEMIP_MLD6_CTX_BYTES
#define IDEMIP_MLD6_CTX_BYTES (192u + (IDEMIP_NETIF_COUNT << 4) + (48u * IDEMIP_ENABLE_IP_OUTPUT))
#endif
// The message that mld6.c builds for the send path. One Report has the 8 octets of its header, and for each group a
// record of 20 octets and the sources. A State Change Report has two records of one group. 1232 octets are the most,
// and a longer response goes in more than one Report (RFC 9777 sec 5.2.16).
#ifndef IDEMIP_MLD6_REPORT_BYTES
#define IDEMIP_MLD6_REPORT_BYTES                                                                                       \
    (((8u + ((IDEMIP_MLD6_GROUPS + 1u) * (20u + (16u * IDEMIP_MLD6_SOURCES)))) < 1232u)                                \
         ? (8u + ((IDEMIP_MLD6_GROUPS + 1u) * (20u + (16u * IDEMIP_MLD6_SOURCES))))                                    \
         : 1232u)
#endif
EMBED_STATIC_ASSERT(IDEMIP_MLD6_REPORT_BYTES >= 48u + (32u * IDEMIP_MLD6_SOURCES) && IDEMIP_MLD6_REPORT_BYTES <= 1232u,
                    "IDEMIP_MLD6_REPORT_BYTES must have room for one State Change Report, and fit 1280 octets with the "
                    "IPv6 header and the Router Alert option");
// The most Reports that one General Query gets. Each one but the last has so many records or more.
#define IDEMIP_MLD6_ANSWER_RECORDS ((IDEMIP_MLD6_REPORT_BYTES - 8u) / (20u + (16u * IDEMIP_MLD6_SOURCES)))
#define IDEMIP_MLD6_ANSWERS ((IDEMIP_MLD6_GROUPS + IDEMIP_MLD6_ANSWER_RECORDS - 1u) / IDEMIP_MLD6_ANSWER_RECORDS)
#define IDEMIP_MLD6_REPORT_ROOM (IDEMIP_ENABLE_IP_OUTPUT ? IDEMIP_ROUND_UP(IDEMIP_MLD6_REPORT_BYTES, IDEMIP_ALIGN) : 0u)
#define IDEMIP_MLD6_BORROW                                                                                             \
    (IDEMIP_MLD6_CTX_BYTES + (IDEMIP_MLD6_GROUPS << IDEMIP_MLD6_ENTRY_SHIFT) + IDEMIP_MLD6_REPORT_ROOM)

// --- icmp6_in: RFC 4443 sec 2.4, sec 3, sec 4 ----------------------------------------------------
// icmp6_in holds no table, so this region is the whole borrow and carries the operand block of
// icmp6_in.h as well as the context. The block is what an arriving message takes, what originating an
// error takes, and what a call reports: 184 octets on a target with 8-octet pointers, and 64 more for the
// Redirect of a router. The context behind it is the mark clear leaves and the sec 2.4 (f) token bucket,
// which is the tokens left and the millisecond the next one refills at, 12 more.
#ifndef IDEMIP_ICMP6_IN_CTX_BYTES
#if IDEMIP_ENABLE_FORWARD
#define IDEMIP_ICMP6_IN_CTX_BYTES 264u
#else
#define IDEMIP_ICMP6_IN_CTX_BYTES 200u
#endif
#endif
#define IDEMIP_ICMP6_IN_BORROW (IDEMIP_ICMP6_IN_CTX_BYTES)

// --- raw_pcb: RFC 1122 sec 3.4, RFC 3542 sec 3.1 -------------------------------------------------
// RFC 1122 sec 3.4 names what a binding onto IP itself carries, "SEND(src, dst, prot, TOS, TTL,
// BufPTR, len, Id, DF, opt => result )", the interface having to "provide full access to all the
// mechanisms of the IP layer, including options, Type-of-Service, and Time-to-Live". So an entry is
// the local and remote addresses at 16 octets each with their zones, the interface index, the type of
// service, the hop limit, the protocol, the flags, and the offset RFC 3542 sec 3.1's IPV6_CHECKSUM
// puts the checksum at.
#ifndef IDEMIP_RAW_PCB_ENTRY_SHIFT
#define IDEMIP_RAW_PCB_ENTRY_SHIFT 6u
#endif
// The region also carries raw_pcb.h's operand block, which is 120 octets, the context 4 behind it.
#ifndef IDEMIP_RAW_PCB_CTX_BYTES
#define IDEMIP_RAW_PCB_CTX_BYTES 160u
#endif
#define IDEMIP_RAW_PCB_BORROW (IDEMIP_RAW_PCB_CTX_BYTES + (IDEMIP_RAW_PCBS << IDEMIP_RAW_PCB_ENTRY_SHIFT))

// --- udp_pcb: RFC 768, RFC 1122 sec 4.1 ----------------------------------------------------------
// The same address pair and options as a raw pcb, plus the local and remote ports RFC 768 names, the
// multicast interface and hop limit, and the two RFC 3828 partial-coverage checksum lengths.
#ifndef IDEMIP_UDP_PCB_ENTRY_SHIFT
#define IDEMIP_UDP_PCB_ENTRY_SHIFT 6u
#endif
// The region also carries udp_pcb.h's operand block, which is 152 octets, the context 8 behind it.
#ifndef IDEMIP_UDP_PCB_CTX_BYTES
#define IDEMIP_UDP_PCB_CTX_BYTES (192u + (32u * IDEMIP_ENABLE_UDP_OPTIONS))
#endif
#define IDEMIP_UDP_PCB_BORROW (IDEMIP_UDP_PCB_CTX_BYTES + (IDEMIP_UDP_PCBS << IDEMIP_UDP_PCB_ENTRY_SHIFT))

// --- udplite: RFC 3828 ---------------------------------------------------------------------------
// udplite holds no table, so this region is the whole borrow and carries the operand block of
// udplite.h as well as the context. The block is one received datagram's operands (the datagram, the
// two IP addresses and the RFC 3828 sec 3.4 IP payload length), one sent datagram's (those plus the
// RFC 768 ports and the sec 3.1 Checksum Coverage), and what the call reports (the payload, the
// covered span, the Coverage and Checksum fields, the status and the reason): 104 octets on a target
// with 8-octet pointers. The context behind it is the mark clear leaves, 4 more.
#ifndef IDEMIP_UDPLITE_CTX_BYTES
#define IDEMIP_UDPLITE_CTX_BYTES 128u
#endif
#define IDEMIP_UDPLITE_BORROW (IDEMIP_UDPLITE_CTX_BYTES)

// --- udp_out: RFC 768 and RFC 9868 sec 11.4 --------------------------------------------------------
// The operand block and the context, then the work region of permute.h, then one UDP fragment. The assert in udp_out.c
// refuses a size that does not hold them.
#ifndef IDEMIP_UDP_OUT_CTX_BYTES
#define IDEMIP_UDP_OUT_CTX_BYTES (232u + (112u * IDEMIP_ENABLE_UDP_OPTIONS))
#endif
#ifndef IDEMIP_UDP_OUT_PERMUTE_BYTES
#define IDEMIP_UDP_OUT_PERMUTE_BYTES (184u * IDEMIP_ENABLE_UDP_OPTIONS)
#endif
#define IDEMIP_UDP_OUT_FRAME_ROOM                                                                                      \
    (IDEMIP_ENABLE_UDP_OPTIONS * IDEMIP_ROUND_UP(IDEMIP_UDP_OUT_FRAME_BYTES, IDEMIP_ALIGN))
#define IDEMIP_UDP_OUT_BORROW                                                                                          \
    (IDEMIP_RUNS_UDP_OUTPUT * (IDEMIP_UDP_OUT_CTX_BYTES + IDEMIP_UDP_OUT_PERMUTE_BYTES + IDEMIP_UDP_OUT_FRAME_ROOM))

// --- udp_group: RFC 9776 sec 3.1, RFC 9777 sec 4.1 -----------------------------------------------
// Spans the operand block and the context together.
#ifndef IDEMIP_UDP_GROUP_CTX_BYTES
#define IDEMIP_UDP_GROUP_CTX_BYTES 160u
#endif
// The source list of one interface record, which igmp.c or mld6.c copies.
#define IDEMIP_UDP_GROUP_UNION_BYTES                                                                                   \
    IDEMIP_ROUND_UP(((IDEMIP_IGMP_SOURCES * 4u) > (IDEMIP_MLD6_SOURCES * 16u)) ? (IDEMIP_IGMP_SOURCES * 4u)            \
                                                                               : (IDEMIP_MLD6_SOURCES * 16u),          \
                    IDEMIP_ALIGN)
// A record is its group, its binding and its counts, and then its sources.
#ifndef IDEMIP_UDP_GROUP_ROW_BYTES
#define IDEMIP_UDP_GROUP_ROW_BYTES 24u
#endif
#define IDEMIP_UDP_GROUP_STRIDE (IDEMIP_UDP_GROUP_ROW_BYTES + IDEMIP_UDP_GROUP_SOURCE_BYTES)
#define IDEMIP_UDP_GROUP_BORROW                                                                                        \
    (IDEMIP_RUNS_UDP_GROUPS * (IDEMIP_UDP_GROUP_CTX_BYTES + IDEMIP_UDP_GROUP_UNION_BYTES +                             \
                               (IDEMIP_UDP_GROUP_RECORDS * IDEMIP_UDP_GROUP_STRIDE)))

// --- udp_reass: RFC 9868 sec 11.4, PER SOCKET THAT TAKES FRAGMENTS --------------------------------
// Spans the operand block and the context together: 120 and 4 octets on a target with 8-octet pointers.
#ifndef IDEMIP_UDP_REASS_CTX_BYTES
#define IDEMIP_UDP_REASS_CTX_BYTES 128u
#endif
// The state of a row: two addresses, two ports, the options of its fragments, and its counts.
#ifndef IDEMIP_UDP_REASS_ROW_BYTES
#define IDEMIP_UDP_REASS_ROW_BYTES 112u
#endif
// A range is an offset and a length, two octets each. The octets of the datagram come after the ranges.
#define IDEMIP_UDP_REASS_RANGE_BYTES IDEMIP_ROUND_UP(IDEMIP_UDP_REASS_FRAGS * 4u, IDEMIP_ALIGN)
#define IDEMIP_UDP_REASS_STRIDE                                                                                        \
    (IDEMIP_UDP_REASS_ROW_BYTES + IDEMIP_UDP_REASS_RANGE_BYTES + IDEMIP_ROUND_UP(IDEMIP_UDP_REASS_BYTES, IDEMIP_ALIGN))
#define IDEMIP_UDP_REASS_BORROW                                                                                        \
    (IDEMIP_ENABLE_UDP_OPTIONS * (IDEMIP_UDP_REASS_CTX_BYTES + (IDEMIP_UDP_REASS_DATAGRAMS * IDEMIP_UDP_REASS_STRIDE)))
EMBED_STATIC_ASSERT(((IDEMIP_UDP_REASS_CTX_BYTES | IDEMIP_UDP_REASS_ROW_BYTES) & (IDEMIP_ALIGN - 1u)) == 0u,
                    "IDEMIP_UDP_REASS_CTX_BYTES and IDEMIP_UDP_REASS_ROW_BYTES must be multiples of IDEMIP_ALIGN");

// --- tcp_pcb: RFC 9293 sec 3.3.1 -----------------------------------------------------------------
// Four tables. A TCB carries what RFC 9293 sec 3.3.1 lists: "the local and remote IP addresses and
// port numbers", then the send variables SND.UNA, SND.NXT, SND.WND, SND.UP, SND.WL1, SND.WL2 and
// ISS, and the receive variables RCV.NXT, RCV.WND, RCV.UP and IRS, at 4 octets each. Added to those:
// the sec 3.3.2 state, the RFC 6298 SRTT, RTTVAR and RTO with the retransmission count, the RFC 5681
// cwnd and ssthresh with the RFC 3465 byte counter, the RFC 5961 sec 5 MAX.SND.WND the ACK range is
// checked against, the RFC 7323 window scales and timestamps, the
// RFC 2018 SACK blocks at 8 octets each, the RFC 6675 scoreboard of IDEMIP_TCP_SACK_RANGES ranges at 8
// octets each with HighRxt and RescueRxt, the RFC 1122 sec 4.2.3.6 keepalive counters, and the heads
// of the three queues below. That is 320 octets, and each feature adds its own, so a TCB takes 512 or
// 1024 by their sum. IDEMIP_ENABLE_TCP_RACK alone takes it past 512 at the default IDEMIP_TCP_RACK_SEGS.
// A static assert in tcp_pcb.c names the shift that a larger table needs. A listener is the
// address pair, the port, the state and the backlog. A send-queue segment is its sequence number,
// length, option flags and data reference. An out-of-order segment is the pinned receive descriptor
// with its sequence number, length and offset.
#define IDEMIP_TCP_TCB_ROUTE_BYTES (44u * IDEMIP_ENABLE_IPV4 * IDEMIP_ENABLE_IP4_SOURCE_ROUTE)
#define IDEMIP_TCP_TCB_BYTES                                                                                           \
    (320u + (4u * IDEMIP_ENABLE_IPV4 * IDEMIP_ENABLE_IP4_SECURITY) + IDEMIP_TCP_CC_BYTES + IDEMIP_TCP_AO_CTL_BYTES +   \
     IDEMIP_TCP_TW_CTL_BYTES + IDEMIP_TCP_ACCECN_CTL_BYTES + IDEMIP_TCP_DSACK_CTL_BYTES + IDEMIP_TCP_TCB_ROUTE_BYTES)
#ifndef IDEMIP_TCP_PCB_ENTRY_SHIFT
#define IDEMIP_TCP_PCB_ENTRY_SHIFT                                                                                     \
    (9u + ((IDEMIP_TCP_TCB_BYTES > 512u) ? 1u : 0u) + ((IDEMIP_TCP_TCB_BYTES > 1024u) ? 1u : 0u))
#endif
#ifndef IDEMIP_TCP_LISTEN_ENTRY_SHIFT
#define IDEMIP_TCP_LISTEN_ENTRY_SHIFT 6u
#endif
#ifndef IDEMIP_TCP_SEG_ENTRY_SHIFT
#define IDEMIP_TCP_SEG_ENTRY_SHIFT 5u
#endif
#ifndef IDEMIP_TCP_OOSEQ_ENTRY_SHIFT
#define IDEMIP_TCP_OOSEQ_ENTRY_SHIFT 4u
#endif
// An entry of the RFC 7413 sec 4.1.3 client cookie cache is the address pair, the cookie, the MSS of
// the server, the remote port of a negative response and the millisecond the entry was written: 60
// octets, so an entry takes 64.
#ifndef IDEMIP_TCP_FASTOPEN_ENTRY_SHIFT
#define IDEMIP_TCP_FASTOPEN_ENTRY_SHIFT 6u
#endif
#define IDEMIP_TCP_FASTOPEN_ENTRIES (IDEMIP_TCP_FASTOPEN_CACHE * IDEMIP_ENABLE_TCP_FASTOPEN)
// The region also carries tcp_pcb.h's operand block, which is 520 octets, the context 8 behind it.
// The block holds one whole TCB's worth of fields, load and store copying the RFC 9293 sec 3.3.1
// variables, the sec 3.3.2 state and the estimator and congestion state through it. The RFC 9937
// state of IDEMIP_ENABLE_TCP_PRR adds 32 octets to each TCP operand block. The RFC 8985 state of
// IDEMIP_ENABLE_TCP_RACK adds ten octets for each slot of its table and 47 for the connection, which
// the expression rounds up to eight. The RFC 9438 state of IDEMIP_ENABLE_TCP_CUBIC adds 32, and the
// RFC 9406 state of IDEMIP_ENABLE_TCP_HYSTART adds 19, which the expression rounds up to eight.
#define IDEMIP_TCP_PRR_BYTES (32u * IDEMIP_ENABLE_TCP_PRR)
#define IDEMIP_TCP_RACK_BYTES ((((14u * IDEMIP_TCP_RACK_SEGS) + 59u) & ~7u) * IDEMIP_ENABLE_TCP_RACK)
#define IDEMIP_TCP_CUBIC_BYTES (32u * IDEMIP_ENABLE_TCP_CUBIC)
#define IDEMIP_TCP_HYSTART_BYTES (24u * IDEMIP_ENABLE_TCP_HYSTART)
// The credit of IDEMIP_ENABLE_TCP_PACING and its time.
#define IDEMIP_TCP_PACING_BYTES (8u * IDEMIP_ENABLE_TCP_PACING)
#define IDEMIP_TCP_CC_BYTES                                                                                            \
    (IDEMIP_TCP_PRR_BYTES + IDEMIP_TCP_RACK_BYTES + IDEMIP_TCP_CUBIC_BYTES + IDEMIP_TCP_HYSTART_BYTES +                \
     IDEMIP_TCP_PACING_BYTES)
// The RFC 7413 operands of IDEMIP_ENABLE_TCP_FASTOPEN add to the operand blocks of tcp_pcb, tcp_in and
// tcp_out: 72 octets for the cache operands and result with the listener flag, 16 for the cookie of a
// parse, and 8 for the cookie of a build, on a target with 8-octet pointers.
#define IDEMIP_TCP_FASTOPEN_PCB_BYTES (72u * IDEMIP_ENABLE_TCP_FASTOPEN)
#define IDEMIP_TCP_FASTOPEN_IN_BYTES (16u * IDEMIP_ENABLE_TCP_FASTOPEN)
#define IDEMIP_TCP_FASTOPEN_OUT_BYTES (8u * IDEMIP_ENABLE_TCP_FASTOPEN)
// The RFC 5925 parameters of a connection, which each of the three blocks has with the rest of a TCB.
#define IDEMIP_TCP_AO_CTL_BYTES (24u * IDEMIP_ENABLE_TCP_AO)
// The TIME-WAIT state that a new connection can go back to (RFC 9293 sec 3.6.1), in each of the three blocks too.
#define IDEMIP_TCP_TW_CTL_BYTES (24u * IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE)
// The RFC 9768 state, in each of the three blocks too, and the option of a parse and of a build.
#define IDEMIP_TCP_ACCECN_CTL_BYTES (40u * IDEMIP_ENABLE_TCP_ACCECN)
#define IDEMIP_TCP_ACCECN_IN_BYTES (16u * IDEMIP_ENABLE_TCP_ACCECN)
#define IDEMIP_TCP_ACCECN_OUT_BYTES (8u * IDEMIP_ENABLE_TCP_ACCECN)
// The two edges of the RFC 2883 report, in each of the three blocks too, and the two of an overlap in tcp_pcb.
#define IDEMIP_TCP_DSACK_CTL_BYTES (8u * IDEMIP_ENABLE_TCP_DSACK)
// The operands of TcpPcb.route and the route that a load reports, on a target with 8-octet pointers.
#define IDEMIP_TCP_ROUTE_PCB_BYTES (24u * IDEMIP_ENABLE_IPV4 * IDEMIP_ENABLE_IP4_SOURCE_ROUTE)
#ifndef IDEMIP_TCP_PCB_CTX_BYTES
#define IDEMIP_TCP_PCB_CTX_BYTES                                                                                       \
    (560u + (32u * IDEMIP_ENABLE_IPV4 * IDEMIP_ENABLE_IP4_SECURITY) + IDEMIP_TCP_CC_BYTES +                            \
     IDEMIP_TCP_FASTOPEN_PCB_BYTES + IDEMIP_TCP_AO_CTL_BYTES + IDEMIP_TCP_TW_CTL_BYTES + IDEMIP_TCP_ROUTE_PCB_BYTES +  \
     IDEMIP_TCP_ACCECN_CTL_BYTES + (2u * IDEMIP_TCP_DSACK_CTL_BYTES))
#endif
#define IDEMIP_TCP_PCB_BORROW                                                                                          \
    (IDEMIP_TCP_PCB_CTX_BYTES + (IDEMIP_TCP_PCBS << IDEMIP_TCP_PCB_ENTRY_SHIFT) +                                      \
     (IDEMIP_TCP_LISTEN_PCBS << IDEMIP_TCP_LISTEN_ENTRY_SHIFT) + (IDEMIP_TCP_SEGS << IDEMIP_TCP_SEG_ENTRY_SHIFT) +     \
     ((IDEMIP_TCP_PCBS * IDEMIP_TCP_OOSEQ_SEGS) << IDEMIP_TCP_OOSEQ_ENTRY_SHIFT) +                                     \
     (IDEMIP_TCP_FASTOPEN_ENTRIES << IDEMIP_TCP_FASTOPEN_ENTRY_SHIFT))

// --- tcp_in: RFC 9293 sec 3.10.7 -----------------------------------------------------------------
// tcp_in holds no table, so this region is the whole borrow and carries the operand block of tcp_in.h
// as well as the context. The block is one arriving segment's RFC 9293 sec 3.3.1 Table 4 variables
// with the sec 3.1 control bits, one whole TCB's worth of sec 3.3.1 variables and control state that
// a load fills and a store takes back, and what the call reports: 408 octets on a target with
// 8-octet pointers. The context behind it is the mark clear leaves, 4 more.
#ifndef IDEMIP_TCP_IN_CTX_BYTES
#define IDEMIP_TCP_IN_CTX_BYTES                                                                                        \
    (448u + IDEMIP_TCP_CC_BYTES + IDEMIP_TCP_FASTOPEN_IN_BYTES + IDEMIP_TCP_AO_CTL_BYTES + IDEMIP_TCP_TW_CTL_BYTES +   \
     IDEMIP_TCP_ACCECN_CTL_BYTES + IDEMIP_TCP_ACCECN_IN_BYTES + IDEMIP_TCP_DSACK_CTL_BYTES)
#endif
#define IDEMIP_TCP_IN_BORROW (IDEMIP_TCP_IN_CTX_BYTES)

// --- tcp_out: RFC 9293 sec 3.7, sec 3.8 ----------------------------------------------------------
// tcp_out holds no table either. The operand block is what a build takes (the caller's buffer, the
// four-tuple, the sec 3.1 header fields and the sec 3.2 options), what the sec 3.8.6.2.1 send rule
// takes, the sec 3.7.1 quantities an mss takes, the receive buffer a wnd_open takes, one whole TCB's
// worth of sec 3.3.1 variables and control state, and what the call reports: 504 octets on a target
// with 8-octet pointers. The context behind it is the mark clear leaves.
#ifndef IDEMIP_TCP_OUT_CTX_BYTES
#define IDEMIP_TCP_OUT_CTX_BYTES                                                                                       \
    (552u + (8u * IDEMIP_ENABLE_IPV4 * IDEMIP_ENABLE_IP4_SECURITY) + IDEMIP_TCP_CC_BYTES +                             \
     IDEMIP_TCP_FASTOPEN_OUT_BYTES + IDEMIP_TCP_AO_CTL_BYTES + IDEMIP_TCP_TW_CTL_BYTES + IDEMIP_TCP_ACCECN_CTL_BYTES + \
     IDEMIP_TCP_ACCECN_OUT_BYTES + IDEMIP_TCP_DSACK_CTL_BYTES + (208u * IDEMIP_ENABLE_IP_OUTPUT))
#endif
// The segment that tcp_out builds for the send path: a header with 40 octets of options, and the data. It bounds the
// data octets of one segment.
#ifndef IDEMIP_TCP_OUT_SEG_BYTES
#define IDEMIP_TCP_OUT_SEG_BYTES (60u + IDEMIP_TCP_MSS)
#endif
EMBED_STATIC_ASSERT(IDEMIP_TCP_OUT_SEG_BYTES > 60u && IDEMIP_TCP_OUT_SEG_BYTES <= 65535u,
                    "IDEMIP_TCP_OUT_SEG_BYTES must be 61 to 65535: the longest header and one octet of data");
#define IDEMIP_TCP_OUT_SEG_ROOM (IDEMIP_ENABLE_IP_OUTPUT ? IDEMIP_ROUND_UP(IDEMIP_TCP_OUT_SEG_BYTES, IDEMIP_ALIGN) : 0u)
#define IDEMIP_TCP_OUT_BORROW (IDEMIP_TCP_OUT_CTX_BYTES + IDEMIP_TCP_OUT_SEG_ROOM)

// --- tcp_isn: RFC 6528 ---------------------------------------------------------------------------
// The context holds the secret key and the 4-microsecond timer's base. The block is the
// connection-id the PRF is fed, and the hash region is the PRF's working set; both are regions of
// the borrow because no array here has automatic storage duration.
// The region also carries tcp_isn.h's operand block, which is 64 octets, the context 28 behind it:
// the secret key, M's base, and the mark reset leaves.
#ifndef IDEMIP_TCP_ISN_CTX_BYTES
#define IDEMIP_TCP_ISN_CTX_BYTES 128u
#endif
#define IDEMIP_TCP_ISN_BORROW (IDEMIP_TCP_ISN_CTX_BYTES + IDEMIP_TCP_ISN_BLOCK_BYTES + IDEMIP_TCP_ISN_HASH_BYTES)

// --- tcp_ao: RFC 5925 ----------------------------------------------------------------------------
// The first region has the operand block of tcp_ao.h, the counts and the keys, each with its addresses, ports and IDs
// in 48 octets past the key. The hash region is the working set of SHA-1 or of AES-128, and the block is the KDF input
// of RFC 5926 sec 3.1.1 with the traffic key behind it.
#ifndef IDEMIP_TCP_AO_CTX_BYTES
#define IDEMIP_TCP_AO_CTX_BYTES                                                                                        \
    IDEMIP_ROUND_UP(256u + (IDEMIP_ENABLE_TCP_AO * IDEMIP_TCP_AO_KEYS * (IDEMIP_TCP_AO_KEY_MAX + 48u)), IDEMIP_ALIGN)
#endif
#define IDEMIP_TCP_AO_HASH_BYTES (256u * IDEMIP_ENABLE_TCP_AO)
#define IDEMIP_TCP_AO_BLOCK_BYTES (80u * IDEMIP_ENABLE_TCP_AO)
#define IDEMIP_TCP_AO_BORROW (IDEMIP_TCP_AO_CTX_BYTES + IDEMIP_TCP_AO_HASH_BYTES + IDEMIP_TCP_AO_BLOCK_BYTES)

// --- dhcp4: RFC 2131, PER INTERFACE --------------------------------------------------------------
// One lease machine per interface: the sec 4.4 state, the 'xid' sec 4.1 matches replies on, the
// retry count and its deadline, the server that offered the lease, the offered address, mask and
// gateway, and the sec 4.4.5 lease time with T1 and T2. The RFC 2131 sec 2 'file' field is not in
// it; a build that wants BOOTP's 128-octet boot file name raises this macro.
//
// dhcp4 holds no table, so this region is the whole borrow and carries the operand block of dhcp4.h
// as well as the context: 272 and 104 octets on a target with 8-octet pointers. The operand block
// holds the decoded server lists and routes, so a raise of IDEMIP_DHCP4_DNS_MAX, IDEMIP_DHCP4_NTP_MAX
// or IDEMIP_DHCP4_ROUTE_MAX also raises this macro. RFC 4039 adds 8 octets to the context: the time of
// the DHCPDISCOVER, from which the lease of a rapid DHCPACK runs. RFC 4702 adds the name of option 81
// and 5 octets to the operand block: the two lengths of the name and the flags. The block holds pointers, so
// its size is a multiple of 8 on a target with 8-octet pointers. RFC 6704 adds 152 octets to the context:
// the 16-octet nonce, the server that gave it, the last replay detection value, and the working set of md5.h. The
// word of RFC 7844 for the order of the options adds 8 octets with its pad, here and in dhcp6. The MTU of RFC 3442 adds
// 8 octets with its pad to the operand block. The mark that clear leaves adds 8 octets with its pad to the context.
// RFC 5969 adds 56 octets to the operand block: the content of option 212, and the domain that it gives.
#define IDEMIP_DHCP4_FQDN_BYTES (IDEMIP_ENABLE_DHCP4_FQDN * IDEMIP_ROUND_UP(IDEMIP_DHCP4_FQDN_MAX + 5u, 8u))
#ifndef IDEMIP_DHCP4_CTX_BYTES
#define IDEMIP_DHCP4_CTX_BYTES                                                                                         \
    (400u + (8u * IDEMIP_ENABLE_DHCP_ANONYMITY) + (8u * IDEMIP_ENABLE_DHCP4_RAPID_COMMIT) +                            \
     (152u * IDEMIP_ENABLE_DHCP4_FORCERENEW) + IDEMIP_DHCP4_FQDN_BYTES + (56u * IDEMIP_RUNS_SIXRD))
#endif
#define IDEMIP_DHCP4_BORROW (IDEMIP_DHCP4_CTX_BYTES)

// --- ip4_config: RFC 5227, RFC 2131 and RFC 3927, PER INTERFACE ------------------------------------
// One row has one address and its RFC 5227 machine: the first address, the link-local one, and the others.
#define IDEMIP_IP4_CONFIG_ROWS (IDEMIP_IP4_ADDRESSES + 1u)
#define IDEMIP_IP4_CONFIG_ROW_BYTES (IDEMIP_ACD_BORROW + 24u)
// The routes of a lease, each one a destination, a mask and a router.
#define IDEMIP_IP4_CONFIG_ROUTES_BYTES (IDEMIP_ENABLE_UDP * IDEMIP_ROUND_UP(IDEMIP_DHCP4_ROUTE_MAX * 12u, IDEMIP_ALIGN))
// The UDP header, and the longest message of dhcp4.
#define IDEMIP_IP4_CONFIG_MSG_BYTES (IDEMIP_ENABLE_UDP * 560u)
// Spans the operand block and the context together. The assert in ip4_config.c refuses a size that does not hold them.
#ifndef IDEMIP_IP4_CONFIG_CTX_BYTES
#define IDEMIP_IP4_CONFIG_CTX_BYTES                                                                                    \
    (288u + (48u * IDEMIP_RUNS_SIXRD_IF) + (32u * IDEMIP_ENABLE_TCP) +                                                 \
     ((88u + (8u * IDEMIP_IP4_ADDRESSES)) * IDEMIP_ENABLE_IRDP_HOST) +                                                 \
     ((112u + (40u * IDEMIP_IP4_ADDRESSES)) * IDEMIP_ENABLE_IRDP_ROUTER))
#endif
#define IDEMIP_IP4_CONFIG_BORROW                                                                                       \
    (IDEMIP_ENABLE_IP4_CONFIG * IDEMIP_ENABLE_IPV4 * IDEMIP_ENABLE_IP_OUTPUT *                                         \
     (IDEMIP_IP4_CONFIG_CTX_BYTES + (IDEMIP_IP4_CONFIG_ROWS * IDEMIP_IP4_CONFIG_ROW_BYTES) +                           \
      IDEMIP_IP4_CONFIG_ROUTES_BYTES + IDEMIP_IP4_CONFIG_MSG_BYTES))
EMBED_STATIC_ASSERT((IDEMIP_IP4_CONFIG_CTX_BYTES & (IDEMIP_ALIGN - 1u)) == 0u,
                    "IDEMIP_IP4_CONFIG_CTX_BYTES must be a multiple of IDEMIP_ALIGN: the rows start at its end");

// --- dhcp6: RFC 9915, PER INTERFACE --------------------------------------------------------------
// The sec 18 state machine, the transaction id, the retry count and its sec 15 deadline, and the
// sec 21.4 IA_NA with its IAID, T1, T2 and the sec 21.6 IAADDR address with its preferred and valid
// lifetimes. The server's DUID gets its own region, being opaque and up to IDEMIP_DHCP6_DUID_MAX
// octets.
//
// This region carries the operand block of dhcp6.h as well as the context, the DUID region following
// both. Each delegated prefix adds 72 octets: 28 for the operand block, 40 for its lease, and 4 to keep the
// alignment. The IA_PD adds 32 for its T1, its T2 and the count. RFC 6603 adds 32 octets to each prefix for the
// excluded one, and 16 for the slot of the address, which has the same type. The Reconfigure adds the key of 16 octets,
// the last replay detection value, and the working set of md5.h.
#ifndef IDEMIP_DHCP6_PD_MAX
#define IDEMIP_DHCP6_PD_MAX 2u ///< the prefixes that one client holds
#endif
EMBED_STATIC_ASSERT(IDEMIP_DHCP6_PD_MAX >= 1u && IDEMIP_DHCP6_PD_MAX <= 64u,
                    "IDEMIP_DHCP6_PD_MAX must be 1 to 64: a message carries each prefix, and a count is one octet");
/**
 * @brief The longest message that dhcp6 writes, from its msg-type octet.
 *
 * The header has 4 octets. The two DUIDs have an option header of 4 each, the elapsed time 6, the IA_NA with its
 * address 44, the option codes 14, the rapid commit 4 and the Reconfigure Accept 4. The IA_PD has 16, and each prefix
 * 29 with 21 for an excluded one.
 */
#define IDEMIP_DHCP6_MSG_SEND_MAX                                                                                      \
    (84u + (2u * IDEMIP_RUNS_DSLITE) + (2u * IDEMIP_DHCP6_DUID_MAX) +                                                  \
     (IDEMIP_ENABLE_DHCP6_PD * (16u + (IDEMIP_DHCP6_PD_MAX * (29u + (21u * IDEMIP_ENABLE_DHCP6_PD_EXCLUDE))))))
#ifndef IDEMIP_DHCP6_CTX_BYTES
#define IDEMIP_DHCP6_CTX_BYTES                                                                                         \
    (440u + (16u * IDEMIP_RUNS_DSLITE) + (8u * IDEMIP_ENABLE_DHCP_ANONYMITY) +                                         \
     (152u * IDEMIP_ENABLE_DHCP6_RECONFIGURE) +                                                                        \
     (IDEMIP_ENABLE_DHCP6_PD *                                                                                         \
      (32u + (72u * IDEMIP_DHCP6_PD_MAX) + (IDEMIP_ENABLE_DHCP6_PD_EXCLUDE * (16u + (32u * IDEMIP_DHCP6_PD_MAX))))))
#endif
#define IDEMIP_DHCP6_BORROW (IDEMIP_DHCP6_CTX_BYTES + IDEMIP_ROUND_UP(IDEMIP_DHCP6_DUID_MAX, IDEMIP_ALIGN))

// --- ip6_config: RFC 9915, PER INTERFACE -----------------------------------------------------------
// The UDP header, and the longest message of dhcp6.
#define IDEMIP_IP6_CONFIG_MSG_BYTES IDEMIP_ROUND_UP(8u + IDEMIP_DHCP6_MSG_SEND_MAX, IDEMIP_ALIGN)
// Spans the operand block and the context together. The assert in ip6_config.c refuses a size that does not hold them.
#ifndef IDEMIP_IP6_CONFIG_CTX_BYTES
#define IDEMIP_IP6_CONFIG_CTX_BYTES (304u + (16u * IDEMIP_ENABLE_DHCP6_RECONFIGURE) + (32u * IDEMIP_RUNS_DSLITE_IF))
#endif
#define IDEMIP_IP6_CONFIG_BORROW (IDEMIP_RUNS_IP6_CONFIG * (IDEMIP_IP6_CONFIG_CTX_BYTES + IDEMIP_IP6_CONFIG_MSG_BYTES))
EMBED_STATIC_ASSERT((IDEMIP_IP6_CONFIG_CTX_BYTES & (IDEMIP_ALIGN - 1u)) == 0u,
                    "IDEMIP_IP6_CONFIG_CTX_BYTES must be a multiple of IDEMIP_ALIGN: the message starts at its end");

// --- dslite_if: RFC 6333 ----------------------------------------------------------------------------
// The operand block, and the borrows that the tunnel writes.
#ifndef IDEMIP_DSLITE_IF_CTX_BYTES
#define IDEMIP_DSLITE_IF_CTX_BYTES 464u
#endif
#define IDEMIP_DSLITE_IF_BORROW (IDEMIP_RUNS_DSLITE_IF * IDEMIP_DSLITE_IF_CTX_BYTES)

// --- sixrd_if: RFC 5969 -----------------------------------------------------------------------------
// The operand block, and the domain of the tunnel with the borrows that it writes.
#ifndef IDEMIP_SIXRD_IF_CTX_BYTES
#define IDEMIP_SIXRD_IF_CTX_BYTES 256u
#endif
#define IDEMIP_SIXRD_IF_BORROW (IDEMIP_RUNS_SIXRD_IF * IDEMIP_SIXRD_IF_CTX_BYTES)

// --- ip6_subnets: RFC 7084 sec 4.3 ------------------------------------------------------------------
// Spans the operand block and the context together. A prefix has its octets, the excluded prefix, two deadlines and two
// sets of interfaces. The assert in ip6_subnets.c refuses a size that does not hold them.
#ifndef IDEMIP_IP6_SUBNETS_CTX_BYTES
#define IDEMIP_IP6_SUBNETS_CTX_BYTES                                                                                   \
    IDEMIP_ROUND_UP(168u + (16u * IDEMIP_NETIF_COUNT) + (64u * IDEMIP_IP6_SUBNETS_PREFIXES), IDEMIP_ALIGN)
#endif
#define IDEMIP_IP6_SUBNETS_BORROW (IDEMIP_RUNS_IP6_SUBNETS * IDEMIP_IP6_SUBNETS_CTX_BYTES)
EMBED_STATIC_ASSERT(IDEMIP_IP6_SUBNETS_PREFIXES >= 1u && IDEMIP_IP6_SUBNETS_PREFIXES <= 254u &&
                        IDEMIP_IP6_SUBNETS_RETRY_MS >= 1u && IDEMIP_IP6_SUBNETS_RETRY_MS < 0x80000000u,
                    "IDEMIP_IP6_SUBNETS_PREFIXES must be 1 to 254, and IDEMIP_IP6_SUBNETS_RETRY_MS must be less than "
                    "half of the millisecond clock");

// --- dns: RFC 1035, RFC 5452 ---------------------------------------------------------------------
// A query entry holds the RFC 5452 random transaction id and source port, the server index, the
// retry count, the state, its deadline, and the index of the name it asked for. A cached entry holds
// the answer address, the RFC 1035 sec 3.2.1 TYPE, the TTL and the same name index. Names are one
// table at IDEMIP_DNS_NAME_MAX each, one per query and one per cached answer. A server entry is an
// address with its zone.
// RFC 5452 sec 9.1 matches a response's destination address "against query source address", so each
// outstanding question records the local address its datagram was sent from, which is sixteen octets.
#ifndef IDEMIP_DNS_QUERY_ENTRY_SHIFT
#define IDEMIP_DNS_QUERY_ENTRY_SHIFT 6u
#endif
#ifndef IDEMIP_DNS_ENTRY_SHIFT
#define IDEMIP_DNS_ENTRY_SHIFT 5u
#endif
#ifndef IDEMIP_DNS_NAME_SHIFT
#define IDEMIP_DNS_NAME_SHIFT 8u
#endif
#ifndef IDEMIP_DNS_SERVER_ENTRY_SHIFT
#define IDEMIP_DNS_SERVER_ENTRY_SHIFT 5u
#endif
// This region carries the operand block of dns.h as well as the context, the four tables following
// both: 248 and 16 octets on a target with 8-octet pointers.
#ifndef IDEMIP_DNS_CTX_BYTES
#define IDEMIP_DNS_CTX_BYTES 264u
#endif
// --- resolver: RFC 1035, RFC 5452 and RFC 8106, PER NODE -------------------------------------------
// The UDP header, and the longest question: the header of 12 octets, a name of 255, its type and class, and an OPT
// record.
#define IDEMIP_RESOLVER_MSG_BYTES 296u
// Spans the operand block and the context together. The assert in resolver.c refuses a size that does not hold them.
#ifndef IDEMIP_RESOLVER_CTX_BYTES
#define IDEMIP_RESOLVER_CTX_BYTES                                                                                      \
    IDEMIP_ROUND_UP(280u + (24u * IDEMIP_ENABLE_DNS_PTR) + (20u * (IDEMIP_RESOLVER_SERVERS + IDEMIP_DNS_QUERIES)) +    \
                        (IDEMIP_ENABLE_TCP * (88u + (8u * IDEMIP_TCP_PCBS))),                                          \
                    IDEMIP_ALIGN)
#endif
// The question that is on a connection, and the stream that comes back.
#define IDEMIP_RESOLVER_TCP_BYTES                                                                                      \
    (IDEMIP_ENABLE_TCP * (IDEMIP_RESOLVER_MSG_BYTES + IDEMIP_ROUND_UP(IDEMIP_RESOLVER_STREAM_BYTES, IDEMIP_ALIGN)))
#define IDEMIP_RESOLVER_BORROW                                                                                         \
    (IDEMIP_RUNS_RESOLVER * (IDEMIP_RESOLVER_CTX_BYTES + IDEMIP_RESOLVER_MSG_BYTES + IDEMIP_RESOLVER_TCP_BYTES +       \
                             (IDEMIP_DNS_ADDRESSES * 16u)))

#define IDEMIP_DNS_BORROW                                                                                              \
    (IDEMIP_DNS_CTX_BYTES + (IDEMIP_DNS_QUERIES << IDEMIP_DNS_QUERY_ENTRY_SHIFT) +                                     \
     (IDEMIP_DNS_ENTRIES << IDEMIP_DNS_ENTRY_SHIFT) + (IDEMIP_DNS_NAMES << IDEMIP_DNS_NAME_SHIFT) +                    \
     (IDEMIP_DNS_SERVERS << IDEMIP_DNS_SERVER_ENTRY_SHIFT) +                                                           \
     ((IDEMIP_ENABLE_DNS_PTR * IDEMIP_DNS_PTRS) << IDEMIP_DNS_NAME_SHIFT) +                                            \
     (IDEMIP_DNS_NAMES * IDEMIP_DNS_ADDRESSES * 16u))

// --- timeouts ------------------------------------------------------------------------------------
// An entry is a millisecond deadline, the id of the unit whose tick it belongs to, an argument index
// into that unit's own table, the flags, and the next index. No entry holds a function pointer: the
// tick order is fixed in core/dispatch.c, so a deadline names a unit rather than dispatching to one.
#ifndef IDEMIP_TIMEOUT_ENTRY_SHIFT
#define IDEMIP_TIMEOUT_ENTRY_SHIFT 3u
#endif
#ifndef IDEMIP_TIMEOUTS_CTX_BYTES
#define IDEMIP_TIMEOUTS_CTX_BYTES 64u
#endif
#define IDEMIP_TIMEOUTS_BORROW (IDEMIP_TIMEOUTS_CTX_BYTES + (IDEMIP_TIMEOUTS << IDEMIP_TIMEOUT_ENTRY_SHIFT))

// --- tick ----------------------------------------------------------------------------------------
// The scheduler. Its context holds the millisecond the tick was entered at, the phase the fixed order
// has reached, the cursor into that order, and the descriptor a flush step reported and unpins on the
// step after. One entry per interface holds the nd6 borrow that interface's neighbor machine runs in,
// RFC 4861 sec 5.1 keeping those four structures per interface.
#ifndef IDEMIP_TICK_IF_ENTRY_SHIFT
#define IDEMIP_TICK_IF_ENTRY_SHIFT 6u
#endif
// The region ahead of the table carries the operand block as well as the context: EMBED_SIZEOF(TickIo) is
// 176 on a target with 8-octet pointers and the context is 32, so the assert in tick.c holds at 256.
#ifndef IDEMIP_TICK_CTX_BYTES
#define IDEMIP_TICK_CTX_BYTES                                                                                          \
    (288u + (16u * IDEMIP_RUNS_QUERIER) + (16u * IDEMIP_RUNS_RESOLVER) + (16u * IDEMIP_RUNS_IP6_SUBNETS) +             \
     (16u * IDEMIP_ENABLE_UDP * IDEMIP_ENABLE_UDP_OPTIONS) +                                                           \
     ((32u + (16u * IDEMIP_ENABLE_TCP)) * (IDEMIP_ENABLE_IPV4 | IDEMIP_ENABLE_IPV6) * IDEMIP_ENABLE_IP_OUTPUT))
#endif
#define IDEMIP_TICK_BORROW (IDEMIP_TICK_CTX_BYTES + (IDEMIP_NETIF_COUNT << IDEMIP_TICK_IF_ENTRY_SHIFT))

// --- dispatch: RFC 1122 sec 3.1 ------------------------------------------------------------------
// The receive path, frame to pcb. Two tables. One entry per interface holds the dma borrow that
// interface's ring pair runs in, the IEEE 802.1Q VLAN ID the interface is a member of, whether it is
// tagged at all, and the last VLAN ID a policy drop discarded: a Gauge in an idemIP-private
// per-interface group, never one more object in the RFC 2863 sec 6 ifEntry. One entry per TCB
// holds the RFC 9293 sec 3.10.7.4 MUST-58 aggregation bit and the interface the connection's held
// segments were pinned on.
#ifndef IDEMIP_DISPATCH_IF_ENTRY_SHIFT
#define IDEMIP_DISPATCH_IF_ENTRY_SHIFT ((EMBED_SIZEOF(void *) > 4u) ? 6u : 5u)
#endif
#ifndef IDEMIP_DISPATCH_PCB_ENTRY_SHIFT
#define IDEMIP_DISPATCH_PCB_ENTRY_SHIFT 3u
#endif
// The region ahead of the two tables carries the operand block as well as the context: the block is
// the sixteen borrows a bind takes, one interface's row, one frame's operands and one connection's,
// with what the call reports, and the context behind it holds the same sixteen addresses copied out
// of the block. IDEMIP_ENABLE_TCP_AO adds its borrow to both, and the parameters of a reply with no TCB.
// IDEMIP_ENABLE_IP4_SOURCE_ROUTE adds the return route of a datagram. IDEMIP_ENABLE_ICMP_PROBE adds its borrow to both.
// IDEMIP_ENABLE_IP_OUTPUT does too, and so does IDEMIP_ENABLE_FORWARD. IDEMIP_ENABLE_UDP_OPTIONS adds the options of a
// datagram and of its fragments. IDEMIP_ENABLE_UDP has the datagram that goes to its bindings, and the groups of the
// bindings add their borrow to both.
#ifndef IDEMIP_DISPATCH_CTX_BYTES
#define IDEMIP_DISPATCH_CTX_BYTES                                                                                      \
    (576u + (16u * IDEMIP_RUNS_RESOLVER) + (32u * (IDEMIP_RUNS_SIXRD_IF | IDEMIP_RUNS_DSLITE_IF)) +                    \
     (8u * IDEMIP_RUNS_DSLITE_IF) + (48u * IDEMIP_ENABLE_TCP_AO) +                                                     \
     (8u * IDEMIP_ENABLE_IPV4 * IDEMIP_ENABLE_IP4_SECURITY) +                                                          \
     (IDEMIP_ENABLE_UDP * (40u + (104u * IDEMIP_ENABLE_UDP_OPTIONS))) + (16u * IDEMIP_RUNS_UDP_GROUPS) +               \
     (40u * IDEMIP_ENABLE_IPV4 * IDEMIP_ENABLE_IP4_SOURCE_ROUTE) + (16u * IDEMIP_ENABLE_ICMP_PROBE) +                  \
     ((32u + (32u * IDEMIP_ENABLE_FORWARD)) * (IDEMIP_ENABLE_IPV4 | IDEMIP_ENABLE_IPV6) * IDEMIP_ENABLE_IP_OUTPUT))
#endif
/**
 * @brief The longest IP datagram that a host puts together from its fragments, its header included.
 *
 * RFC 1122 sec 3.3.2 has it as EMTU_R, no less than 576 for IPv4. RFC 8200 sec 5 has it no less than 1500 for IPv6.
 * A longer datagram is dropped. The buffer is in the borrow of dispatch, and one datagram at a time is in it.
 *
 * RFC 1122 sec 3.3.2: "SHOULD be either configurable or indefinite, and SHOULD be greater than or equal to the MTU of
 * the connected network(s)."
 *
 * RFC 1122 sec 3.3.2: "There MUST be a mechanism by which the transport layer can learn MMS_R"
 *
 * RFC 8200 sec 5: "A node must be able to accept a fragmented packet that, after reassembly, is as large as 1500
 * octets."
 */
#ifndef IDEMIP_REASS_BYTES
#define IDEMIP_REASS_BYTES (1500u + (40u * IDEMIP_RUNS_DSLITE_IF))
#endif
EMBED_STATIC_ASSERT(!IDEMIP_RUNS_DSLITE_IF || IDEMIP_REASS_BYTES >= IDEMIP_DSLITE_MTU + 40u,
                    "the DS-Lite tunnel needs room for IDEMIP_DSLITE_MTU and an IPv6 header in IDEMIP_REASS_BYTES");
EMBED_STATIC_ASSERT(IDEMIP_REASS_BYTES >= (IDEMIP_ENABLE_IPV6 ? 1500u : 576u) && IDEMIP_REASS_BYTES <= 65535u,
                    "IDEMIP_REASS_BYTES must be 1500 to 65535 with IPv6 (RFC 8200 sec 5), and 576 to 65535 without it "
                    "(RFC 1122 sec 3.3.2)");
// Two octets, the Ethernet header, then the datagram, which is thus on a 4-octet boundary.
#define IDEMIP_DISPATCH_WHOLE_BYTES                                                                                    \
    ((IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6) ? IDEMIP_ROUND_UP(16u + IDEMIP_REASS_BYTES, IDEMIP_ALIGN) : 0u)
#define IDEMIP_DISPATCH_BORROW                                                                                         \
    (IDEMIP_DISPATCH_CTX_BYTES + (IDEMIP_NETIF_COUNT << IDEMIP_DISPATCH_IF_ENTRY_SHIFT) +                              \
     (IDEMIP_TCP_PCBS << IDEMIP_DISPATCH_PCB_ENTRY_SHIFT) + IDEMIP_DISPATCH_WHOLE_BYTES)

// --- output: RFC 1122 sec 3.3.1 -------------------------------------------------------------------
// The send path. One entry per interface holds the dma borrow of its rings and its VLAN. One entry per datagram holds
// the next hop, its hardware address and the time it came in.
/**
 * @brief The datagrams that the send path holds at one time.
 *
 * One is there from its header to its last fragment. RFC 1122 sec 2.3.2.2 has the latest datagram saved for each
 * address that has no hardware address yet, so a host that starts to speak with many others at once can use more.
 */
#ifndef IDEMIP_OUTPUT_DATAGRAMS
#define IDEMIP_OUTPUT_DATAGRAMS 2u
#endif
/** @brief The longest datagram that the send path takes, its header included. A longer one than the MTU goes in
 * fragments. */
#ifndef IDEMIP_OUTPUT_BYTES
#define IDEMIP_OUTPUT_BYTES (1500u + (40u * IDEMIP_RUNS_DSLITE_IF))
#endif
EMBED_STATIC_ASSERT(!IDEMIP_RUNS_DSLITE_IF || IDEMIP_OUTPUT_BYTES >= IDEMIP_DSLITE_MTU + 40u,
                    "the DS-Lite tunnel needs room for IDEMIP_DSLITE_MTU and an IPv6 header in IDEMIP_OUTPUT_BYTES");
#define IDEMIP_LARGER(a, b) (((a) > (b)) ? (a) : (b))
/**
 * @brief The octets of the longest message that the stack handles in one step: a frame, a datagram that comes together,
 * one that goes out, or the answer of a DNS server over TCP.
 *
 * A length inside the stack is of a part of one message, so this bounds each loop over such a part. docs/wcet.md has
 * the bound of each entry from it.
 */
#define IDEMIP_MESSAGE_BYTES                                                                                           \
    IDEMIP_LARGER(IDEMIP_LARGER(IDEMIP_DMA_FRAME_MAX, IDEMIP_REASS_BYTES),                                             \
                  IDEMIP_LARGER(IDEMIP_OUTPUT_BYTES, IDEMIP_RESOLVER_STREAM_BYTES))
EMBED_STATIC_ASSERT(IDEMIP_OUTPUT_DATAGRAMS >= 1u && IDEMIP_OUTPUT_DATAGRAMS < 0xFFu,
                    "IDEMIP_OUTPUT_DATAGRAMS must be 1 to 254: a row index is one octet");
EMBED_STATIC_ASSERT(
    IDEMIP_OUTPUT_BYTES >= 576u && IDEMIP_OUTPUT_BYTES <= 65535u,
    "IDEMIP_OUTPUT_BYTES must be 576 to 65535: RFC 791 sec 3.1 has each host take 576, and Total Length is "
    "16 bits");
EMBED_STATIC_ASSERT(!IDEMIP_ENABLE_IPV6 || (IDEMIP_OUTPUT_BYTES >= 1280u && IDEMIP_DMA_FRAME_MAX >= 1280u + 18u),
                    "IDEMIP_OUTPUT_BYTES and a frame must have room for the 1280 octets of RFC 8200 sec 5");
EMBED_STATIC_ASSERT(!IDEMIP_RUNS_SIXRD_IF ||
                        (IDEMIP_OUTPUT_DATAGRAMS >= 2u && IDEMIP_OUTPUT_BYTES >= IDEMIP_SIXRD_MTU + 20u),
                    "the 6rd tunnel needs two datagrams, and room for IDEMIP_SIXRD_MTU and an IPv4 header");
// Two octets, the Ethernet header, then the datagram, which is thus on a 4-octet boundary.
#define IDEMIP_OUTPUT_ROOM IDEMIP_ROUND_UP(16u + IDEMIP_OUTPUT_BYTES, IDEMIP_ALIGN)
#ifndef IDEMIP_OUTPUT_IF_ENTRY_SHIFT
#define IDEMIP_OUTPUT_IF_ENTRY_SHIFT 4u
#endif
#ifndef IDEMIP_OUTPUT_ROW_ENTRY_SHIFT
#define IDEMIP_OUTPUT_ROW_ENTRY_SHIFT (5u + IDEMIP_ENABLE_IPV6)
#endif
#ifndef IDEMIP_OUTPUT_CTX_BYTES
#define IDEMIP_OUTPUT_CTX_BYTES                                                                                        \
    (184u + (272u * IDEMIP_ENABLE_IPV4) +                                                                              \
     ((32u + (8u * IDEMIP_IP4_SECURITY_DESTS)) * IDEMIP_ENABLE_IPV4 * IDEMIP_ENABLE_IP4_SECURITY) +                    \
     ((272u + (8u * IDEMIP_NETIF_COUNT)) * IDEMIP_ENABLE_IPV6) + (16u * IDEMIP_RUNS_IP6_SUBNETS) +                     \
     (16u * IDEMIP_RUNS_SIXRD_IF) + (8u * IDEMIP_NETIF_COUNT * IDEMIP_RUNS_DSLITE_IF))
#endif
// The fragmenter of a row. A row serves one version and then the other, so it has room for the larger one.
#define IDEMIP_OUTPUT_FRAG_BYTES                                                                                       \
    ((IDEMIP_ENABLE_IPV4 && (!IDEMIP_ENABLE_IPV6 || IDEMIP_IP4_FRAG_BORROW > IDEMIP_IP6_FRAG_BORROW))                  \
         ? IDEMIP_IP4_FRAG_BORROW                                                                                      \
         : IDEMIP_IP6_FRAG_BORROW)
#define IDEMIP_OUTPUT_BORROW                                                                                           \
    (((IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6) && IDEMIP_ENABLE_IP_OUTPUT)                                           \
         ? (IDEMIP_OUTPUT_CTX_BYTES + (IDEMIP_NETIF_COUNT << IDEMIP_OUTPUT_IF_ENTRY_SHIFT) +                           \
            (IDEMIP_OUTPUT_DATAGRAMS << IDEMIP_OUTPUT_ROW_ENTRY_SHIFT) +                                               \
            (IDEMIP_OUTPUT_DATAGRAMS * (IDEMIP_OUTPUT_FRAG_BYTES + IDEMIP_OUTPUT_ROOM)))                               \
         : 0u)

// --- stats: RFC 4293, RFC 4022, RFC 4113 ---------------------------------------------------------
// The context holds the 79 counters of stats.h, at 4 octets each, or at 8 with IDEMIP_ENABLE_STATS_HC.
// The per-interface entry is the 15 counters and gauges of RFC 2863 sec 6 in stats.h.
#ifndef IDEMIP_STATS_IF_ENTRY_SHIFT
#define IDEMIP_STATS_IF_ENTRY_SHIFT (6u + IDEMIP_ENABLE_STATS_HC)
#endif
#ifndef IDEMIP_STATS_CTX_BYTES
#define IDEMIP_STATS_CTX_BYTES (384u + (320u * IDEMIP_ENABLE_STATS_HC))
#endif
// 256 types each way, at 4 octets, for each IP version of the build.
#define IDEMIP_STATS_ICMP_BYTES (IDEMIP_ENABLE_ICMP_MSG_STATS * ((IDEMIP_ENABLE_IPV4 + IDEMIP_ENABLE_IPV6) * 2048u))
#define IDEMIP_STATS_BORROW                                                                                            \
    (IDEMIP_STATS_CTX_BYTES + (IDEMIP_NETIF_COUNT << IDEMIP_STATS_IF_ENTRY_SHIFT) + IDEMIP_STATS_ICMP_BYTES)

// --- ip4_addr: RFC 791 sec 3.2, RFC 1122 sec 3.2.1.3, RFC 1112 sec 6.4 ---------------------------
// ip4_addr holds no table, so this region is the whole borrow and carries the operand block of
// ip4_addr.h as well as the context. The block is the three operand sets, the network, directed
// broadcast and host parts a netmask test reports, and the six octets RFC 1112 sec 6.4 maps a group
// onto: 56 octets. The context behind it is the mark clear leaves.
#ifndef IDEMIP_IP4_ADDR_CTX_BYTES
#define IDEMIP_IP4_ADDR_CTX_BYTES 96u
#endif
#define IDEMIP_IP4_ADDR_BORROW (IDEMIP_IP4_ADDR_CTX_BYTES)

// --- ip6_addr: RFC 4291 sec 2, RFC 4007 sec 5, sec 6 ---------------------------------------------
// ip6_addr holds no table either. The block is the four operand sets, the RFC 4007 sec 6 zone index,
// the sixteen octets of an RFC 4291 sec 2.7.1 solicited-node address, and the type, scope and flags
// a classify reports: 88 octets on a target with 8-octet pointers. The context behind it is the mark
// clear leaves.
#ifndef IDEMIP_IP6_ADDR_CTX_BYTES
#define IDEMIP_IP6_ADDR_CTX_BYTES 128u
#endif
#define IDEMIP_IP6_ADDR_BORROW (IDEMIP_IP6_ADDR_CTX_BYTES)

// --- ip6_select: RFC 6724 sec 2.1, sec 4, sec 5, sec 6 -------------------------------------------
// Four regions. A candidate entry is the address RFC 6724 sec 4 admits into the candidate set with
// its RFC 4007 zone and interface, plus the five flags sec 5 cannot derive from the address: the
// RFC 4862 deprecated state Rule 3 reads, the RFC 6275 home and care-of designations Rule 4 reads,
// the RFC 4941 temporary kind Rule 7 reads, and Rule 5.5's next-hop assignment. A destination entry
// is the address, its zone and interface, the candidate index sec 6 writes Source(D) as, Rule 1's
// unreachable flag and Rule 7's encapsulation flag. A policy entry is one row of the sec 2.1 table:
// "a longest-matching-prefix lookup table", holding the prefix, its length, Precedence(A), Label(A)
// and the optional zone index sec 2.1 lets a non-global row be qualified with. The order region is
// one octet per destination, the sorted positions sec 6 produces.
//
// The candidate set holds every address the node has, sec 4 recommending "the set of unicast
// addresses assigned to the interface that will be used to send to the destination" and allowing a
// router "unicast addresses assigned to any interface that forwards packets".
#ifndef IDEMIP_IP6_SELECT_SOURCES
#define IDEMIP_IP6_SELECT_SOURCES (IDEMIP_NETIF_COUNT * IDEMIP_IP6_ADDRESSES)
#endif
/** @brief Destinations one sec 6 sort orders, the list an address lookup returned. */
#ifndef IDEMIP_IP6_SELECT_DESTS
#define IDEMIP_IP6_SELECT_DESTS IDEMIP_DNS_ADDRESSES
#endif
EMBED_STATIC_ASSERT(IDEMIP_IP6_SELECT_DESTS >= IDEMIP_DNS_ADDRESSES,
                    "IDEMIP_IP6_SELECT_DESTS must have room for each address of a name");
/**
 * @brief Rows the sec 2.1 policy table holds, the nine default ones included.
 *
 * RFC 10076 sec 3.3 has a row for each unique local prefix that a router advertises, so the default has room for each
 * route and each prefix that the interfaces hold.
 */
#ifndef IDEMIP_IP6_SELECT_POLICIES
#if IDEMIP_ENABLE_IP6_KNOWN_LOCAL
#define IDEMIP_IP6_SELECT_POLICIES                                                                                     \
    (16u + (IDEMIP_NETIF_COUNT * (IDEMIP_ND6_NUM_ROUTES + IDEMIP_ND6_ROUTER_PREFIX_SLOTS)))
#else
#define IDEMIP_IP6_SELECT_POLICIES 16u
#endif
#endif
#ifndef IDEMIP_IP6_SELECT_SOURCE_ENTRY_SHIFT
#define IDEMIP_IP6_SELECT_SOURCE_ENTRY_SHIFT 5u
#endif
#ifndef IDEMIP_IP6_SELECT_DEST_ENTRY_SHIFT
#define IDEMIP_IP6_SELECT_DEST_ENTRY_SHIFT 5u
#endif
#ifndef IDEMIP_IP6_SELECT_POLICY_ENTRY_SHIFT
#define IDEMIP_IP6_SELECT_POLICY_ENTRY_SHIFT 5u
#endif
// Spans the operand block and the context together, as IDEMIP_PHY_BORROW does: ip6_select.h puts
// Ip6SelectIo at offset zero and the context behind it, and the assert in ip6_select.c fires naming
// this macro if the pair outgrows it. The block is the four operand sets and what a selection, a
// sort read and a sec 2.1 lookup report: 144 octets on a target with 8-octet pointers.
#ifndef IDEMIP_IP6_SELECT_CTX_BYTES
#define IDEMIP_IP6_SELECT_CTX_BYTES 192u
#endif
#define IDEMIP_IP6_SELECT_BORROW                                                                                       \
    (IDEMIP_IP6_SELECT_CTX_BYTES + (IDEMIP_IP6_SELECT_SOURCES << IDEMIP_IP6_SELECT_SOURCE_ENTRY_SHIFT) +               \
     (IDEMIP_IP6_SELECT_DESTS << IDEMIP_IP6_SELECT_DEST_ENTRY_SHIFT) +                                                 \
     (IDEMIP_IP6_SELECT_POLICIES << IDEMIP_IP6_SELECT_POLICY_ENTRY_SHIFT) +                                            \
     IDEMIP_ROUND_UP(IDEMIP_IP6_SELECT_DESTS, IDEMIP_ALIGN))
// --- pmtu4: RFC 1191 -----------------------------------------------------------------------------
// The estimate and the timestamp aging it are the routing table's, RFC 1191 sec 6.2 putting them "as
// a field in the routing table entries", so this unit holds no table: the region is the whole borrow
// and carries the operand block of pmtu4.h and the mark clear leaves. Table 7-1 of sec 7 is const
// and lives in rodata rather than in any borrow.

/** @brief Rows in RFC 1191 Table 7-1, "Common MTUs in the Internet": the Plateau column, as printed. */
#ifndef IDEMIP_PMTU4_PLATEAUS
#define IDEMIP_PMTU4_PLATEAUS 11u
#endif

/**
 * @brief RFC 1191 sec 3: milliseconds before an estimate is raised again.
 *
 * "An attempt to detect an increase (by sending a datagram larger than the current estimate) MUST
 * NOT be done less than 5 minutes after a Datagram Too Big message has been received for the given
 * destination... We recommend setting these timers at twice their minimum values (10 minutes and 2
 * minutes, respectively)." sec 6.3 states the same interval as "on the order of 10 minutes".
 */
#ifndef IDEMIP_PMTU4_INCREASE_MS
#define IDEMIP_PMTU4_INCREASE_MS 600000u
#endif

/**
 * @brief RFC 1191 sec 3: milliseconds before an estimate is raised again after a raise succeeded.
 *
 * The second of sec 3's two minimum intervals, "or less than 1 minute after a previous, successful
 * attempted increase", set at the recommended twice its minimum.
 */
#ifndef IDEMIP_PMTU4_RAISE_MS
#define IDEMIP_PMTU4_RAISE_MS 120000u
#endif

#ifndef IDEMIP_PMTU4_CTX_BYTES
#define IDEMIP_PMTU4_CTX_BYTES 72u
#endif
#define IDEMIP_PMTU4_BORROW (IDEMIP_PMTU4_CTX_BYTES)

EMBED_STATIC_ASSERT(
    IDEMIP_PMTU4_INCREASE_MS >= 300000u,
    "RFC 1191 sec 3: an increase attempt MUST NOT be made less than 5 minutes after a Datagram Too Big");
EMBED_STATIC_ASSERT(
    IDEMIP_PMTU4_RAISE_MS >= 60000u,
    "RFC 1191 sec 3: an increase attempt MUST NOT be made less than 1 minute after a previous increase");

// --- pmtu6: RFC 8201 ------------------------------------------------------------------------------
/**
 * @brief RFC 8201 sec 5.3: milliseconds before a path is probed for a larger PMTU.
 *
 * "When a PMTU value has not been decreased for a while (on the order of 10 minutes), it should
 * probe to find if a larger PMTU is supported." sec 4 floors it: an attempt "must not be done less
 * than 5 minutes after a Packet Too Big message has been received for the given path. The
 * recommended setting for this timer is twice its minimum value (10 minutes)." The value 0xFFFFFFFF is the
 * "infinity" of the note in sec 5.3.
 */
#ifndef IDEMIP_PMTU6_PROBE_MS
#define IDEMIP_PMTU6_PROBE_MS 600000u
#endif

EMBED_STATIC_ASSERT(IDEMIP_PMTU6_PROBE_MS >= 300000u,
                    "RFC 8201 sec 4: a probe must not be made less than 5 minutes after a Packet Too Big");

EMBED_STATIC_ASSERT((IDEMIP_PMTU4_CTX_BYTES & (IDEMIP_ALIGN - 1u)) == 0u,
                    "IDEMIP_PMTU4_CTX_BYTES must be a multiple of IDEMIP_ALIGN");

// --- the whole footprint -------------------------------------------------------------------------

/**
 * @brief Every borrow a per-interface unit takes, for one interface.
 *
 * phy, dma, nd6, acd, autoip, dhcp4 and dhcp6 hold state the RFC puts on one interface, so the
 * caller takes IDEMIP_NETIF_COUNT of each.
 *
 * dad, slaac and rdnss are the same: RFC 4862 sec 5 performs autoconfiguration "on a per-interface
 * basis", and RFC 8106 sec 6.1 refreshes a DNS Server List entry per interface. RFC 8781 sec 5.1 has the
 * prefixes of nat64 also per interface, and RFC 4861 sec 6.2.1 the variables of ra. RFC 1256 sec 4.1 has those of
 * irdp_router "For each multicast interface", and so has sec 5.1 those of irdp_host.
 */
#define IDEMIP_PER_NETIF_BORROW                                                                                        \
    (IDEMIP_PHY_BORROW + IDEMIP_DMA_BORROW + IDEMIP_ND6_BORROW + IDEMIP_ACD_BORROW + IDEMIP_AUTOIP_BORROW +            \
     IDEMIP_DHCP4_BORROW + IDEMIP_DHCP6_BORROW + IDEMIP_DAD_BORROW + IDEMIP_SLAAC_BORROW + IDEMIP_RDNSS_BORROW +       \
     IDEMIP_DNSSL_BORROW + IDEMIP_NAT64_BORROW + IDEMIP_RA_BORROW + IDEMIP_PD_PREFERRED_BORROW +                       \
     IDEMIP_IRDP_ROUTER_BORROW + IDEMIP_IRDP_HOST_BORROW + IDEMIP_NDP_BORROW + IDEMIP_IP4_CONFIG_BORROW +              \
     IDEMIP_IP6_CONFIG_BORROW)

/** @brief Every borrow a unit holding one table across all interfaces takes. */
#define IDEMIP_SHARED_BORROW                                                                                           \
    (IDEMIP_NETIF_BORROW + IDEMIP_LOOPIF_BORROW + IDEMIP_ARP_BORROW + IDEMIP_IP4_ROUTE_BORROW +                        \
     IDEMIP_IP4_FORWARD_BORROW + IDEMIP_IP6_FORWARD_BORROW + IDEMIP_IP4_REASS_BORROW + IDEMIP_IGMP_BORROW +            \
     IDEMIP_IP6_REASS_BORROW + IDEMIP_MLD6_BORROW + IDEMIP_ICMP_IN_BORROW + IDEMIP_ICMP6_IN_BORROW +                   \
     IDEMIP_ICMP_PROBE_BORROW + IDEMIP_RAW_PCB_BORROW + IDEMIP_UDP_PCB_BORROW + IDEMIP_TCP_PCB_BORROW +                \
     IDEMIP_TCP_IN_BORROW + IDEMIP_UDPLITE_BORROW + IDEMIP_TCP_OUT_BORROW + IDEMIP_TCP_ISN_BORROW +                    \
     IDEMIP_TCP_AO_BORROW + IDEMIP_IP4_FRAG_BORROW + IDEMIP_IP4_IDENT_BORROW + IDEMIP_IP6_FRAG_BORROW +                \
     IDEMIP_IP4_ADDR_BORROW + IDEMIP_IP6_ADDR_BORROW + IDEMIP_IP6_SELECT_BORROW + IDEMIP_PMTU4_BORROW +                \
     IDEMIP_VLAN_BORROW + IDEMIP_ETHIP6_BORROW + IDEMIP_DNS_BORROW + IDEMIP_RESOLVER_BORROW + IDEMIP_TIMEOUTS_BORROW + \
     IDEMIP_TICK_BORROW + IDEMIP_DISPATCH_BORROW + IDEMIP_OUTPUT_BORROW + IDEMIP_STATS_BORROW + IDEMIP_IID_BORROW +    \
     IDEMIP_FLOW6_BORROW + IDEMIP_IP6_IDENT_BORROW + IDEMIP_FORWARD_BORROW + IDEMIP_IP6_SUBNETS_BORROW +               \
     IDEMIP_UDP_OUT_BORROW + IDEMIP_UDP_GROUP_BORROW)

/**
 * @brief Every octet of .bss a full build takes, so the footprint is one number a reader can see.
 *
 * No figure is written here. A borrow changes whenever a unit's context or a count changes, so a
 * number in this comment goes stale the moment it is right, and one already had. Run
 * tools/idemip_sizes.c, which prints every term and the sum the compiler computed.
 *
 * The frame buffers are not in it, being the driver's storage rather than any borrow's, and
 * neither is the caller's own stack. IDEMIP_UDP_REASS_BORROW is not in it either: a caller takes one
 * for each socket that takes UDP fragments, so the count is the caller's.
 */
#define IDEMIP_TOTAL_BORROW (IDEMIP_SHARED_BORROW + (IDEMIP_NETIF_COUNT * IDEMIP_PER_NETIF_BORROW))

// ---------------------------------------------------------------------------
// The receive ring cannot starve
// ---------------------------------------------------------------------------

/**
 * @brief Receive descriptors every retaining unit can hold pinned at once.
 *
 * A retained frame stays in the buffer the DMA engine wrote it to, so the descriptor is not
 * returned to the ring until the unit holding it is done. Every one of these capacities is fixed
 * above, so the worst case is a number rather than a risk.
 *
 * The five terms are every table above whose entry holds a pinned receive descriptor. The loopback
 * frames are loopif's own region and the DNS names are the resolver's own, so neither pins one, and
 * the send-queue and listener tables face the transmit ring.
 */
#define IDEMIP_MAX_PINNED_FRAMES                                                                                       \
    (IDEMIP_IP4_REASS_FRAGS + IDEMIP_IP6_REASS_FRAGS + (IDEMIP_TCP_PCBS * IDEMIP_TCP_OOSEQ_SEGS) +                     \
     IDEMIP_ARP_PENDING + IDEMIP_ND6_PENDING)

// The tick holds one more, the frame that the caller reads, and the engine needs one to fill.
EMBED_STATIC_ASSERT(IDEMIP_RX_DESCRIPTORS > IDEMIP_MAX_PINNED_FRAMES + 1u,
                    "the receive ring starves when every retaining unit is full: raise IDEMIP_RX_DESCRIPTORS above "
                    "IDEMIP_MAX_PINNED_FRAMES by two, or lower a retention count");

EMBED_STATIC_ASSERT((IDEMIP_CACHE_LINE_BYTES & (IDEMIP_CACHE_LINE_BYTES - 1u)) == 0u,
                    "IDEMIP_CACHE_LINE_BYTES must be a power of two: a buffer stride rounds up to it with a mask");

EMBED_STATIC_ASSERT((IDEMIP_ALIGN & (IDEMIP_ALIGN - 1u)) == 0u, "IDEMIP_ALIGN must be a power of two");

EMBED_STATIC_ASSERT((IDEMIP_RX_DESCRIPTORS & (IDEMIP_RX_DESCRIPTORS - 1u)) == 0u,
                    "IDEMIP_RX_DESCRIPTORS must be a power of two: the ring index is a mask");

EMBED_STATIC_ASSERT((IDEMIP_TX_DESCRIPTORS & (IDEMIP_TX_DESCRIPTORS - 1u)) == 0u,
                    "IDEMIP_TX_DESCRIPTORS must be a power of two: the ring index is a mask");

// ---------------------------------------------------------------------------
// The borrow map holds together
// ---------------------------------------------------------------------------

EMBED_STATIC_ASSERT(IDEMIP_NETIF_COUNT >= 1u,
                    "IDEMIP_NETIF_COUNT must be at least one: every borrow above is an interface's");

// Every table starts right after its context and every entry after the one before it, so a context
// that is not a multiple of IDEMIP_ALIGN, or an entry narrower than it, misaligns the table.
EMBED_STATIC_ASSERT(
    ((IDEMIP_NETIF_CTX_BYTES | IDEMIP_LOOPIF_CTX_BYTES | IDEMIP_DMA_CTX_BYTES | IDEMIP_ARP_CTX_BYTES |
      IDEMIP_IP4_ROUTE_CTX_BYTES | IDEMIP_IP4_REASS_CTX_BYTES | IDEMIP_ACD_CTX_BYTES | IDEMIP_AUTOIP_CTX_BYTES |
      IDEMIP_IGMP_CTX_BYTES | IDEMIP_IP6_REASS_CTX_BYTES | IDEMIP_ND6_CTX_BYTES | IDEMIP_MLD6_CTX_BYTES |
      IDEMIP_RAW_PCB_CTX_BYTES | IDEMIP_UDP_PCB_CTX_BYTES | IDEMIP_UDPLITE_CTX_BYTES | IDEMIP_TCP_PCB_CTX_BYTES |
      IDEMIP_TCP_IN_CTX_BYTES | IDEMIP_TCP_OUT_CTX_BYTES | IDEMIP_TCP_ISN_CTX_BYTES | IDEMIP_TCP_AO_CTX_BYTES |
      IDEMIP_DHCP4_CTX_BYTES | IDEMIP_DHCP6_CTX_BYTES | IDEMIP_DNS_CTX_BYTES | IDEMIP_TIMEOUTS_CTX_BYTES |
      IDEMIP_TICK_CTX_BYTES | IDEMIP_DISPATCH_CTX_BYTES | IDEMIP_OUTPUT_CTX_BYTES | IDEMIP_STATS_CTX_BYTES |
      IDEMIP_IID_CTX_BYTES | IDEMIP_IID_BLOCK_BYTES | IDEMIP_FLOW6_CTX_BYTES | IDEMIP_FLOW6_BLOCK_BYTES |
      IDEMIP_IP4_IDENT_CTX_BYTES | IDEMIP_IP6_IDENT_CTX_BYTES | IDEMIP_UDP_OUT_CTX_BYTES |
      IDEMIP_UDP_OUT_PERMUTE_BYTES | IDEMIP_UDP_GROUP_CTX_BYTES | IDEMIP_UDP_GROUP_ROW_BYTES) &
     (IDEMIP_ALIGN - 1u)) == 0u,
    "every IDEMIP_*_CTX_BYTES must be a multiple of IDEMIP_ALIGN: a table starts at the end of its context");

EMBED_STATIC_ASSERT((1u << IDEMIP_IP4_REASS_HOLE_ENTRY_SHIFT) >= IDEMIP_ALIGN &&
                        (1u << IDEMIP_ND6_ROUTER_ENTRY_SHIFT) >= IDEMIP_ALIGN &&
                        (1u << IDEMIP_TIMEOUT_ENTRY_SHIFT) >= IDEMIP_ALIGN,
                    "the narrowest entry width must still be IDEMIP_ALIGN or wider: entry i sits at (i << SHIFT)");

// RFC 815 sizes the hole descriptor itself: two octets for hole.first, two for hole.last, two to
// thread the list, and two spare.
EMBED_STATIC_ASSERT((1u << IDEMIP_IP4_REASS_HOLE_ENTRY_SHIFT) >= 8u && (1u << IDEMIP_IP6_REASS_HOLE_ENTRY_SHIFT) >= 8u,
                    "a hole descriptor is eight octets (RFC 815): raise IDEMIP_IP4_REASS_HOLE_ENTRY_SHIFT");

// RFC 815 opens a datagram with one hole and each fragment adds at most one.
EMBED_STATIC_ASSERT(IDEMIP_IP4_REASS_HOLES >= IDEMIP_IP4_REASS_DATAGRAMS + IDEMIP_IP4_REASS_FRAGS &&
                        IDEMIP_IP6_REASS_HOLES >= IDEMIP_IP6_REASS_DATAGRAMS + IDEMIP_IP6_REASS_FRAGS,
                    "the hole list is short of one hole per datagram plus one per fragment (RFC 815)");

// RFC 1035 sec 2.3.4: "names 255 octets or less", and the terminator makes 256.
EMBED_STATIC_ASSERT(IDEMIP_DNS_NAME_MAX >= 256u, "IDEMIP_DNS_NAME_MAX is short of RFC 1035 sec 2.3.4's 255 octets");
EMBED_STATIC_ASSERT((IDEMIP_DNS_UNREAD_MS >= 1u) && (IDEMIP_DNS_UNREAD_MS < 0x80000000u),
                    "IDEMIP_DNS_UNREAD_MS must be less than half of the millisecond clock");
EMBED_STATIC_ASSERT((IDEMIP_DNS_PTRS >= 1u) && (IDEMIP_DNS_PTRS <= IDEMIP_DNS_QUERIES),
                    "IDEMIP_DNS_PTRS must be 1 to IDEMIP_DNS_QUERIES: each one is a question");
EMBED_STATIC_ASSERT((1u << IDEMIP_DNS_NAME_SHIFT) >= IDEMIP_DNS_NAME_MAX,
                    "the name region is narrower than IDEMIP_DNS_NAME_MAX: raise IDEMIP_DNS_NAME_SHIFT");

// RFC 9915 sec 11.1: at most 128 octets, behind a 2-octet type code.
EMBED_STATIC_ASSERT(IDEMIP_DHCP6_DUID_MAX >= 130u, "IDEMIP_DHCP6_DUID_MAX is short of RFC 9915 sec 11.1's 128 octets");

// dhcp4 keeps one address of each list and one route at least.
EMBED_STATIC_ASSERT((IDEMIP_DHCP4_DNS_MAX >= 1u) && (IDEMIP_DHCP4_NTP_MAX >= 1u) && (IDEMIP_DHCP4_ROUTE_MAX >= 1u),
                    "IDEMIP_DHCP4_DNS_MAX, IDEMIP_DHCP4_NTP_MAX and IDEMIP_DHCP4_ROUTE_MAX must each be 1 or more");
EMBED_STATIC_ASSERT((IDEMIP_DHCP4_FQDN_MAX >= 1u) && (IDEMIP_DHCP4_FQDN_MAX <= 255u),
                    "RFC 1035 sec 2.3.4: IDEMIP_DHCP4_FQDN_MAX must be 1..255");

// dhcp6 counts its RFC 5908 time sources in one octet.
EMBED_STATIC_ASSERT((IDEMIP_DHCP6_NTP_MAX >= 1u) && (IDEMIP_DHCP6_NTP_MAX <= 255u),
                    "IDEMIP_DHCP6_NTP_MAX is outside 1 to 255");

// RFC 6528 sec 3 feeds the PRF localip, localport, remoteip, remoteport and the key: 16, 2, 16, 2.
EMBED_STATIC_ASSERT(IDEMIP_TCP_ISN_SECRET_BYTES >= 16u,
                    "RFC 6528 sec 3: \"Key lengths of 128 bits should be adequate\"");
EMBED_STATIC_ASSERT(IDEMIP_TCP_ISN_BLOCK_BYTES >= 36u + IDEMIP_TCP_ISN_SECRET_BYTES,
                    "the connection-id block is short of RFC 6528 sec 3's inputs and the key");

// A looped frame is held in the borrow, so its region carries a whole one.
EMBED_STATIC_ASSERT((1u << IDEMIP_LOOPIF_FRAME_SHIFT) >= IDEMIP_DMA_FRAME_MAX,
                    "a loopback frame region is narrower than a frame: raise IDEMIP_LOOPIF_FRAME_SHIFT");

// A partial cache line invalidate discards whatever shares the line, so a buffer spans whole ones.
EMBED_STATIC_ASSERT((IDEMIP_DMA_BUF_STRIDE & (IDEMIP_CACHE_LINE_BYTES - 1u)) == 0u,
                    "IDEMIP_DMA_BUF_STRIDE must span whole cache lines");

// RFC 5227 sec 2.1.1 draws each probe delay from PROBE_MIN through PROBE_MAX.
EMBED_STATIC_ASSERT(IDEMIP_ACD_PROBE_MAX_MS > IDEMIP_ACD_PROBE_MIN_MS,
                    "RFC 5227 sec 1.1 puts PROBE_MAX above PROBE_MIN: the delay is drawn between them");

// One deadline per service, and every interface runs four of them.
EMBED_STATIC_ASSERT(IDEMIP_TIMEOUTS >= (IDEMIP_NETIF_COUNT * 4u),
                    "IDEMIP_TIMEOUTS is short of four deadlines per interface: ACD, AutoIP, DHCPv4 and DHCPv6");

// The two ICMP borrows carry an operand block and a context and no table, so each is its context
// width alone and that width stays a multiple of IDEMIP_ALIGN.
EMBED_STATIC_ASSERT(((IDEMIP_ICMP_IN_CTX_BYTES | IDEMIP_ICMP6_IN_CTX_BYTES) & (IDEMIP_ALIGN - 1u)) == 0u,
                    "IDEMIP_ICMP_IN_CTX_BYTES and IDEMIP_ICMP6_IN_CTX_BYTES must be multiples of IDEMIP_ALIGN");

#endif // IDEMIP_CONFIG_H
