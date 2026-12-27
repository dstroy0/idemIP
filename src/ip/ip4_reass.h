// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip4_reass.h
 * @brief IPv4 reassembly, RFC 791 sec 3.2 keyed by the RFC 815 hole descriptor list.
 *
 * RFC 791 sec 3.2 "An Example Reassembly Procedure": "For each datagram the buffer identifier is
 * computed as the concatenation of the source, destination, protocol, and identification fields",
 * which is what a datagram row here holds.
 *
 * RFC 815 replaces the bit table with holes. sec 2: "Each hole can be characterized by two numbers,
 * hole.first, the number of the first octet in the hole, and hole.last, the number of the last octet
 * in the hole", gathered in "the hole descriptor list". sec 3 opens a datagram with one hole, "the
 * entry which describes the datagram as being completely missing. In this case, hole.first equals
 * zero, and hole.last equals infinity", and step 8: "If the hole descriptor list is now empty, the
 * datagram is now complete."
 *
 * RFC 815 sec 4 puts each descriptor "in the first octets of the hole itself". Nothing here holds a
 * reassembly buffer: a fragment stays in the buffer the DMA engine wrote it to, with its receive
 * descriptor pinned, so the hole descriptors are their own table in the borrow and carry the thread
 * that section sizes two octets for.
 *
 * The deadline on a row is RFC 791 sec 3.2's timer: step (17) "TIMER <- MAX(TIMER,TTL)", step (19)
 * "timer expires: flush all reassembly with this BUFID", with IDEMIP_IP_REASS_MAXAGE_S as the "lower
 * bound on the reassembly waiting time" that section sets at 15 seconds.
 *
 * FRAGMENTS DO NOT OVERLAP HERE. A sender that fragmented one datagram produced disjoint pieces, so
 * two pieces claiming the same octet did not come from one datagram, and no reading of the pair is
 * the datagram. RFC 791 and RFC 815 both describe the arithmetic of filling holes and neither says
 * what to believe when two fragments disagree, which leaves a receiver to pick one - and picking is
 * RFC 1858 sec 3.2's overlapping fragment attack, where the piece that arrives second rewrites what
 * the first said, transport header included. This picks neither: a fragment wholly inside the holes
 * is taken, one that fills no hole is a duplicate and is dropped, and one that would do both
 * abandons the datagram. RFC 8200 sec 4.5 reaches the same disposition for IPv6, "reassembly of that
 * packet must be abandoned and all the fragments that have been received for that packet must be
 * discarded", and this holds the buffer identifier afterwards for the reason RFC 5722 sec 4 gives:
 * the discard covers "any constituent fragments, including those not yet received".
 */

#ifndef IDEMIP_IP4_REASS_H
#define IDEMIP_IP4_REASS_H

#include "src/ethernet/ethernet_defines.h"
#include "src/ip/ip4_security.h"
#include "src/ip/ipv4.h"
#include "src/ip/ipv4_defines.h"

#if IDEMIP_ENABLE_IPV4

EMBED_BEGIN_DECLS

/** @brief No row and no list link. Every index result and every list terminator reads this. */
#define IDEMIP_IP4_REASS_INDEX_NONE 0xFFu

/**
 * @brief What hole.last is set to before the last fragment arrives, RFC 815 sec 3.
 *
 * "hole.last equals infinity. (Infinity is presumably implemented by a very large integer, greater
 * than 576, of the implementor's choice.)" A datagram is at most RFC 791's Total Length, so the
 * largest octet number a hole can name is that less one, and the field is 16 bits wide.
 */
#define IDEMIP_IP4_REASS_INFINITY 0xFFFFu

/**
 * @brief What a datagram row is.
 *
 * RFC 791 sec 3.2 has three ends for a row: the fragments complete it, the timer runs out, or a whole
 * datagram flushes it. Each of them takes the row to RECLAIM. This adds a fourth, ABANDONED, for a
 * datagram whose fragments disagree about what its octets are, or that is longer than the caller has
 * room for. A row gives its descriptors back through reclaim, one for each call.
 */
EMBED_ENUM_BYTE(IdemIpIp4ReassState,
                IDEMIP_IP4_REASS_FREE = 0, ///< no datagram in this row
                IDEMIP_IP4_REASS_HOLDING,  ///< fragments are held and the hole list is not empty
                /**
                 * A fragment overlapped octets the row already held, or CE and Not-ECT met in the row (RFC 3168
                 * sec 5.3), so nothing more of this datagram is reassembled. The row keeps its buffer identifier until
                 * its deadline, so a further fragment of the same datagram cannot open a fresh one. Its pinned
                 * descriptors go back through reclaim at once.
                 */
                IDEMIP_IP4_REASS_ABANDONED,
                IDEMIP_IP4_REASS_RECLAIM, ///< done with, and its descriptors are waiting to be handed back
);

/**
 * @brief What hold takes: one fragment, where the engine left it.
 *
 * @c hdr points at the RFC 791 sec 3.1 header, from which the buffer identifier, the Fragment Offset,
 * the More Fragments flag and the Total Length are read. The octets are never copied out of the
 * engine's buffer, so what is held is @c desc, the descriptor keeping that buffer out of the ring.
 * The fragment that completes the datagram has the whole of it written at @c whole in the same call.
 */
typedef struct
{
    const embed_u8 *hdr; ///< the fragment's IPv4 header, in the pinned receive buffer
    embed_u8 *whole;     ///< where a datagram goes when it is complete, its header first
    embed_u16 whole_cap; ///< octets there. A datagram that is longer is abandoned
    embed_u16 desc;      ///< the pinned receive descriptor
    embed_u16 len;       ///< octets readable at @c hdr
#if IDEMIP_ENABLE_IP4_SECURITY
    Ip4SecurityLabel label; ///< its RFC 1108 label. Fragments with two labels are of two datagrams
#endif
} Ip4ReassHoldArgs;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * Not on the namespace. An entry is a function of @c work alone, so everything a call reads and
 * everything it reports lives in the bytes the caller owns.
 *
 * @var Ip4ReassIo::hold_args    the fragment hold takes in
 * @var Ip4ReassIo::now_ms       the millisecond clock the caller read before the call. Every deadline
 *                               this unit stamps and every age it compares comes from it.
 * @var Ip4ReassIo::status       what the call reports: OK, BUSY, or ERR
 * @var Ip4ReassIo::total_len    RFC 791 sec 3.2's TDL, the datagram's data length once the last
 *                               fragment has landed, and 0 until then
 * @var Ip4ReassIo::len          octets of data in the fragment that reclaim reports
 * @var Ip4ReassIo::desc         its pinned receive descriptor
 * @var Ip4ReassIo::index        the datagram row the call touched, or IDEMIP_IP4_REASS_INDEX_NONE
 * @var Ip4ReassIo::state        that row's state
 * @var Ip4ReassIo::complete     the hole descriptor list emptied on this call, RFC 815 sec 3 step 8, and the
 *                               whole datagram is at @ref Ip4ReassHoldArgs::whole. Its header is the one of the
 *                               first fragment, with the Total Length of the whole, no fragment field, and the
 *                               ECN codepoint of RFC 3168 sec 5.3
 * @var Ip4ReassIo::src          the Source Address of the datagram a tick timed out, which RFC 1122
 *                               sec 3.3.2 answers with an ICMP Time Exceeded: "the
 *                               partially-reassembled datagram MUST be discarded and an ICMP Time
 *                               Exceeded message sent to the source host". Zero for a row the sweep
 *                               retired that was abandoned rather than timed out: the message is owed
 *                               to reassembly that failed, in RFC 792's words, "due to missing
 *                               fragments", and an abandoned datagram was missing none.
 * @var Ip4ReassIo::frag_zero    fragment zero of that datagram was among the fragments held, which is
 *                               the condition sec 3.3.2 puts on sending it. Clear for an abandoned
 *                               row, for the same reason.
 * @var Ip4ReassIo::timed_out    the descriptor that reclaim reports is the first one of a row that the timer
 *                               ended. RFC 1122 sec 3.3.2 has the Time Exceeded carry the header that it holds
 */
typedef struct
{
    Ip4ReassHoldArgs hold_args;

    embed_u32 now_ms;
    embed_u32 until_ms;
    embed_u32 src;

    embed_u16 total_len;
    embed_u16 len;
    embed_u16 desc;
    IdemIpStatus status;
    IdemIpIp4ReassState state;
    embed_u8 index;
    embed_bool complete;
    embed_bool frag_zero;
    embed_bool timed_out;
} Ip4ReassIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------
// Every offset is a constant. An entry computes each region as the one pointer it was handed plus a
// compile-time offset, so nothing is derived at runtime. IDEMIP_IP4_REASS_CTX_BYTES covers everything
// outside the three tables, which is the operand block and this module's private context.

/** @brief The operand and result block. */
#define IDEMIP_IP4_REASS_OFF_IO 0u

/** @brief The private context, right behind the operand block. */
#define IDEMIP_IP4_REASS_OFF_CTX (IDEMIP_IP4_REASS_OFF_IO + IDEMIP_ROUND_UP(EMBED_SIZEOF(Ip4ReassIo), IDEMIP_ALIGN))

/** @brief IDEMIP_IP4_REASS_DATAGRAMS rows, one RFC 791 buffer identifier each. */
#define IDEMIP_IP4_REASS_OFF_DGRAM IDEMIP_IP4_REASS_CTX_BYTES

/** @brief IDEMIP_IP4_REASS_FRAGS held fragments, one pinned receive descriptor each. */
#define IDEMIP_IP4_REASS_OFF_FRAG                                                                                      \
    (IDEMIP_IP4_REASS_OFF_DGRAM + (IDEMIP_IP4_REASS_DATAGRAMS << IDEMIP_IP4_REASS_DATAGRAM_ENTRY_SHIFT))

/** @brief IDEMIP_IP4_REASS_HOLES hole descriptors, RFC 815 sec 2. */
#define IDEMIP_IP4_REASS_OFF_HOLE                                                                                      \
    (IDEMIP_IP4_REASS_OFF_FRAG + (IDEMIP_IP4_REASS_FRAGS << IDEMIP_IP4_REASS_FRAG_ENTRY_SHIFT))

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_IP4_REASS_IO(w) ((Ip4ReassIo *)(void *)((w) + IDEMIP_IP4_REASS_OFF_IO))

// A row index and a list link are one octet, so a count at or above the terminator is unaddressable.
EMBED_STATIC_ASSERT(IDEMIP_IP4_REASS_DATAGRAMS < IDEMIP_IP4_REASS_INDEX_NONE,
                    "IDEMIP_IP4_REASS_DATAGRAMS must stay below IDEMIP_IP4_REASS_INDEX_NONE: a row index is one octet");
EMBED_STATIC_ASSERT(IDEMIP_IP4_REASS_FRAGS < IDEMIP_IP4_REASS_INDEX_NONE,
                    "IDEMIP_IP4_REASS_FRAGS must stay below IDEMIP_IP4_REASS_INDEX_NONE: a list link is one octet");
EMBED_STATIC_ASSERT(IDEMIP_IP4_REASS_HOLES < IDEMIP_IP4_REASS_INDEX_NONE,
                    "IDEMIP_IP4_REASS_HOLES must stay below IDEMIP_IP4_REASS_INDEX_NONE: a list link is one octet");

// RFC 791's Total Length is 16 bits, so the last octet a hole can name is inside a 16-bit field.
EMBED_STATIC_ASSERT(IDEMIP_IP4_REASS_INFINITY >= IDEMIP_IP4_TOTAL_LEN_MAX - 1u,
                    "RFC 815 sec 3 opens a hole reaching to infinity: it must reach the last octet RFC 791 allows");

/**
 * @brief The reassembler.
 *
 *   Ip4Reass.clear(work);
 *   IDEMIP_IP4_REASS_IO(work)->now_ms = tick_ms;
 *   IDEMIP_IP4_REASS_IO(work)->hold_args.hdr = frame + IDEMIP_ETH_HDR_LEN;
 *   IDEMIP_IP4_REASS_IO(work)->hold_args.desc = desc;
 *   IDEMIP_IP4_REASS_IO(work)->hold_args.len = len;
 *   IDEMIP_IP4_REASS_IO(work)->hold_args.whole = buffer;
 *   IDEMIP_IP4_REASS_IO(work)->hold_args.whole_cap = EMBED_SIZEOF(buffer);
 *   Ip4Reass.hold(work);
 *   if (IDEMIP_IP4_REASS_IO(work)->complete) { ... the datagram is at hold_args.whole ... }
 *
 * @c work is IDEMIP_IP4_REASS_BORROW bytes the CALLER took, at an address it knows. It is
 * not held past the call, so nothing here aliases it. How those bytes are carved
 * is this module's and is never named here beyond the map above. The borrow IS the reassembler, so
 * two of them are two borrows and share not one byte.
 *
 * Every member is `const`, and the struct holds no mutable state, so this symbol lives in rodata and
 * the module occupies no RAM of its own.
 *
 * Nothing here blocks. An entry that cannot finish now reports IDEMIP_BUSY and returns, and the
 * caller comes back on a later tick. A borrow that clear has not run on is refused.
 *
 * Every held fragment pins a receive descriptor, and IDEMIP_MAX_PINNED_FRAMES counts
 * IDEMIP_IP4_REASS_FRAGS of them, so a descriptor is handed back through reclaim rather than dropped.
 *
 * @var Ip4ReassNs::clear   zero the context and all three tables, and mark the borrow usable
 * @var Ip4ReassNs::hold    take one fragment into its datagram's row, running the RFC 815 sec 3
 *                          eight steps over the hole list, and raising the row's deadline the way
 *                          RFC 791 sec 3.2 step (17) does, "TIMER <- MAX(TIMER,TTL)". The fragment that
 *                          completes the datagram writes the whole of it and ends the row. BUSY when no
 *                          row or no fragment slot is free, which the timeout sweep frees. ERR when
 *                          the fragment is not taken: it is octets the row already holds, it
 *                          contradicts the last fragment's total length, or it overlaps - see
 *                          IDEMIP_IP4_REASS_ABANDONED, whose state @ref Ip4ReassIo::state reports.
 *                          The caller unpins the descriptor in every ERR case, since nothing here
 *                          took it.
 * @var Ip4ReassNs::reclaim one pinned descriptor of a row that is complete, abandoned, flushed or timed
 *                          out, to hand back to the ring. BUSY when none is waiting.
 * @var Ip4ReassNs::tick    time out rows older than IDEMIP_IP_REASS_MAXAGE_S, RFC 791 sec 3.2 step
 *                          (19), which is also what retires an abandoned row and frees the buffer
 *                          identifier it held. BUSY when the sweep found nothing.
 * @var Ip4ReassNs::wait    the milliseconds from @ref Ip4ReassIo::now_ms to the next work of tick or of reclaim, into
 *                          @ref Ip4ReassIo::until_ms: 0 for work that is due, and IDEMIP_TIMEOUT_FOREVER for none
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const hold)(embed_u8 *work);
    void (*const reclaim)(embed_u8 *work);
    void (*const tick)(embed_u8 *work);
    void (*const wait)(embed_u8 *work);
} Ip4ReassNs;

// What the table binds. Each takes the one borrow and nothing else: everything an
// entry reads is an operand in the block at offset zero, or a region of the borrow
// at a fixed offset.
void idemip_ip4_reass_clear(embed_u8 *work);
void idemip_ip4_reass_hold(embed_u8 *work);
void idemip_ip4_reass_reclaim(embed_u8 *work);
void idemip_ip4_reass_tick(embed_u8 *work);
void idemip_ip4_reass_wait(embed_u8 *work);

/**
 * @brief The one symbol this module exports. Immutable, so it costs no RAM.
 *
 * Aggregate-initialized HERE rather than declared `extern` against a definition in the .c. A
 * `const` object whose initializer every translation unit can see is a compile-time fact, so
 * `Ip4Reass.entry(w)` resolves to a named function and becomes a direct call, and the table itself is
 * read by nothing at run time and is not emitted. An `extern` table leaves the call indirect: the
 * caller loads the pointer and branches through it, because nothing at the call site says what it
 * holds.
 */
EMBED_TABLE_STORAGE Ip4ReassNs Ip4Reass EMBED_UNUSED = {.clear = idemip_ip4_reass_clear,
                                                        .hold = idemip_ip4_reass_hold,
                                                        .reclaim = idemip_ip4_reass_reclaim,
                                                        .tick = idemip_ip4_reass_tick,
                                                        .wait = idemip_ip4_reass_wait};
EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4

#endif // IDEMIP_IP4_REASS_H
