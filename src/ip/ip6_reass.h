// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip6_reass.h
 * @brief IPv6 reassembly, RFC 8200 sec 4.5: fragments in, one original packet out.
 *
 * A held fragment stays in the buffer the DMA engine wrote it to, so the entry holds the receive
 * descriptor rather than a copy. RFC 8200 sec 4.5 matches fragments by "the same IPv6 Source
 * Address, IPv6 Destination Address, and Fragment Identification", and abandons a packet whose
 * fragments have not all arrived within 60 seconds of the first.
 *
 * The Fragment header fields themselves are in ipv6.h. Nothing here parses one.
 */

#ifndef IDEMIP_IP6_REASS_H
#define IDEMIP_IP6_REASS_H

#include "src/ip/ipv6.h"

#if IDEMIP_ENABLE_IPV6

EMBED_BEGIN_DECLS

/** @brief No datagram, no fragment. Every index in this contract reads this when it names none. */
#define IDEMIP_IP6_REASS_NONE 0xFFu

/**
 * @brief What RFC 8200 sec 4.5 says to answer a fragment with.
 *
 * The section lists five error conditions. Four name the ICMP message to send and where its Pointer
 * points; the fifth, overlap, says "no ICMP error messages should be sent".
 */
EMBED_ENUM_BYTE(IdemIpIp6ReassError,
                IDEMIP_IP6_REASS_ERR_NONE = 0,     ///< nothing to answer
                IDEMIP_IP6_REASS_ERR_TIMEOUT,      ///< "ICMP Time Exceeded -- Fragment Reassembly Time Exceeded"
                IDEMIP_IP6_REASS_ERR_PAYLOAD_LEN,  ///< Parameter Problem, Code 0, pointing at Payload Length
                IDEMIP_IP6_REASS_ERR_FRAG_OFFSET,  ///< Parameter Problem, Code 0, pointing at Fragment Offset
                IDEMIP_IP6_REASS_ERR_HEADER_CHAIN, ///< Parameter Problem, Code 3, Pointer zero
                IDEMIP_IP6_REASS_ERR_OVERLAP,      ///< abandoned, and "no ICMP error messages should be sent"
                IDEMIP_IP6_REASS_ERR_ECN,          ///< abandoned for RFC 3168 sec 5.3, with no ICMP message
);

/**
 * @brief What a fragment arrival takes.
 *
 * @var Ip6ReassInputArgs::pkt      the IPv6 header of the fragment packet, where the engine left it
 * @var Ip6ReassInputArgs::len      octets readable at @p pkt
 * @var Ip6ReassInputArgs::frag_hdr octets from @p pkt to the sec 4.5 Fragment header
 * @var Ip6ReassInputArgs::now_ms   the millisecond clock, which starts the sec 4.5 60-second bound
 * @var Ip6ReassInputArgs::desc     the receive descriptor pinned while this fragment is held
 * @var Ip6ReassInputArgs::whole    where a packet goes when it is complete, its IPv6 header first
 * @var Ip6ReassInputArgs::whole_cap octets there. A packet that is longer is abandoned
 */
typedef struct
{
    const embed_u8 *pkt;
    embed_word len;
    embed_word frag_hdr;
    embed_u8 *whole;
    embed_word whole_cap;
    embed_u32 now_ms;
    embed_u16 desc;
} Ip6ReassInputArgs;

/** @brief What a sweep takes: the millisecond clock the deadlines are compared against. */
typedef struct
{
    embed_u32 now_ms;
} Ip6ReassTickArgs;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * Not on the namespace. An entry is a function of @c work alone, so everything a call reads and
 * everything it reports lives in the bytes the caller owns.
 *
 * @var Ip6ReassIo::input_args  the arriving fragment
 * @var Ip6ReassIo::tick_args   the clock a sweep ages against
 * @var Ip6ReassIo::status      what the call reports: OK, BUSY, or ERR
 * @var Ip6ReassIo::err         the sec 4.5 error the caller answers the fragment with
 * @var Ip6ReassIo::complete    every fragment of the datagram has arrived, and the whole packet is at
 *                              @ref Ip6ReassInputArgs::whole. It has the Per-Fragment headers of the first
 *                              fragment, no Fragment header, and the ECN codepoint of RFC 3168 sec 5.3
 * @var Ip6ReassIo::datagram    the datagram the call touched, or IDEMIP_IP6_REASS_NONE
 * @var Ip6ReassIo::frag_count  fragments the datagram holds
 * @var Ip6ReassIo::next_hdr    Next Header of the Fragment header of the offset-zero fragment,
 *                              which sec 4.5 makes the reassembled packet's
 * @var Ip6ReassIo::total_len   Payload Length of the reassembled packet, by the sec 4.5 formula
 * @var Ip6ReassIo::desc        the pinned descriptor that reclaim reports
 * @var Ip6ReassIo::len         octets of fragment data in it
 * @var Ip6ReassIo::timed_out   that descriptor holds the first fragment of a packet that the timer ended, which
 *                              sec 4.5 answers with a Time Exceeded
 */
typedef struct
{
    Ip6ReassInputArgs input_args;
    Ip6ReassTickArgs tick_args;

    IdemIpStatus status;
    embed_u32 until_ms;
    IdemIpIp6ReassError err;
    embed_bool complete;
    embed_bool timed_out;
    embed_u8 datagram;
    embed_u8 frag_count;
    embed_u8 next_hdr;
    embed_u16 total_len;
    embed_u16 desc;
    embed_u16 len;
} Ip6ReassIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------
// Every offset is a constant. An entry computes each region as the one pointer it was handed plus a
// compile-time offset, so nothing is derived at runtime. The region types are this module's; only
// the map is public.

// IDEMIP_IP6_REASS_CTX_BYTES spans the operand block and the context together, the way
// IDEMIP_PHY_BORROW covers both, so the tables start at a constant that no growth in either moves.

#define IDEMIP_IP6_REASS_OFF_IO 0u ///< the operand and result block
#define IDEMIP_IP6_REASS_OFF_CTX (IDEMIP_IP6_REASS_OFF_IO + IDEMIP_ROUND_UP(EMBED_SIZEOF(Ip6ReassIo), IDEMIP_ALIGN))
#define IDEMIP_IP6_REASS_OFF_DATAGRAMS (IDEMIP_IP6_REASS_OFF_IO + IDEMIP_IP6_REASS_CTX_BYTES)
#define IDEMIP_IP6_REASS_OFF_FRAGS                                                                                     \
    (IDEMIP_IP6_REASS_OFF_DATAGRAMS + (IDEMIP_IP6_REASS_DATAGRAMS << IDEMIP_IP6_REASS_DATAGRAM_ENTRY_SHIFT))
#define IDEMIP_IP6_REASS_OFF_HOLES                                                                                     \
    (IDEMIP_IP6_REASS_OFF_FRAGS + (IDEMIP_IP6_REASS_FRAGS << IDEMIP_IP6_REASS_FRAG_ENTRY_SHIFT))
#define IDEMIP_IP6_REASS_OFF_END                                                                                       \
    (IDEMIP_IP6_REASS_OFF_HOLES + (IDEMIP_IP6_REASS_HOLES << IDEMIP_IP6_REASS_HOLE_ENTRY_SHIFT))

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_IP6_REASS_IO(w) ((Ip6ReassIo *)(void *)((w) + IDEMIP_IP6_REASS_OFF_IO))

/**
 * @brief The reassembler, RFC 8200 sec 4.5.
 *
 *   Ip6Reass.clear(work);
 *   IDEMIP_IP6_REASS_IO(work)->input_args.pkt = ip6;
 *   IDEMIP_IP6_REASS_IO(work)->input_args.len = ip6_len;
 *   IDEMIP_IP6_REASS_IO(work)->input_args.frag_hdr = chain.frag_hdr;
 *   IDEMIP_IP6_REASS_IO(work)->input_args.desc = desc;
 *   IDEMIP_IP6_REASS_IO(work)->input_args.now_ms = now;
 *   IDEMIP_IP6_REASS_IO(work)->input_args.whole = buffer;
 *   IDEMIP_IP6_REASS_IO(work)->input_args.whole_cap = EMBED_SIZEOF(buffer);
 *   Ip6Reass.input(work);
 *
 * @c work is IDEMIP_IP6_REASS_BORROW bytes the CALLER took, at an address it knows. It is
 * not held past the call, so nothing here aliases it. The borrow IS the
 * instance, so two reassemblers are two borrows and share not one byte.
 *
 * A borrow is refused until @ref Ip6ReassNs::clear has run on it: clear zeroes every region above
 * and leaves one nonzero octet in the context region, the mark that says these bytes are this
 * module's. It does not touch the operand block.
 *
 * Nothing here blocks. A table with no free slot reports IDEMIP_BUSY, since a slot frees when a
 * datagram completes or times out. A fragment sec 4.5 says to discard reports IDEMIP_ERR with
 * @ref Ip6ReassIo::err naming the ICMP answer.
 *
 * @var Ip6ReassNs::clear   zero the context and the three tables, and mark the borrow cleared
 * @var Ip6ReassNs::input   file an arriving fragment, reporting the sec 4.5 error. The fragment that completes
 *                          the packet writes the whole of it and ends the entry
 * @var Ip6ReassNs::reclaim one pinned descriptor of a packet that is complete, abandoned or timed out, to hand
 *                          back to the ring. BUSY when none is waiting
 * @var Ip6ReassNs::tick    end one packet past the sec 4.5 60-second bound. BUSY when the sweep found none
 * @var Ip6ReassNs::wait      the milliseconds from @ref Ip6ReassTickArgs::now_ms to the next work of tick or of
 * reclaim, into
 *                         @ref Ip6ReassIo::until_ms: 0 for work that is due, and IDEMIP_TIMEOUT_FOREVER for none
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const input)(embed_u8 *work);
    void (*const reclaim)(embed_u8 *work);
    void (*const tick)(embed_u8 *work);
    void (*const wait)(embed_u8 *work);
} Ip6ReassNs;

// What the table binds. Each takes the one borrow and nothing else: everything an
// entry reads is an operand in the block at offset zero, or a region of the borrow
// at a fixed offset.
void idemip_ip6_reass_clear(embed_u8 *work);
void idemip_ip6_reass_input(embed_u8 *work);
void idemip_ip6_reass_reclaim(embed_u8 *work);
void idemip_ip6_reass_tick(embed_u8 *work);
void idemip_ip6_reass_wait(embed_u8 *work);

/**
 * @brief The one symbol this module exports. Immutable, so it costs no RAM.
 *
 * Aggregate-initialized HERE rather than declared `extern` against a definition in the .c. A
 * `const` object whose initializer every translation unit can see is a compile-time fact, so
 * `Ip6Reass.entry(w)` resolves to a named function and becomes a direct call, and the table itself is
 * read by nothing at run time and is not emitted. An `extern` table leaves the call indirect: the
 * caller loads the pointer and branches through it, because nothing at the call site says what it
 * holds.
 */
EMBED_TABLE_STORAGE Ip6ReassNs Ip6Reass EMBED_UNUSED = {.clear = idemip_ip6_reass_clear,
                                                        .input = idemip_ip6_reass_input,
                                                        .reclaim = idemip_ip6_reass_reclaim,
                                                        .tick = idemip_ip6_reass_tick,
                                                        .wait = idemip_ip6_reass_wait};
EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6

#endif // IDEMIP_IP6_REASS_H
