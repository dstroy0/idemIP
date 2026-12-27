// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file udp_reass.h
 * @brief The reassembly of the UDP fragments of one socket, RFC 9868 sec 11.4.
 *
 * A fragment is a datagram with no user data and a FRAG option. udp_options.h reads it, and this unit puts its data in
 * a row of the borrow. The last fragment to come completes the original datagram, with its header and its own options.
 *
 * RFC 9868 sec 11.4: "UDP reassembly space limits SHOULD NOT be computed as a shared resource across multiple sockets",
 * so each socket that takes fragments has a borrow of its own.
 *
 * No failure here sends an ICMP error, and none gives a datagram to the application. Sec 11.4 requires both.
 */

#ifndef IDEMIP_UDP_REASS_H
#define IDEMIP_UDP_REASS_H

#include "src/udp/udp_options.h"

#if IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_UDP_OPTIONS

EMBED_BEGIN_DECLS

/** @brief No row. Each index below is a row of the borrow, so this names none of them. */
#define IDEMIP_UDP_REASS_NONE 0xFFu

/** @brief The octets of an address in an operand. An IPv4 address is the first four of them. */
#define IDEMIP_UDP_REASS_ADDR_BYTES 16u

/** @brief What a row is. */
EMBED_ENUM_BYTE(IdemIpUdpReassState,
                IDEMIP_UDP_REASS_FREE = 0, ///< no datagram in this row
                IDEMIP_UDP_REASS_HOLDING,  ///< some fragments of a datagram are here
                IDEMIP_UDP_REASS_COMPLETE, ///< the datagram is whole, and stays until its release
                /** The fragments cannot make one datagram. The row keeps the Identification until its deadline, so the
                 *  fragments that come later do not start the datagram again. */
                IDEMIP_UDP_REASS_ABANDONED, );

/**
 * @brief What hold takes: one fragment.
 *
 * RFC 9868 sec 11.4 has the two addresses, the two ports and the Identification name the original datagram.
 *
 * @var UdpReassHoldArgs::udp        the UDP header of the fragment, with its checksum verified
 * @var UdpReassHoldArgs::options    what @c udp_options.read gave for it
 * @var UdpReassHoldArgs::src        its source address, in network order
 * @var UdpReassHoldArgs::dst        its destination address, in network order
 * @var UdpReassHoldArgs::now_ms     the millisecond clock that the deadline starts from
 * @var UdpReassHoldArgs::ip_version 4 or 6
 * @var UdpReassHoldArgs::netif      the interface it came from, as two links can have one link-local address
 * @var UdpReassHoldArgs::unsafe     read gave IDEMIP_UDP_OPTIONS_UNSAFE_FRAGMENT, which abandons the datagram (sec 12)
 */
typedef struct
{
    const embed_u8 *udp;
    const UdpOptions *options;
    const embed_u8 *src;
    const embed_u8 *dst;
    embed_u32 now_ms;
    embed_u8 ip_version;
    embed_u8 netif;
    embed_bool unsafe;
} UdpReassHoldArgs;

/** @brief What release takes: the row of a datagram that the caller is done with. */
typedef struct
{
    embed_u8 index;
} UdpReassReleaseArgs;

/** @brief What a tick takes: the clock that each deadline is compared against. */
typedef struct
{
    embed_u32 now_ms;
} UdpReassTickArgs;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * @var UdpReassIo::hold_args    the fragment that a hold takes
 * @var UdpReassIo::release_args the row that a release frees
 * @var UdpReassIo::tick_args    the clock of a tick
 * @var UdpReassIo::udp          the whole datagram, from its UDP header, in the borrow. Its Length is the RDOS and its
 *                               checksum is zero, as @c udp_options.read takes it. EMBED_NULL before that
 * @var UdpReassIo::options      the options of the fragments together: the least MDS and MRDS, the newest REQ and RES,
 *                               and the highest value of each timestamp (RFC 9868 sec 11.5 to sec 11.8). The options of
 *                               the datagram are not in it. Set with @c udp
 * @var UdpReassIo::tsval_min    the lowest TSval of the fragments, as sec 11.8 has both ends reported. Zero for none
 * @var UdpReassIo::tsecr_min    the lowest TSecr of the fragments. Zero for none
 * @var UdpReassIo::len          the octets at @c udp, with the surplus area of the datagram
 * @var UdpReassIo::until_ms     what a wait reports: the milliseconds to the next row that a tick frees, or
 *                               IDEMIP_TIMEOUT_FOREVER
 * @var UdpReassIo::status       what the call reports: OK, BUSY, or ERR
 * @var UdpReassIo::state        the state of the row
 * @var UdpReassIo::index        the row, or IDEMIP_UDP_REASS_NONE
 * @var UdpReassIo::expired      the rows that a tick freed
 */
typedef struct
{
    UdpReassHoldArgs hold_args;
    UdpReassReleaseArgs release_args;
    UdpReassTickArgs tick_args;

    const embed_u8 *udp;
    UdpOptions options;
    embed_u32 tsval_min;
    embed_u32 tsecr_min;
    embed_u32 until_ms;
    embed_u16 len;
    IdemIpStatus status;
    IdemIpUdpReassState state;
    embed_u8 index;
    embed_u8 expired;
} UdpReassIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------
// IDEMIP_UDP_REASS_CTX_BYTES spans the operand block and the context together, so the rows start at a constant. Each
// row is its state, then the ranges that it holds, then the octets of its datagram.

#define IDEMIP_UDP_REASS_OFF_IO 0u ///< the operand and result block
#define IDEMIP_UDP_REASS_OFF_CTX (IDEMIP_UDP_REASS_OFF_IO + IDEMIP_ROUND_UP(EMBED_SIZEOF(UdpReassIo), IDEMIP_ALIGN))
#define IDEMIP_UDP_REASS_OFF_ROWS (IDEMIP_UDP_REASS_OFF_IO + IDEMIP_UDP_REASS_CTX_BYTES)
#define IDEMIP_UDP_REASS_OFF_END (IDEMIP_UDP_REASS_OFF_ROWS + (IDEMIP_UDP_REASS_DATAGRAMS * IDEMIP_UDP_REASS_STRIDE))

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_UDP_REASS_IO(w) ((UdpReassIo *)(void *)((w) + IDEMIP_UDP_REASS_OFF_IO))

/**
 * @brief The reassembler of one socket.
 *
 *   UdpReass.clear(work);
 *   verdict = udp_options.read(&(UdpOptionsReadArgs){.udp = udp, .len = ip_payload_len}, &options);
 *   IDEMIP_UDP_REASS_IO(work)->hold_args = (UdpReassHoldArgs){.udp = udp, .options = &options, ...};
 *   UdpReass.hold(work);
 *   if (IDEMIP_UDP_REASS_IO(work)->state == IDEMIP_UDP_REASS_COMPLETE) { ... udp_options.read with .reassembled ... }
 *   IDEMIP_UDP_REASS_IO(work)->release_args.index = IDEMIP_UDP_REASS_IO(work)->index;
 *   UdpReass.release(work);
 *
 * @c work is IDEMIP_UDP_REASS_BORROW bytes that the CALLER took. The MRDS option to send has the size
 * IDEMIP_UDP_REASS_BYTES and the segs IDEMIP_UDP_REASS_FRAGS.
 *
 * @var UdpReassNs::clear   free each row, and mark the borrow cleared
 * @var UdpReassNs::hold    take one fragment. OK when its data is in a row, and the state COMPLETE says that the
 * datagram is whole. BUSY when each row has another datagram. ERR when the fragment is discarded: an exact duplicate
 * leaves the state as it was. One that overlaps, that is past the end or the size of the row, or that is one too many,
 * gives the state ABANDONED
 * @var UdpReassNs::release free a row
 * @var UdpReassNs::tick    free the rows whose IDEMIP_UDP_REASS_MAXAGE_MS is over. A whole datagram stays. BUSY when
 *                          there are none
 * @var UdpReassNs::wait    the milliseconds from the clock of tick_args to the next row that a tick frees
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const hold)(embed_u8 *work);
    void (*const release)(embed_u8 *work);
    void (*const tick)(embed_u8 *work);
    void (*const wait)(embed_u8 *work);
} UdpReassNs;

void idemip_udp_reass_clear(embed_u8 *work);
void idemip_udp_reass_hold(embed_u8 *work);
void idemip_udp_reass_release(embed_u8 *work);
void idemip_udp_reass_tick(embed_u8 *work);
void idemip_udp_reass_wait(embed_u8 *work);

/** @brief The one symbol this module exports. It is constant, so it costs no RAM. */
EMBED_TABLE_STORAGE UdpReassNs UdpReass EMBED_UNUSED = {.clear = idemip_udp_reass_clear,
                                                        .hold = idemip_udp_reass_hold,
                                                        .release = idemip_udp_reass_release,
                                                        .tick = idemip_udp_reass_tick,
                                                        .wait = idemip_udp_reass_wait};

EMBED_STATIC_ASSERT(IDEMIP_UDP_REASS_DATAGRAMS >= 1u && IDEMIP_UDP_REASS_DATAGRAMS < IDEMIP_UDP_REASS_NONE,
                    "IDEMIP_UDP_REASS_DATAGRAMS must be 1 to 254: a row index is one octet, and 255 names none");
EMBED_STATIC_ASSERT(IDEMIP_UDP_REASS_FRAGS >= IDEMIP_UDP_MRDS_SEGS && IDEMIP_UDP_REASS_FRAGS <= 255u,
                    "RFC 9868 sec 11.6: MRDS segs is one octet, and its least value is 2");
EMBED_STATIC_ASSERT(IDEMIP_UDP_REASS_BYTES >= (IDEMIP_ENABLE_IPV4 ? IDEMIP_UDP_MRDS_IP4 : IDEMIP_UDP_MRDS_IP6) &&
                        IDEMIP_UDP_REASS_BYTES <= 65535u,
                    "RFC 9868 sec 11.6: MRDS size is 16 bits, and its least value is 2926 for IPv4 and 2886 for IPv6");
EMBED_STATIC_ASSERT(IDEMIP_UDP_REASS_MAXAGE_MS <= 120000u,
                    "RFC 9868 sec 11.4: the default reassembly timeout is no more than 2 minutes");

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_UDP_OPTIONS

#endif // IDEMIP_UDP_REASS_H
