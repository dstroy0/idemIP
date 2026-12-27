// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file udp_out.h
 * @brief One user datagram from a binding to the send path: its header, its checksum, its options and its fragments.
 *
 * The binding of udp_pcb.h gives the source port, the addresses, the Type of Service and the Time to Live. The send
 * path of output.h gives the source address and the MTU of the path. This unit does the rest of RFC 768, and of
 * RFC 3828 for a UDP-Lite binding.
 *
 * RFC 9868 sec 15 has the send function "indicate the options to be added to the corresponding sent datagram". The
 * options go behind the user data, in the buffer of the caller. A datagram that is longer than the path takes goes in
 * the UDP fragments of sec 11.4 where the caller asks for them, and in IP fragments where not.
 *
 * Nothing here blocks. BUSY says that the send path has no room now, and a resume goes on from there.
 */

#ifndef IDEMIP_UDP_OUT_H
#define IDEMIP_UDP_OUT_H

#include "src/idemip_config.h"

#if IDEMIP_RUNS_UDP_OUTPUT

#include "src/core/output.h"
#include "src/permute.h"
#include "src/udp/udp_options.h"

EMBED_BEGIN_DECLS

/**
 * @brief What a bind takes: the units that a datagram goes through.
 *
 * @var UdpOutBindArgs::output  the send path
 * @var UdpOutBindArgs::udp_pcb the bindings
 * @var UdpOutBindArgs::udplite the checksum of RFC 3828, or null, and a UDP-Lite binding then sends nothing
 * @var UdpOutBindArgs::key     IDEMIP_PERMUTE_KEY_BYTES unpredictable octets (RFC 4086) for the Identification of the
 *                              UDP fragments, which the bind copies. Null for a program that sends none
 */
typedef struct
{
    embed_u8 *output;
    embed_u8 *udp_pcb;
    embed_u8 *udplite;
#if IDEMIP_ENABLE_UDP_OPTIONS
    const embed_u8 *key;
#endif
} UdpOutBindArgs;

/**
 * @brief What a send takes. A zero is the usual value of each member after @c cap.
 *
 * @var UdpOutSendArgs::buf      the datagram: IDEMIP_UDP_HDR_LEN octets of room, then the user data, then room for the
 *                               options. The unit writes the header and the options. After BUSY, the octets stay as
 *                               they are until a resume reports OK or ERR
 * @var UdpOutSendArgs::cap      the octets at @c buf
 * @var UdpOutSendArgs::len      the octets of user data
 * @var UdpOutSendArgs::pcb      the binding, which has its port from a bind
 * @var UdpOutSendArgs::dst      the destination, 4 octets or 16 in network order, or null for the address and the port
 *                               of the connect
 * @var UdpOutSendArgs::port     the Destination Port. A send with no @c dst does not read it
 * @var UdpOutSendArgs::min_len  the least octets of the IP payload. RFC 9868 sec 15 fills the rest with zeros behind
 *                               the options, for a probe of the path MTU
 * @var UdpOutSendArgs::max_fragment the most octets of the IP payload of one UDP fragment, "e.g., as discovered by
 *                               DPLPMTUD", or 0 for what the path takes
 * @var UdpOutSendArgs::mrds     the MRDS size that the peer sent, or 0 for none. RFC 9868 sec 11.6 has the least value
 *                               for a peer that sent none
 * @var UdpOutSendArgs::mrds_segs its MRDS segs, or 0 for none
 * @var UdpOutSendArgs::options  the options of the datagram, or null
 * @var UdpOutSendArgs::fragment_options the options of each fragment, or null. An APC is not one of them, as a fragment
 *                               has no user data
 * @var UdpOutSendArgs::fragment a datagram that is too long for one packet goes in UDP fragments. A peer with no
 *                               options of UDP gets empty datagrams then, so this is for a peer that has them
 * @var UdpOutSendArgs::no_cksum the Checksum is zero. RFC 6936 sec 4 has the binding permit it first
 * @var UdpOutSendArgs::df       a datagram that is longer than the path takes is an error, and no IP fragment goes out
 * @var UdpOutSendArgs::probe    no fragment of IP or of UDP goes out, and the MTU of the link is the only bound of the
 *                               length. An application searches the path MTU with it (RFC 4821 sec 9, RFC 8899 sec 6.1)
 * @var UdpOutSendArgs::no_copy  a datagram to a group that this host is in has no copy for this host
 * @var UdpOutSendArgs::prefer   which IPv6 source address goes first, where the binding has none (RFC 6724 sec 5
 *                               rule 7)
 * @var UdpOutSendArgs::label    the RFC 1108 label, as in @ref OutputSend4Args::label
 */
typedef struct
{
    embed_u8 *buf;
    const embed_u8 *dst;
    embed_word cap;
#if IDEMIP_ENABLE_UDP_OPTIONS
    const UdpOptions *options;
    const UdpOptions *fragment_options;
    embed_u16 min_len;
    embed_u16 max_fragment;
    embed_u16 mrds;
    embed_u8 mrds_segs;
    embed_bool fragment;
#endif
    embed_u16 len;
    embed_u16 pcb;
    embed_u16 port;
    embed_bool no_cksum;
    embed_bool df;
    embed_bool probe;
    embed_bool no_copy;
#if IDEMIP_ENABLE_IP6_SOURCE_PREFERENCE
    IdemIpIp6Prefer prefer;
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    Ip4SecurityLabel label;
#endif
} UdpOutSendArgs;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * @var UdpOutIo::bind_args the units
 * @var UdpOutIo::send_args the datagram
 * @var UdpOutIo::now_ms    the millisecond clock that the caller read before the call
 * @var UdpOutIo::packets   the IP datagrams that the send path has of this datagram: one, or one for each UDP fragment
 * @var UdpOutIo::status    what the call reports: OK, BUSY, or ERR
 * @var UdpOutIo::error     why an ERR
 */
typedef struct
{
    UdpOutBindArgs bind_args;
    UdpOutSendArgs send_args;

    embed_u32 now_ms;
    embed_u16 packets;
    IdemIpStatus status;
    IdemIpOutputError error;
} UdpOutIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------

#define IDEMIP_UDP_OUT_OFF_IO 0u ///< the operand and result block
#define IDEMIP_UDP_OUT_OFF_CTX (IDEMIP_UDP_OUT_OFF_IO + IDEMIP_ROUND_UP(EMBED_SIZEOF(UdpOutIo), IDEMIP_ALIGN))
#define IDEMIP_UDP_OUT_OFF_PERMUTE IDEMIP_UDP_OUT_CTX_BYTES ///< the work region of permute.h
#define IDEMIP_UDP_OUT_OFF_FRAME (IDEMIP_UDP_OUT_OFF_PERMUTE + IDEMIP_UDP_OUT_PERMUTE_BYTES) ///< one UDP fragment
#define IDEMIP_UDP_OUT_OFF_END (IDEMIP_UDP_OUT_OFF_FRAME + IDEMIP_UDP_OUT_FRAME_ROOM)

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_UDP_OUT_IO(w) ((UdpOutIo *)(void *)((w) + IDEMIP_UDP_OUT_OFF_IO))

/**
 * @brief The sender of user datagrams.
 *
 *   UdpOut.clear(work);
 *   IDEMIP_UDP_OUT_IO(work)->bind_args = (UdpOutBindArgs){.output = output_w, .udp_pcb = udp_w, .key = boot_key};
 *   UdpOut.bind(work);
 *   IDEMIP_UDP_OUT_IO(work)->now_ms = now;
 *   IDEMIP_UDP_OUT_IO(work)->send_args = (UdpOutSendArgs){.buf = buf, .cap = EMBED_SIZEOF(buf), .len = len, .pcb =
 * pcb}; UdpOut.send(work); if (IDEMIP_UDP_OUT_IO(work)->status == IDEMIP_BUSY) { ... UdpOut.resume(work) on a later
 * turn ... }
 *
 * @c work is IDEMIP_UDP_OUT_BORROW bytes that the CALLER took. It has one datagram at a time.
 *
 * @var UdpOutNs::clear  zero the context, so no key stays, and mark the borrow usable
 * @var UdpOutNs::bind   take the units and the key. ERR with no send path or no bindings
 * @var UdpOutNs::send   build one datagram and give it to the send path. It ends a datagram that waits. OK where the
 *                       send path has all of it. BUSY where it has a part or none. ERR where @ref UdpOutIo::error has
 *                       the reason
 * @var UdpOutNs::resume go on with the datagram that was BUSY. ERR where there is none
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const bind)(embed_u8 *work);
    void (*const send)(embed_u8 *work);
    void (*const resume)(embed_u8 *work);
} UdpOutNs;

void idemip_udp_out_clear(embed_u8 *work);
void idemip_udp_out_bind(embed_u8 *work);
void idemip_udp_out_send(embed_u8 *work);
void idemip_udp_out_resume(embed_u8 *work);

/** @brief The one symbol this module exports. It is constant, so it costs no RAM. */
EMBED_TABLE_STORAGE UdpOutNs UdpOut EMBED_UNUSED = {
    .clear = idemip_udp_out_clear,
    .bind = idemip_udp_out_bind,
    .send = idemip_udp_out_send,
    .resume = idemip_udp_out_resume,
};

EMBED_END_DECLS

#endif // IDEMIP_RUNS_UDP_OUTPUT

#endif // IDEMIP_UDP_OUT_H
