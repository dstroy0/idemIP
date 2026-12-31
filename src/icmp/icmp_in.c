// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file icmp_in.c
 * @brief RFC 792 messages read and built, under the RFC 1122 sec 3.2.2 rules on originating an
 *        error.
 *
 * The operand block and the context are regions of the one pointer each entry is handed, at
 * compile-time offsets, and no entry reads or writes a byte outside it and the two buffers the
 * operand block names. Two borrows therefore share nothing, and the same call on the same borrow
 * does the same thing.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/common_defines.h"
#include "src/icmp/icmp_defines.h"
#include "src/icmp/icmp_ext.h"
#include "src/icmp/icmp_in.h"

#if IDEMIP_ENABLE_IPV4

#include "src/ip/ipv4_defines.h"

EMBED_BEGIN_DECLS

// The one definition, private to this TU. A borrow that was never cleared carries no mark, so every
// entry refuses it.
typedef struct
{
    embed_u32 ready;
    embed_u32 refill_ms;
    embed_u8 tokens;
} IcmpInCtx;

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_ICMP_IN_OFF_CTX, EMBED_SIZEOF(IcmpInCtx), IDEMIP_ICMP_IN_BORROW, "icmp_in's context");

// The mark clear leaves.
#define ICMP_IN_READY 0x49434D34u

// The caller's borrow, split: the operand block, then the context. icmp_in.h publishes the offsets;
// the assert below proves the span covers them before anything runs.
// The quote of an error message at its longest, behind an internet header with no options and the head of the message.
#define ICMP_IN_QUOTE_MAX ((embed_word)IDEMIP_ICMP4_ERR_DATAGRAM_MAX - IDEMIP_IPV4_HDR_LEN - IDEMIP_ICMP_ERR_HDR_LEN)

EMBED_STATIC_ASSERT(IDEMIP_ICMP4_ERR_DATAGRAM_MAX >= IDEMIP_IPV4_HDR_LEN + IDEMIP_ICMP_ERR_HDR_LEN +
                                                         IDEMIP_IP4_HDR_MAX + IDEMIP_ICMP_ERR_QUOTE_DATA &&
                        IDEMIP_ICMP4_ERR_DATAGRAM_MAX <= 576u,
                    "IDEMIP_ICMP4_ERR_DATAGRAM_MAX must be from 96 to 576 octets");
EMBED_STATIC_ASSERT(IDEMIP_ICMP4_ERR_TOS <= 0xFFu && (IDEMIP_ICMP4_ERR_TOS & IDEMIP_ECN_MASK) == 0u,
                    "IDEMIP_ICMP4_ERR_TOS must be one octet with an ECN field of zero");
EMBED_STATIC_ASSERT(
    IDEMIP_ICMP_IN_OFF_CTX + EMBED_SIZEOF(IcmpInCtx) <= IDEMIP_ICMP_IN_BORROW,
    "IDEMIP_ICMP_IN_BORROW is short of the operand block and the context - raise it in idemip_config.h");

// The regions, at their offsets in the caller's borrow.
#define ICMP_IN_CTX(w) ((IcmpInCtx *)(void *)((w) + IDEMIP_ICMP_IN_OFF_CTX))
#define ICMP_IN_IO(w) IDEMIP_ICMP_IN_IO(w)

// --- the address forms RFC 1122 sec 3.2.1.3 names --------------------------

// The top four bits of an address, which RFC 1112 sec 4 sorts class D and class E on.
#define ICMP_IN_CLASS_SHIFT 28u
#define ICMP_IN_CLASS_D 0xEu
#define ICMP_IN_CLASS_E 0xFu

// RFC 1122 sec 3.2.1.3 (c): "{ -1, -1 } Limited broadcast."
#define ICMP_IN_MASK_31 0xFFFFFFFEu
#define ICMP_IN_ALL_ONES 0xFFFFFFFFu

// RFC 1122 sec 3.2.1.3 (g): "{ 127, <any> } Internal host loopback address."
#define ICMP_IN_LOOPBACK_NET 127u
#define ICMP_IN_NET_SHIFT 24u

// RFC 1112 sec 4: "Host groups are identified by class D IP addresses, i.e., those with '1110' as
// their high-order four bits."
static embed_bool icmp_in_is_multicast(embed_u32 addr)
{
    return ((addr >> ICMP_IN_CLASS_SHIFT) == ICMP_IN_CLASS_D) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 1112 sec 4: "Class E IP addresses, i.e., those with '1111' as their high-order four bits, are
// reserved for future addressing modes."
static embed_bool icmp_in_is_class_e(embed_u32 addr)
{
    return ((addr >> ICMP_IN_CLASS_SHIFT) == ICMP_IN_CLASS_E) ? EMBED_TRUE : EMBED_FALSE;
}

// The classful network mask RFC 791 sec 3.2 "Address Formats" gives an address: seven bits of net
// under a leading 0, fourteen under 10, twenty-one under 110. An address above that is class D or
// class E, which name no network, and reads as all ones so no host part is left.
static embed_u32 icmp_in_classful_mask(embed_u32 addr)
{
    if ((addr & 0x80000000u) == 0u)
    {
        return 0xFF000000u;
    }
    if ((addr & 0x40000000u) == 0u)
    {
        return 0xFFFF0000u;
    }
    // Not measured on the last: the caller tests for multicast and for class E before it asks for a
    // network mask, and an address with 111 in its leading bits is one of those two. It is written
    // because the walk down the leading bits has to answer for every address it is handed, and an
    // address that names no network has no host part for the broadcast forms to read.
    if ((addr & 0x20000000u) == 0u) // GCOVR_EXCL_BR_LINE
    {
        return 0xFFFFFF00u;
    }
    return ICMP_IN_ALL_ONES; // GCOVR_EXCL_LINE
}

// The four broadcast forms of RFC 1122 sec 3.2.1.3: (c) "{ -1, -1 } Limited broadcast", (d)
// "{ <Network-number>, -1 } Directed broadcast to the specified network", (e) "{ <Network-number>,
// <Subnet-number>, -1 } Directed broadcast to the specified subnet" and (f) "{ <Network-number>, -1,
// -1 } Directed broadcast to all subnets". Each is a host part of all ones under the mask that names
// it: the interface's for (e), the classful one for (d) and (f). An interface with a mask that is shorter than the one
// of the class has no subnet of that network, so (d) and (f) are not there (RFC 4632 sec 3.1).
//
// RFC 3021 sec 2.1: "In a point-to-point link with a 31-bit subnet mask, the two addresses above MUST be interpreted as
// host addresses."
static embed_bool icmp_in_is_broadcast(embed_u32 addr, embed_u32 if_mask)
{
    if (addr == ICMP_IN_ALL_ONES)
    {
        return EMBED_TRUE;
    }
    if (icmp_in_is_multicast(addr) || icmp_in_is_class_e(addr))
    {
        return EMBED_FALSE;
    }
    if (if_mask < ICMP_IN_MASK_31 && (addr | if_mask) == ICMP_IN_ALL_ONES)
    {
        return EMBED_TRUE;
    }
    const embed_u32 classful = icmp_in_classful_mask(addr);
    const embed_bool subnetted = (embed_bool)(if_mask == 0u || if_mask >= classful);
    return (embed_bool)(subnetted && (addr | classful) == ICMP_IN_ALL_ONES);
}

// RFC 1122 sec 3.2.2's last MUST NOT: "a datagram whose source address does not define a single host
// -- e.g., a zero address, a loopback address, a broadcast address, a multicast address, or a Class
// E address."
static embed_bool icmp_in_src_is_single_host(embed_u32 src, embed_u32 if_mask)
{
    if (src == 0u || (src >> ICMP_IN_NET_SHIFT) == ICMP_IN_LOOPBACK_NET)
    {
        return EMBED_FALSE;
    }
    if (icmp_in_is_multicast(src) || icmp_in_is_class_e(src))
    {
        return EMBED_FALSE;
    }
    return icmp_in_is_broadcast(src, if_mask) ? EMBED_FALSE : EMBED_TRUE;
}

// --- the arriving message --------------------------------------------------

// RFC 1122 sec 3.2.1.3: "the specific-destination is an IP address assigned to the physical
// interface on which the datagram arrived" when the header carries a broadcast or multicast address,
// and the header's own destination otherwise.
//
// RFC 1122 sec 3.2.2.6: "The IP source address in an ICMP Echo Reply MUST be the same as the specific-destination
// address"
// RFC 1122 sec 3.3.4.2: "If the datagram is sent in response to a received datagram, the source address for the
// response SHOULD be the specific-destination address of the request."
// RFC 1812 sec 4.3.3.6: "The IP source address in an ICMP Echo Reply MUST be the same as the specific-destination
// address of the corresponding ICMP Echo Request message."
static embed_u32 icmp_in_specific_dst(embed_u32 dst, embed_u32 if_addr, embed_u32 if_mask)
{
    if (icmp_in_is_multicast(dst) || icmp_in_is_broadcast(dst, if_mask))
    {
        return if_addr;
    }
    return dst;
}

// RFC 792, Echo or Echo Reply: "To form an echo reply message, the source and destination addresses
// are simply reversed, the type code changed to 0, and the checksum recomputed", and RFC 1122
// sec 3.2.2.6: "Data received in an ICMP Echo Request MUST be entirely included in the resulting Echo
// Reply. However, if sending the Echo Reply requires intentional fragmentation that is not
// implemented, the datagram MUST be truncated to maximum transmission size ... and sent." The
// request lies in the caller's receive storage, so the reply is copied out before the type and the
// checksum are rewritten over it.
//
// RFC 1122 sec 3.2.2.6: "if sending the Echo Reply requires intentional fragmentation that is not implemented, the
// datagram MUST be truncated to maximum transmission size"
// RFC 1812 sec 4.3.2.5: "An ICMP reply message SHOULD have its TOS bits set to the same value as the TOS bits in the
// ICMP request that provoked the reply."
// RFC 1812 sec 4.3.2.5: "An ICMP reply message MUST have its IP Precedence field set to the same value as the IP
// Precedence field in the ICMP request that provoked the reply."
// RFC 1812 sec 4.3.3.6: "Data received in an ICMP Echo Request MUST be entirely included in the resulting Echo Reply."
static void icmp_in_build_echo_reply(IcmpInIo *io, const embed_u8 *msg, embed_word msg_len)
{
    embed_word len = msg_len;
    io->truncated = EMBED_FALSE;
    if (len > io->recv_args.out_cap)
    {
        len = io->recv_args.out_cap;
        io->truncated = EMBED_TRUE;
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = io->recv_args.out, .at = msg, .size = len);
    idemip_icmp_echo_reply(io->recv_args.out, len);
    io->out_len = len;
    // RFC 1812 sec 4.3.2.5 has the precedence and the TOS of the request in the reply. The low two bits are the ECN
    // field, which RFC 3168 sec 5 has at zero for a packet that does not use ECN.
    io->tos = (embed_u8)(idemip_ip4_tos(io->recv_args.datagram) & (embed_u8)~IDEMIP_ECN_MASK);
    io->act |= IDEMIP_ICMP_IN_ACT_REPLY;
}

// The Protocol field of the internet header an error message quotes, which RFC 1122 sec 3.2.2 demuxes
// the error on. Present only when the quote carries a whole header.
static embed_bool icmp_in_quoted_proto(const embed_u8 *msg, embed_word msg_len, embed_u8 *proto)
{
    if (msg_len < (embed_word)IDEMIP_ICMP_OFF_QUOTE + IDEMIP_IPV4_HDR_LEN)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *quote = idemip_icmp_quote(msg);
    if (!idemip_ip4_version_ok(quote) || !idemip_ip4_ihl_ok(quote))
    {
        return EMBED_FALSE;
    }
    *proto = idemip_ip4_proto(quote);
    return EMBED_TRUE;
}

// The "original datagram" field of a Destination Unreachable, a Time Exceeded or a Parameter Problem.
// With IDEMIP_ENABLE_ICMP_MULTIPART, the RFC 4884 sec 4 length attribute bounds the field, and an
// ICMP Extension Structure can follow it. Otherwise the field runs to the end of the message.
static embed_bool icmp_in_quote_split(IcmpInIo *io, const embed_u8 *msg, embed_word msg_len)
{
    if (msg_len < (embed_word)IDEMIP_ICMP_ERR_HDR_LEN)
    {
        return EMBED_FALSE;
    }
    // Explicit cast narrows the body, which the test above holds at 0 or more.
    const embed_word body_len = (embed_word)(msg_len - IDEMIP_ICMP_ERR_HDR_LEN);
#if IDEMIP_ENABLE_ICMP_MULTIPART
    // Explicit cast widens the length octet to the width of the octet count.
    const embed_word field_len = (embed_word)msg[IDEMIP_ICMP_OFF_LENGTH] * IDEMIP_ICMP_LENGTH_UNIT;
    const IdemIpIcmpExtSplit split = icmp_ext.split(idemip_icmp_quote(msg), body_len, field_len);
    io->quote.len = split.quote_len;
    io->quote.ext_len = split.ext_len;
    return split.ok;
#else
    (void)msg; // only the length attribute reads the message past its head, and this build reads none
    io->quote.len = body_len;
    return EMBED_TRUE;
#endif
}

// The five types RFC 1122 sec 3.2.2 groups as errors carry a quoted datagram, so each reports the
// transport demux of that section. RFC 1122 sec 3.2.2.2 makes a Redirect a routing update instead:
// "A host receiving a Redirect message MUST update its routing information accordingly."
//
// RFC 1122 sec 3.2.2.1: "A Destination Unreachable message that is received MUST be reported to the transport layer."
// RFC 1122 sec 3.2.2.2: "Every host MUST be prepared to accept both Host and Network Redirects"
// RFC 1122 sec 3.2.2.4: "An incoming Time Exceeded message MUST be passed to the transport layer."
// RFC 1122 sec 3.2.2.5: "An incoming Parameter Problem message MUST be passed to the transport layer"
// RFC 1122 sec 3.4: "The IP layer MUST pass certain ICMP messages up to the appropriate transport-layer routine."
// RFC 1122 sec 3.4: "For an ICMP error message, the data that is passed up MUST include the original Internet header
// plus all the octets of the original message that are included in the ICMP message."
// RFC 1122 sec 4.1.3.3: "UDP MUST pass to the application layer all ICMP error messages that it receives from the IP
// layer."
// RFC 1812 sec 4.3.3.4: "When the router receives (i.e., is destined for the router) a Time Exceeded message, it MUST
// comply with [INTRO:2]."
// RFC 6633 sec 3: "TCP MUST silently discard any received ICMP Source Quench messages."
// RFC 6633 sec 4: "A router MUST ignore any ICMP Source Quench messages it receives."
// RFC 6633 sec 5: "UDP endpoints MUST silently discard received ICMP Source Quench messages."
// RFC 6633 sec 5: "DCCP and SCTP endpoints MUST silently discard received ICMP Source Quench messages."
// RFC 6633 sec 6: "If a Source Quench message is received by any other transport- protocol instance, it MUST be
// silently ignored." RFC 6633 sec 8: "Hosts, security gateways, and firewalls MUST silently discard received ICMP
// Source Quench packets"
static void icmp_in_error_arrived(IcmpInIo *io, const embed_u8 *msg, embed_word msg_len)
{
    // RFC 6633 sec 3: "If a Source Quench message is received, the IP layer MAY silently discard it",
    // and sec 8: "Hosts, security gateways, and firewalls MUST silently discard received ICMP Source
    // Quench packets". Every transport discards it too, TCP by RFC 9293 sec 3.9.2.2 MUST-55, so the IP layer does it
    // once.
    if (io->type == (embed_u8)IDEMIP_ICMP_SOURCE_QUENCH)
    {
        io->act |= IDEMIP_ICMP_IN_ACT_DISCARD;
        return;
    }
    if (io->type == (embed_u8)IDEMIP_ICMP_REDIRECT)
    {
        if (msg_len < (embed_word)IDEMIP_ICMP_ERR_HDR_LEN)
        {
            io->bad_len = EMBED_TRUE;
            io->act |= IDEMIP_ICMP_IN_ACT_DISCARD;
            return;
        }
        io->gateway = idemip_icmp_gateway(msg);
        // Explicit cast narrows the quote: the message has its header at least.
        io->quote.len =
            (embed_word)(msg_len - IDEMIP_ICMP_ERR_HDR_LEN); // RFC 4884 sec 4 gives a Redirect no length attribute
        // RFC 1122 sec 3.2.2.2: "A Redirect message SHOULD be silently discarded if the new gateway
        // address it specifies is not on the same connected (sub-) net through which the Redirect
        // arrived", the sec 4.2.2 summary listing it as "Discard illegal Redirect". A broadcast or
        // multicast address on that subnet does not name a gateway either.
        const embed_u32 mask = io->recv_args.if_mask;
        if (((io->gateway ^ io->recv_args.if_addr) & mask) != 0u || icmp_in_is_broadcast(io->gateway, mask) ||
            icmp_in_is_multicast(io->gateway))
        {
            io->suppress = IDEMIP_ICMP_IN_SUPPRESS_REDIRECT;
            io->act |= IDEMIP_ICMP_IN_ACT_DISCARD;
            return;
        }
        // The second half of sec 3.2.2.2, "or if the source of the Redirect is not the current
        // first-hop gateway for the specified destination", needs the route the caller holds, so the
        // quoted datagram's Destination Address is reported for it to test and to key its cache on.
        if (icmp_in_quoted_proto(msg, msg_len, &io->proto))
        {
            io->quote.dst = idemip_ip4_dst(idemip_icmp_quote(msg));
        }
        io->act |= IDEMIP_ICMP_IN_ACT_ROUTE;
        return;
    }
    // The quoted header has to lie inside the "original datagram" field, and not run on into an
    // extension structure behind it.
    if (!icmp_in_quote_split(io, msg, msg_len) ||
        !icmp_in_quoted_proto(msg, (embed_word)IDEMIP_ICMP_OFF_QUOTE + io->quote.len, &io->proto))
    {
        io->bad_len = EMBED_TRUE;
        io->act |= IDEMIP_ICMP_IN_ACT_DISCARD;
        return;
    }
    io->act |= IDEMIP_ICMP_IN_ACT_TRANSPORT;
}

// RFC 792's query types. An Echo is answered here, an Echo Reply goes to the user, and the three
// RFC 1122 leaves unimplemented are discarded: sec 3.2.2.7 "A host SHOULD NOT implement these
// messages" for information request and reply, and sec 3.2.2.8's "A host MAY implement Timestamp and
// Timestamp Reply", which this build does not. RFC 6918 sec 2.2 and sec 2.3 go further and deprecate
// the information pair, along with RFC 950's Address Mask pair, so no type of the four reaches a user.
//
// RFC 1122 sec 3.2.2.6: "Every host MUST implement an ICMP Echo server function that receives Echo Requests and sends
// corresponding Echo Replies."
// RFC 1122 sec 3.2.2.9: "any ICMP Address Mask Replies received for that local IP address MUST be (silently) ignored."
// RFC 1122 sec 3.2.2.9: "A system MUST NOT send an Address Mask Reply unless it is an authoritative agent for address
// masks."
// RFC 1812 sec 4.3.2.1: "it MUST be passed to the ICMP user interface (if the router has one) or silently discarded (if
// the router does not have one)."
// RFC 1812 sec 4.3.3.6: "A router MUST implement an ICMP Echo server function that receives Echo Requests sent to the
// router, and sends corresponding Echo Replies."
// RFC 1812 sec 4.3.3.6: "A router SHOULD have a configuration option that, if enabled, causes the router to silently
// ignore all ICMP echo requests"
// RFC 1812 sec 4.3.3.6: "if provided, this option MUST default to allowing responses."
// RFC 1812 sec 4.3.3.6: "a router MUST also implement a user/application-layer interface for sending an Echo Request
// and receiving an Echo Reply, for diagnostic purposes."
// RFC 1812 sec 4.3.3.6: "All ICMP Echo Reply messages MUST be passed to this interface."
// RFC 1812 sec 4.3.3.7: "A router SHOULD NOT originate or respond to these messages."
static void icmp_in_query_arrived(IcmpInIo *io, const embed_u8 *msg, embed_word msg_len, embed_u32 dst)
{
    if (io->type != (embed_u8)IDEMIP_ICMP_ECHO && io->type != (embed_u8)IDEMIP_ICMP_ECHO_REPLY)
    {
        io->act |= IDEMIP_ICMP_IN_ACT_DISCARD;
        return;
    }
    if (msg_len < (embed_word)IDEMIP_ICMP_ECHO_HDR_LEN)
    {
        io->bad_len = EMBED_TRUE;
        io->act |= IDEMIP_ICMP_IN_ACT_DISCARD;
        return;
    }
    io->id = idemip_icmp_id(msg);
    io->seq = idemip_icmp_seq(msg);
    if (io->type == (embed_u8)IDEMIP_ICMP_ECHO_REPLY)
    {
        io->act |= IDEMIP_ICMP_IN_ACT_USER;
        return;
    }
    // RFC 1812 sec 4.3.3.6 has a router "silently ignore all ICMP echo requests" where the caller asks for it.
    if (io->recv_args.ignore_echo)
    {
        io->act |= IDEMIP_ICMP_IN_ACT_DISCARD;
        return;
    }
    // RFC 1122 sec 3.2.2.6: "An ICMP Echo Request destined to an IP broadcast or IP multicast address
    // MAY be silently discarded." IDEMIP_ICMP_ECHO_BROADCAST picks which of the two this build does.
    if (!IDEMIP_ICMP_ECHO_BROADCAST && (icmp_in_is_multicast(dst) || icmp_in_is_broadcast(dst, io->recv_args.if_mask)))
    {
        io->act |= IDEMIP_ICMP_IN_ACT_DISCARD;
        return;
    }
    icmp_in_build_echo_reply(io, msg, msg_len);
}

// --- the entries -----------------------------------------------------------

void idemip_icmp_in_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = (embed_word)IDEMIP_ICMP_IN_BORROW);
    IcmpInCtx *ctx = ICMP_IN_CTX(work);
    ctx->ready = ICMP_IN_READY;
    ctx->tokens = (embed_u8)IDEMIP_ICMP4_ERR_BUCKET; // sec 4.3.2.8: a full bucket allows the first burst
    ICMP_IN_IO(work)->status = IDEMIP_OK;
}

// Everything a call reports, zeroed, so a refused call leaves no result of an earlier one behind.
static void icmp_in_result_clear(IcmpInIo *io)
{
    io->out_len = 0u;
    io->src = 0u;
    io->dst = 0u;
    io->gateway = 0u;
    io->act = 0u;
    io->type = 0u;
    io->code = 0u;
    io->proto = 0u;
    io->id = 0u;
    io->seq = 0u;
    io->tos = 0u;
    io->suppress = IDEMIP_ICMP_IN_SUPPRESS_NONE;
    io->tokens = 0u;
    io->quote.dst = 0u;
    io->quote.len = 0u;
    io->quote.ext_len = 0u;
    io->cksum_ok = EMBED_FALSE;
    io->bad_len = EMBED_FALSE;
    io->truncated = EMBED_FALSE;
}

// One message that arrived in a verified internet datagram. RFC 792 fixes the checksum as running
// over the message alone, "starting with the ICMP Type", and RFC 1071 sec 1 makes a span carrying its
// own checksum sum to all ones, so the verify is that sum against zero. A message the sum refuses,
// one shorter than its type needs, and one of a type RFC 1122 sec 3.2.2 does not name are all
// discarded: "If an ICMP message of unknown type is received, it MUST be silently discarded."
//
// RFC 1812 sec 4.2.2.11: "Otherwise, the router MUST discard it."
void idemip_icmp_in_recv(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    IcmpInIo *io = ICMP_IN_IO(work);
    icmp_in_result_clear(io);
    io->status = IDEMIP_ERR;
    if (ICMP_IN_CTX(work)->ready != ICMP_IN_READY)
    {
        return;
    }
    const IcmpInRecvArgs *a = &io->recv_args;
    if (a->datagram == EMBED_NULL || a->out == EMBED_NULL || a->out_cap < (embed_word)IDEMIP_ICMP_ECHO_HDR_LEN)
    {
        return;
    }
    if (idemip_ip4_verify(a->datagram, a->len) != IDEMIP_OK)
    {
        return;
    }
    const embed_word hdr_len = idemip_ip4_hdr_len(a->datagram);
    const embed_word msg_len = (embed_word)idemip_ip4_total_len(a->datagram) - hdr_len;
    const embed_u8 *msg = a->datagram + hdr_len;
    const embed_u32 dst = idemip_ip4_dst(a->datagram);

    io->src = icmp_in_specific_dst(dst, a->if_addr, a->if_mask);
    io->dst = idemip_ip4_src(a->datagram);
    io->status = IDEMIP_OK;
    if (msg_len < (embed_word)IDEMIP_ICMP_HDR_LEN)
    {
        io->bad_len = EMBED_TRUE;
        io->act = IDEMIP_ICMP_IN_ACT_DISCARD;
        return;
    }
    io->type = idemip_icmp_type(msg);
    io->code = idemip_icmp_code(msg);
    io->cksum_ok = idemip_cksum_valid(msg, msg_len);
    if (!io->cksum_ok)
    {
        io->act = IDEMIP_ICMP_IN_ACT_DISCARD;
        return;
    }
    // RFC 1812 sec 4.2.2.11 of a source address of { 0, 0 }: "Otherwise, a router MUST silently discard any
    // locally-delivered datagram whose source address is { 0, 0 }." The Router Solicitation of RFC 1256 sec 5.1 can
    // have that source, and its unit gets it from the caller after this discard.
    if (io->dst == 0u)
    {
        io->act = IDEMIP_ICMP_IN_ACT_DISCARD;
        return;
    }
    if (idemip_icmp_is_error(msg))
    {
        icmp_in_error_arrived(io, msg, msg_len);
        return;
    }
    icmp_in_query_arrived(io, msg, msg_len, dst);
}

// RFC 1812 sec 5.2.2 has one message about a datagram that did not come whole: "an ICMP Parameter Problem message whose
// pointer points at the IP total length field". Its header is whole, and the quote has the octets that came.
static embed_bool icmp_in_is_cut(const IcmpInErrArgs *a)
{
    return (embed_bool)(a->type == (embed_u8)IDEMIP_ICMP_PARAMETER_PROBLEM &&
                        a->word == (embed_u32)IDEMIP_IP4_OFF_TOTAL_LEN << IDEMIP_ICMP_POINTER_SHIFT &&
                        a->len >= IDEMIP_IPV4_HDR_LEN && a->len >= idemip_ip4_hdr_len(a->datagram));
}

// The five RFC 1122 sec 3.2.2 MUST NOT rules, each answered before any octet is written. "NOTE:
// THESE RESTRICTIONS TAKE PRECEDENCE OVER ANY REQUIREMENT ELSEWHERE IN THIS DOCUMENT FOR SENDING
// ICMP ERROR MESSAGES."
static embed_u8 icmp_in_suppressed(const IcmpInErrArgs *a)
{
    // "an ICMP error message". The Protocol field names ICMP and the type is one of the five that
    // section groups as errors; a query type is not one, so an error about an Echo is allowed. Only
    // fragment zero carries the message head, so only fragment zero is read for it.
    // The type of one that was cut off before it is not known, so that one counts as an error message.
    if (idemip_ip4_proto(a->datagram) == IDEMIP_IP4_PROTO_ICMP && idemip_ip4_frag_units(a->datagram) == 0u)
    {
        const embed_word hdr_len = idemip_ip4_hdr_len(a->datagram);
        if ((embed_word)idemip_ip4_total_len(a->datagram) >= hdr_len + IDEMIP_ICMP_HDR_LEN &&
            (a->len <= hdr_len || idemip_icmp_is_error(a->datagram + hdr_len)))
        {
            return IDEMIP_ICMP_IN_SUPPRESS_ICMP_ERROR;
        }
    }
    // "a datagram destined to an IP broadcast or IP multicast address"
    const embed_u32 dst = idemip_ip4_dst(a->datagram);
    if (icmp_in_is_multicast(dst))
    {
        return IDEMIP_ICMP_IN_SUPPRESS_DST_MCAST;
    }
    if (icmp_in_is_broadcast(dst, a->if_mask))
    {
        return IDEMIP_ICMP_IN_SUPPRESS_DST_BCAST;
    }
    // "a datagram sent as a link-layer broadcast"
    if (a->link_bcast)
    {
        return IDEMIP_ICMP_IN_SUPPRESS_LINK_BCAST;
    }
    // RFC 1122: "a non-initial fragment", which RFC 792 states as "ICMP messages are only sent about errors in
    // handling fragment zero of fragemented datagrams. (Fragment zero has the fragment offeset equal
    // zero)".
    if (idemip_ip4_frag_units(a->datagram) != 0u)
    {
        return IDEMIP_ICMP_IN_SUPPRESS_FRAGMENT;
    }
    // "a datagram whose source address does not define a single host"
    if (!icmp_in_src_is_single_host(idemip_ip4_src(a->datagram), a->if_mask))
    {
        return IDEMIP_ICMP_IN_SUPPRESS_SRC;
    }
    return IDEMIP_ICMP_IN_SUPPRESS_NONE;
}

// --- RFC 1812 sec 4.3.2.8, the rate limit ----------------------------------

// RFC 1812: "A router which sends ICMP Source Quench messages MUST be able to limit the rate at which the
// messages can be generated. A router SHOULD also be able to limit the rate at which it sends other
// sorts of ICMP error messages." It lists Count-based, Timer-based and Bandwidth-based mechanisms and
// then leaves the rest open: "How the limits are applied (e.g., per router or per interface) is left
// to the implementor's discretion". The shape here is the token bucket RFC 4443 sec 2.4 (f)
// recommends for the IPv6 twin. One token lands every IDEMIP_ICMP4_ERR_TOKEN_MS, the
// count stops at IDEMIP_ICMP4_ERR_BUCKET, and a gap of a whole bucket or more fills it in one step so
// the loop runs at most IDEMIP_ICMP4_ERR_BUCKET times.
#define ICMP_IN_BUCKET_MS ((embed_u32)IDEMIP_ICMP4_ERR_BUCKET * (embed_u32)IDEMIP_ICMP4_ERR_TOKEN_MS)

// RFC 1812 sec 4.3.2.8: "A router SHOULD also be able to limit the rate at which it sends other sorts of ICMP error
// messages"
static void icmp_in_refill(IcmpInCtx *ctx, embed_u32 now_ms)
{
    if (ctx->tokens >= (embed_u8)IDEMIP_ICMP4_ERR_BUCKET)
    {
        ctx->tokens = (embed_u8)IDEMIP_ICMP4_ERR_BUCKET;
        ctx->refill_ms = now_ms;
        return;
    }
    embed_u32 elapsed = now_ms - ctx->refill_ms;
    if (elapsed >= ICMP_IN_BUCKET_MS)
    {
        ctx->tokens = (embed_u8)IDEMIP_ICMP4_ERR_BUCKET;
        ctx->refill_ms = now_ms;
        return;
    }
    while (elapsed >= (embed_u32)IDEMIP_ICMP4_ERR_TOKEN_MS && ctx->tokens < (embed_u8)IDEMIP_ICMP4_ERR_BUCKET)
    {
        ctx->tokens = (embed_u8)(ctx->tokens + 1u);
        ctx->refill_ms += (embed_u32)IDEMIP_ICMP4_ERR_TOKEN_MS;
        elapsed -= (embed_u32)IDEMIP_ICMP4_ERR_TOKEN_MS;
    }
}

// The bits of the word at offset 4 that an error of this type and code may carry. RFC 792: an unused
// field "is reserved for later extensions and must be zero when sent". A Parameter Problem carries its
// Pointer there, and a Code 4 Destination Unreachable carries the RFC 1191 sec 4 Next-Hop MTU. The RFC
// 4884 sec 4 length attribute lies in the unused bits, and a message with no extension structure
// carries zero there: "If the length attribute is zero, the compliant application MUST determine that
// the message contains no extensions."
//
// The word of a Redirect is the whole address of the gateway. The code of one that this unit builds has no bit less.
static embed_u32 icmp_in_word_mask(embed_u8 type, embed_u8 code)
{
    if (type == (embed_u8)IDEMIP_ICMP_REDIRECT)
    {
        return 0xFFFFFFFFu;
    }
    if (type == (embed_u8)IDEMIP_ICMP_PARAMETER_PROBLEM)
    {
        return IDEMIP_ICMP_POINTER_MASK;
    }
    if (type == (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE && code == (embed_u8)IDEMIP_ICMP_DU_FRAG_NEEDED)
    {
        return IDEMIP_ICMP_NEXT_HOP_MTU_MASK;
    }
    return 0u;
}

// One error message about a datagram, its head written by icmp.h and the quote copied behind it.
// RFC 792 carries "The internet header plus the first 64 bits of the original datagram's data", and
// RFC 1122 sec 3.2.2 requires "the Internet header and at least the first 8 data octets of the
// datagram that triggered the error; ... this header and data MUST be unchanged from the received
// datagram." RFC 1812 sec 4.3.2.3 has more of it, because the eight octets do not reach past the outer header of a
// tunnel.
//
// RFC 1122 sec 3.2.2: "An ICMP error message SHOULD be sent with normal (i.e., zero) TOS bits."
// RFC 1812 sec 4.3.2.3: "The returned IP header (and user data) MUST be identical to that which was received"
// RFC 1812 sec 4.3.3.3: "A router SHOULD NOT originate ICMP Source Quench messages."
// RFC 1812 sec 4.3.3.5: "The IP header field or IP option including the byte indicated by the pointer field MUST be
// included unchanged in the IP header returned with this ICMP message."
// RFC 1812 sec 5.3.6: "this document recommends that a router SHOULD NOT send a Source Quench to the sender of the
// packet that it is discarding."
void idemip_icmp_in_error(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    IcmpInIo *io = ICMP_IN_IO(work);
    icmp_in_result_clear(io);
    io->status = IDEMIP_ERR;
    if (ICMP_IN_CTX(work)->ready != ICMP_IN_READY)
    {
        return;
    }
    const IcmpInErrArgs *a = &io->err_args;
    if (a->datagram == EMBED_NULL || a->out == EMBED_NULL)
    {
        return;
    }
    const embed_bool cut = icmp_in_is_cut(a);
    if (idemip_ip4_verify(a->datagram, cut ? (embed_word)0xFFFFu : a->len) != IDEMIP_OK)
    {
        return;
    }
    io->type = a->type;
    io->code = a->code;
    // The type octet alone, which is what IDEMIP_ICMP_OFF_TYPE names at the head of a message.
    if (!idemip_icmp_is_error(&a->type))
    {
        return; // not one of the five types RFC 1122 sec 3.2.2 groups as errors
    }
    // RFC 1122 sec 3.2.2.2: "A host SHOULD NOT send an ICMP Redirect message; Redirects are to be
    // sent only by gateways."
    if (a->type == (embed_u8)IDEMIP_ICMP_REDIRECT && !a->forwarded)
    {
        io->suppress = IDEMIP_ICMP_IN_SUPPRESS_REDIRECT;
        return;
    }
    // RFC 1812 sec 5.2.7.2: "Routers MUST NOT generate the Redirect for Network or Redirect for Network and Type of
    // Service messages (Codes 0 and 2)". Those of a host have Codes 1 and 3.
    if (a->type == (embed_u8)IDEMIP_ICMP_REDIRECT && (a->code & 1u) == 0u)
    {
        return;
    }
    // RFC 6633 sec 3: "A host MUST NOT send ICMP Source Quench messages."
    if (a->type == (embed_u8)IDEMIP_ICMP_SOURCE_QUENCH)
    {
        io->suppress = IDEMIP_ICMP_IN_SUPPRESS_SOURCE_QUENCH;
        return;
    }
    if ((a->word & ~icmp_in_word_mask(a->type, a->code)) != 0u)
    {
        return; // a bit in a field that the type leaves unused
    }
    io->suppress = icmp_in_suppressed(a);
    if (io->suppress != IDEMIP_ICMP_IN_SUPPRESS_NONE)
    {
        return; // the rule refused it, and no later call about this datagram succeeds
    }
    const embed_word hdr_len = idemip_ip4_hdr_len(a->datagram);
    const embed_word total = cut ? a->len : (embed_word)idemip_ip4_total_len(a->datagram);
    const embed_word with_data = hdr_len + IDEMIP_ICMP_ERR_QUOTE_DATA;
    const embed_word least = (with_data < total) ? with_data : total;
    if (a->out_cap < (embed_word)IDEMIP_ICMP_ERR_HDR_LEN + least)
    {
        return; // the buffer cannot hold the head and the quote RFC 1122 sec 3.2.2 requires
    }
    // RFC 1812 sec 4.3.2.3: "as much of the original datagram as possible", within the limit and the buffer.
    // Explicit cast narrows a room that the test above holds at the head or more.
    const embed_word room = (embed_word)(a->out_cap - IDEMIP_ICMP_ERR_HDR_LEN);
    const embed_word most = (room < ICMP_IN_QUOTE_MAX) ? room : ICMP_IN_QUOTE_MAX;
    const embed_word quote = (total < most) ? total : most;
    const embed_word out_len = (embed_word)IDEMIP_ICMP_ERR_HDR_LEN + quote;
    // RFC 1812 sec 4.3.2.8 is answered last, so a token is spent only on a message actually built.
    IcmpInCtx *ctx = ICMP_IN_CTX(work);
    icmp_in_refill(ctx, a->now_ms);
    io->tokens = ctx->tokens;
    if (ctx->tokens == 0u)
    {
        io->suppress = IDEMIP_ICMP_IN_SUPPRESS_RATE;
        io->status = IDEMIP_BUSY; // the clock refills the bucket, so a later call succeeds
        return;
    }
    ctx->tokens = (embed_u8)(ctx->tokens - 1u);
    io->tokens = ctx->tokens;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = a->out + IDEMIP_ICMP_OFF_QUOTE, .at = a->datagram, .size = quote);
    idemip_icmp_build_error(a->out, a->type, a->code, a->word, out_len);
    io->out_len = out_len;
    io->tos = (embed_u8)IDEMIP_ICMP4_ERR_TOS;
    // RFC 1812 sec 4.3.2.4: the source address "MUST be one of the IP addresses associated with the physical interface
    // over which the ICMP message is transmitted". The send path chooses it for a source of 0.
    io->src = a->forwarded ? 0u : idemip_ip4_dst(a->datagram);
    io->dst = idemip_ip4_src(a->datagram);
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4
