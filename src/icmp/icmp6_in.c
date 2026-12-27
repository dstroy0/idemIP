// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file icmp6_in.c
 * @brief RFC 4443 messages read and built, under the sec 2.4 processing rules.
 *
 * The operand block and the context are regions of the one pointer each entry is handed, at
 * compile-time offsets, and no entry reads or writes a byte outside it and the two buffers the
 * operand block names. Two borrows therefore share nothing, and the same call on the same borrow
 * does the same thing.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/common_defines.h"
#include "src/icmp/icmp6_in.h"
#include "src/icmp/icmp_ext.h"
#include "src/icmp/icmpv6_defines.h"
#include "src/ip/ip6_addr.h"
#include "src/ip/ipv6_defines.h"

EMBED_BEGIN_DECLS

// The one definition, private to this TU. A borrow that was never cleared carries no mark, so every
// entry refuses it. The two counters behind it are RFC 4443 sec 2.4 (f)'s token bucket: what is left
// of the burst, and the millisecond the next token lands at.
typedef struct
{
    embed_u32 ready;
    embed_u32 refill_ms;
    embed_u8 tokens;
} Icmp6InCtx;

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_ICMP6_IN_OFF_CTX, EMBED_SIZEOF(Icmp6InCtx), IDEMIP_ICMP6_IN_BORROW, "icmp6_in's context");

// The mark clear leaves.
#define ICMP6_IN_READY 0x49434D36u

// The caller's borrow, split: the operand block, then the context. icmp6_in.h publishes the offsets;
// the assert below proves the span covers them before anything runs.
EMBED_STATIC_ASSERT(
    IDEMIP_ICMP6_IN_OFF_CTX + EMBED_SIZEOF(Icmp6InCtx) <= IDEMIP_ICMP6_IN_BORROW,
    "IDEMIP_ICMP6_IN_BORROW is short of the operand block and the context - raise it in idemip_config.h");

// The regions, at their offsets in the caller's borrow.
#define ICMP6_IN_CTX(w) ((Icmp6InCtx *)(void *)((w) + IDEMIP_ICMP6_IN_OFF_CTX))
#define ICMP6_IN_IO(w) IDEMIP_ICMP6_IN_IO(w)

// --- the address forms RFC 4291 names --------------------------------------

// RFC 4291 sec 2.7: "binary 11111111 at the start of the address identifies the address as being a
// multicast address."
#define ICMP6_IN_MULTICAST_TAG 0xFFu

static embed_bool icmp6_in_is_multicast(const embed_u8 *addr)
{
    return (addr[0] == ICMP6_IN_MULTICAST_TAG) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 4291 sec 2.5.2: "The address 0:0:0:0:0:0:0:0 is called the unspecified address."
static embed_bool icmp6_in_is_unspecified(const embed_u8 *addr)
{
    return idemip_bytes_zero(addr, IDEMIP_IP6_ADDR_LEN);
}

// --- the checksum ----------------------------------------------------------

// RFC 4443 sec 2.3 sums the message and the RFC 8200 sec 8.1 pseudo-header, and RFC 1071 sec 1 makes
// a span carrying its own checksum sum to all ones, so the verify is that sum against zero.
static embed_bool icmp6_in_cksum_ok(const embed_u8 *p, const embed_u8 *m, embed_word len)
{
    embed_u32 sum =
        idemip_ip6_pseudo_accum(0u, idemip_ip6_src(p), idemip_ip6_dst(p), (embed_u32)len, IDEMIP_IP6_NH_ICMPV6);
    return (idemip_cksum_final(idemip_cksum_accum(sum, m, len)) == 0u) ? EMBED_TRUE : EMBED_FALSE;
}

// --- RFC 4443 sec 2.4 (f), the token bucket --------------------------------

// "A recommended method for implementing the rate-limiting function is a token bucket, limiting the
// average rate of transmission to N ... but allowing up to B error messages to be transmitted in a
// burst, as long as the long-term average is not exceeded." One token lands every
// IDEMIP_ICMP6_ERR_TOKEN_MS, the count stops at IDEMIP_ICMP6_ERR_BUCKET, and a gap of a whole bucket
// or more fills it in one step so the loop runs at most IDEMIP_ICMP6_ERR_BUCKET times.
#define ICMP6_IN_BUCKET_MS ((embed_u32)IDEMIP_ICMP6_ERR_BUCKET * (embed_u32)IDEMIP_ICMP6_ERR_TOKEN_MS)

// RFC 4443 sec 2.4: "The rate-limiting parameters SHOULD be configurable."
static void icmp6_in_refill(Icmp6InCtx *ctx, embed_u32 now_ms)
{
    if (ctx->tokens >= (embed_u8)IDEMIP_ICMP6_ERR_BUCKET)
    {
        ctx->tokens = (embed_u8)IDEMIP_ICMP6_ERR_BUCKET;
        ctx->refill_ms = now_ms;
        return;
    }
    embed_u32 elapsed = now_ms - ctx->refill_ms;
    if (elapsed >= ICMP6_IN_BUCKET_MS)
    {
        ctx->tokens = (embed_u8)IDEMIP_ICMP6_ERR_BUCKET;
        ctx->refill_ms = now_ms;
        return;
    }
    while (elapsed >= (embed_u32)IDEMIP_ICMP6_ERR_TOKEN_MS && ctx->tokens < (embed_u8)IDEMIP_ICMP6_ERR_BUCKET)
    {
        ctx->tokens = (embed_u8)(ctx->tokens + 1u);
        ctx->refill_ms += (embed_u32)IDEMIP_ICMP6_ERR_TOKEN_MS;
        elapsed -= (embed_u32)IDEMIP_ICMP6_ERR_TOKEN_MS;
    }
}

// RFC 4443 sec 2.4 (f): one token for one message. With none left the answer is BUSY, because the clock gives another.
//
// RFC 4443 sec 2.4: "an IPv6 node MUST limit the rate of ICMPv6 error messages it originates."
static embed_bool icmp6_in_token(Icmp6InCtx *ctx, Icmp6InIo *io, embed_u32 now_ms)
{
    icmp6_in_refill(ctx, now_ms);
    io->tokens = ctx->tokens;
    if (ctx->tokens == 0u)
    {
        io->suppress = IDEMIP_ICMP6_IN_SUPPRESS_RATE;
        io->status = IDEMIP_BUSY;
        return EMBED_FALSE;
    }
    ctx->tokens = (embed_u8)(ctx->tokens - 1u);
    io->tokens = ctx->tokens;
    return EMBED_TRUE;
}

// --- RFC 4443 sec 2.4 (e), the rules an error message is refused by --------

// The type at the head of the invoking packet's own ICMPv6 message, which (e.1) and (e.2) test. Only
// the first fragment carries that head (RFC 8200 sec 4.5), so a later one reports none.
static embed_bool icmp6_in_invoking_type(const embed_u8 *p, embed_word len, embed_u8 *type)
{
    const IdemIpIp6Chain c = idemip_ip6_walk(p, len);
    if (!c.ok || c.next_hdr != IDEMIP_IP6_NH_ICMPV6)
    {
        return EMBED_FALSE;
    }
    // Not measured on the offset: idemip_ip6_walk stops at a Fragment header whose offset is not
    // zero and leaves the Fragment header itself as the next one, so the test above has already
    // answered a later fragment. It is written because RFC 8200 sec 4.5 puts the upper-layer header
    // "in the first fragment" alone, and the type read below is out of that header.
    if (c.fragmented && idemip_ip6_frag_offset_bytes(p + c.frag_hdr) != 0u) // GCOVR_EXCL_BR_LINE
    {
        return EMBED_FALSE; // GCOVR_EXCL_LINE
    }
    if (c.offset + IDEMIP_ICMP6_HDR_LEN > len)
    {
        return EMBED_FALSE;
    }
    *type = idemip_icmp6_type(p + c.offset);
    return EMBED_TRUE;
}

// "(There are two exceptions to this rule: (1) the Packet Too Big Message (Section 3.2) to allow Path
// MTU discovery to work for IPv6 multicast, and (2) the Parameter Problem Message, Code 2 (Section
// 3.4) reporting an unrecognized IPv6 option (see Section 4.2 of [IPv6]) that has the Option Type
// highest-order two bits set to 10)." The sec 3.4 Pointer "Identifies the octet offset within the
// invoking packet where the error was detected", which for Code 2 is that Option Type octet. The
// exceptions carry from (e.3) to (e.4) and (e.5).
static embed_bool icmp6_in_mcast_exception(const Icmp6InErrArgs *a, embed_word avail)
{
    if (a->type == (embed_u8)IDEMIP_ICMP6_PACKET_TOO_BIG)
    {
        return EMBED_TRUE;
    }
    if (a->type == (embed_u8)IDEMIP_ICMP6_PARAMETER_PROBLEM && a->code == IDEMIP_ICMP6_PP_UNREC_OPTION &&
        a->word < avail && (a->invoking[a->word] & IDEMIP_IP6_OPT_ACT_MASK) == IDEMIP_IP6_OPT_ACT_DISCARD_ICMP)
    {
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

// The six rules of sec 2.4 (e), in the order it lists them. "NOTE: THE RESTRICTIONS UNDER (e) AND (f)
// ABOVE TAKE PRECEDENCE OVER ANY REQUIREMENT ELSEWHERE IN THIS DOCUMENT FOR ORIGINATING ICMP ERROR
// MESSAGES."
static embed_u8 icmp6_in_suppressed(const Icmp6InErrArgs *a, embed_word avail)
{
    embed_u8 invoked = 0u;
    if (icmp6_in_invoking_type(a->invoking, avail, &invoked))
    {
        // (e.1) "An ICMPv6 error message.", which sec 2.1 identifies "by a zero in the high-order bit"
        if ((invoked & IDEMIP_ICMP6_INFORMATIONAL) == 0u)
        {
            return IDEMIP_ICMP6_IN_SUPPRESS_ERROR;
        }
        // (e.2) "An ICMPv6 redirect message [IPv6-DISC]."
        if (invoked == IDEMIP_ICMP6_IN_ND_REDIRECT)
        {
            return IDEMIP_ICMP6_IN_SUPPRESS_REDIRECT;
        }
    }
    const embed_bool exception = icmp6_in_mcast_exception(a, avail);
    // (e.3) "A packet destined to an IPv6 multicast address."
    if (icmp6_in_is_multicast(idemip_ip6_dst(a->invoking)) && !exception)
    {
        return IDEMIP_ICMP6_IN_SUPPRESS_DST_MCAST;
    }
    // (e.4) "A packet sent as a link-layer multicast"
    if (a->link_mcast && !exception)
    {
        return IDEMIP_ICMP6_IN_SUPPRESS_LINK_MCAST;
    }
    // (e.5) "A packet sent as a link-layer broadcast"
    if (a->link_bcast && !exception)
    {
        return IDEMIP_ICMP6_IN_SUPPRESS_LINK_BCAST;
    }
    // (e.6) "A packet whose source address does not uniquely identify a single node -- e.g., the IPv6
    // Unspecified Address, an IPv6 multicast address, or an address known by the ICMP message
    // originator to be an IPv6 anycast address."
    const embed_u8 *src = idemip_ip6_src(a->invoking);
    if (icmp6_in_is_unspecified(src) || icmp6_in_is_multicast(src) || a->src_anycast)
    {
        return IDEMIP_ICMP6_IN_SUPPRESS_SRC;
    }
    return IDEMIP_ICMP6_IN_SUPPRESS_NONE;
}

// --- the arriving message --------------------------------------------------

// Everything a call reports, zeroed, so a refused call leaves no result of an earlier one behind.
static void icmp6_in_result_clear(Icmp6InIo *io)
{
    io->src = EMBED_NULL;
    io->dst = EMBED_NULL;
    io->out_len = 0u;
    io->msg_off = 0u;
    io->msg_len = 0u;
    io->mtu = 0u;
    io->pointer = 0u;
    io->id = 0u;
    io->seq = 0u;
    io->act = 0u;
    io->type = 0u;
    io->code = 0u;
    io->proto = 0u;
    io->suppress = IDEMIP_ICMP6_IN_SUPPRESS_NONE;
    io->quote_len = 0u;
    io->ext_len = 0u;
    io->cksum_ok = EMBED_FALSE;
    io->bad_len = EMBED_FALSE;
    io->truncated = EMBED_FALSE;
}

// The quote of the packet that caused an error, behind the 8-octet head of the message. With
// IDEMIP_ENABLE_ICMP_MULTIPART, the RFC 4884 sec 4 length attribute of a Destination Unreachable or a
// Time Exceeded bounds it, and an ICMP Extension Structure can follow it. RFC 4884 sec 4.6 defines no
// extension for the other two types, "because these messages lack space for a length attribute."
static embed_bool icmp6_in_quote_split(Icmp6InIo *io, const embed_u8 *msg, embed_word body_len)
{
#if IDEMIP_ENABLE_ICMP_MULTIPART
    if (io->type == (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE || io->type == (embed_u8)IDEMIP_ICMP6_TIME_EXCEEDED)
    {
        // Explicit cast widens the length octet to the width of the octet count.
        const embed_word field_len = (embed_word)msg[IDEMIP_ICMP6_OFF_LENGTH] * IDEMIP_ICMP6_LENGTH_UNIT;
        const IdemIpIcmpExtSplit split = icmp_ext.split(msg + IDEMIP_ICMP6_ERR_HDR_LEN, body_len, field_len);
        io->quote_len = split.quote_len;
        io->ext_len = split.ext_len;
        return split.ok;
    }
#else
    (void)msg; // only the length attribute reads the message, and this build reads none
#endif
    io->quote_len = body_len;
    return EMBED_TRUE;
}

// RFC 4443 sec 2.4 (d): "the upper-layer protocol type is extracted from the original packet
// (contained in the body of the ICMPv6 error message)". A body too short to walk, or one whose chain
// does not close, retrieves none, and sec 2.4 (d) then drops the message.
//
// RFC 4443 sec 3.1: "A node receiving the ICMPv6 Destination Unreachable message MUST notify the upper-layer process if
// the relevant process can be identified"
// RFC 4443 sec 3.2: "An incoming Packet Too Big message MUST be passed to the upper-layer process if the relevant
// process can be identified"
// RFC 4443 sec 3.3: "An incoming Time Exceeded message MUST be passed to the upper-layer process if the relevant
// process can be identified"
// RFC 4443 sec 3.4: "A node receiving this ICMPv6 message MUST notify the upper-layer process if the relevant process
// can be identified"
static void icmp6_in_error_arrived(Icmp6InIo *io, const embed_u8 *msg, embed_word msg_len)
{
    if (msg_len < (embed_word)IDEMIP_ICMP6_ERR_HDR_LEN)
    {
        io->bad_len = EMBED_TRUE;
        io->act = (embed_u8)(io->act | IDEMIP_ICMP6_IN_ACT_DISCARD);
        return;
    }
    if (io->type == (embed_u8)IDEMIP_ICMP6_PACKET_TOO_BIG)
    {
        io->mtu = idemip_icmp6_mtu(msg);
    }
    if (io->type == (embed_u8)IDEMIP_ICMP6_PARAMETER_PROBLEM)
    {
        io->pointer = idemip_icmp6_pointer(msg);
    }
    const embed_u8 *body = msg + IDEMIP_ICMP6_ERR_HDR_LEN;
    // Explicit cast narrows the body: the message has its header at least.
    if (!icmp6_in_quote_split(io, msg, (embed_word)(msg_len - IDEMIP_ICMP6_ERR_HDR_LEN)))
    {
        io->bad_len = EMBED_TRUE;
        io->act = (embed_u8)(io->act | IDEMIP_ICMP6_IN_ACT_DISCARD);
        return;
    }
    // The walk stays inside the quote, and does not run on into an extension structure.
    const embed_word body_len = io->quote_len;
    // A body shorter than an IPv6 header carries no quoted packet at all, which is a length error of
    // the message itself. Past that, RFC 4443 sec 2.4 (d) names the two outcomes below as ordinary: "In cases
    // where it is not possible to retrieve the upper-layer protocol type from the ICMPv6 message, the
    // ICMPv6 message is silently dropped after any IPv6-layer processing. One example of such a case
    // is an ICMPv6 message with an unusually large amount of extension headers that does not have the
    // upper-layer protocol type due to truncation of the original packet to meet the minimum IPv6 MTU
    // limit." sec 2.4 (c) makes the quote "as much of invoking packet as possible", so a truncated one
    // is expected, and the RFC 4293 icmpStatsInErrors counter is over "ICMP-specific errors" of the
    // received message.
    if (body_len < (embed_word)IDEMIP_IP6_OFF_PAYLOAD)
    {
        io->bad_len = EMBED_TRUE;
        io->act = (embed_u8)(io->act | IDEMIP_ICMP6_IN_ACT_DISCARD);
        return;
    }
    const IdemIpIp6Chain c = idemip_ip6_walk(body, body_len);
    if (!c.ok || c.next_hdr == IDEMIP_IP6_NH_NONE)
    {
        io->truncated = EMBED_TRUE;
        io->act = (embed_u8)(io->act | IDEMIP_ICMP6_IN_ACT_DISCARD);
        return;
    }
    io->proto = c.next_hdr;
    io->act = (embed_u8)(io->act | IDEMIP_ICMP6_IN_ACT_TRANSPORT);
}

// RFC 4443 sec 4.2: Type 129, "The identifier from the invoking Echo Request message", its Sequence
// Number, and "The data received in the ICMPv6 Echo Request message MUST be returned entirely and
// unmodified". The request lies in the caller's receive storage, so the reply is built out of it
// rather than over it, and sec 2.3's checksum is written last.
static void icmp6_in_build_echo_reply(Icmp6InIo *io, const embed_u8 *msg, embed_word msg_len)
{
    // Explicit cast narrows the data: the message has its header at least.
    const embed_word data_len = (embed_word)(msg_len - IDEMIP_ICMP6_ECHO_HDR_LEN);
    const embed_word n =
        idemip_icmp6_echo_reply_build(io->recv_args.out, io->id, io->seq, msg + IDEMIP_ICMP6_ECHO_HDR_LEN, data_len);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = io->recv_args.out + IDEMIP_ICMP6_OFF_CKSUM,
               .val = idemip_icmp6_cksum_compute(io->recv_args.out, n, io->src, io->dst), .width = MMGR_ENDIAN_16);
    io->out_len = n;
    io->act = (embed_u8)(io->act | IDEMIP_ICMP6_IN_ACT_REPLY);
}

// --- the entries -----------------------------------------------------------

void idemip_icmp6_in_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = (embed_word)IDEMIP_ICMP6_IN_BORROW);
    Icmp6InCtx *ctx = ICMP6_IN_CTX(work);
    ctx->ready = ICMP6_IN_READY;
    ctx->tokens = (embed_u8)IDEMIP_ICMP6_ERR_BUCKET; // sec 2.4 (f): a full bucket allows the first burst
    ICMP6_IN_IO(work)->status = IDEMIP_OK;
}

// One message that arrived in an IPv6 packet, found by stepping the RFC 8200 sec 4 chain to it. A
// message the sec 2.3 checksum refuses, one shorter than its type needs, and an informational type
// this build does not implement are all discarded, which is RFC 4443 sec 2.4 (b): "If an ICMPv6 informational
// message of unknown type is received, it MUST be silently discarded." The RFC 2710 and RFC 4861
// types are their own units' and reach those before this entry.
//
// RFC 8504 sec 5.8: "ICMPv6 [RFC4443] MUST be supported."
//
// RFC 4443 sec 2: "MUST be fully implemented by every IPv6 node."
// RFC 4443 sec 2.2: "If the node has more than one unicast address, it MUST choose the Source Address of the message as
// follows"
// RFC 4443 sec 2.2: "the Source Address of the reply MUST be that same address."
// RFC 4443 sec 2.4: "If an ICMPv6 error message of unknown type is received at its destination, it MUST be passed to
// the upper-layer process that originated the packet that caused the error"
// RFC 4443 sec 4.1: "Every node MUST implement an ICMPv6 Echo responder function that receives Echo Requests and
// originates corresponding Echo Replies."
// RFC 4443 sec 4.2: "Every node MUST implement an ICMPv6 Echo responder function that receives Echo Requests and
// originates corresponding Echo Replies."
// RFC 4443 sec 4.2: "The source address of an Echo Reply sent in response to a unicast Echo Request message MUST be the
// same as the destination address of that Echo Request message."
// RFC 4443 sec 4.2: "An Echo Reply SHOULD be sent in response to an Echo Request message sent to an IPv6 multicast or
// anycast address."
//
// RFC 4443 sec 2.4: "Implementations MUST observe the following rules when processing ICMPv6 messages"
// RFC 4890 sec 4.3.4: "Note that the base ICMPv6 specification requires that received informational messages with
// unknown types must be silently discarded."
// RFC 4890 sec 4.4.5: "Note that the base ICMPv6 specification requires that received informational messages with
// unknown types must be silently discarded."
void idemip_icmp6_in_recv(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Icmp6InIo *io = ICMP6_IN_IO(work);
    icmp6_in_result_clear(io);
    io->status = IDEMIP_ERR;
    if (ICMP6_IN_CTX(work)->ready != ICMP6_IN_READY)
    {
        return;
    }
    const Icmp6InRecvArgs *a = &io->recv_args;
    if (a->packet == EMBED_NULL || a->out == EMBED_NULL || a->if_addr == EMBED_NULL || a->len < IDEMIP_IPV6_HDR_LEN)
    {
        return;
    }
    if (idemip_ip6_version(a->packet) != IDEMIP_IP6_VERSION)
    {
        return;
    }
    const IdemIpIp6Chain c = idemip_ip6_walk(a->packet, a->len);
    if (!c.ok || c.next_hdr != IDEMIP_IP6_NH_ICMPV6)
    {
        return;
    }
    const embed_word msg_len = (embed_word)idemip_ip6_upper_len(a->packet, &c);
    if (c.offset + msg_len > a->len)
    {
        return; // the Payload Length names more than the caller can read
    }
    const embed_u8 *msg = a->packet + c.offset;
    const embed_u8 *dst = idemip_ip6_dst(a->packet);

    io->msg_off = c.offset;
    io->msg_len = msg_len;
    // sec 2.2 (a): a reply to a message sent to one of the node's unicast addresses takes that same
    // address, and sec 4.2 sends one to a multicast or anycast request from "a unicast address
    // belonging to the interface on which the Echo Request message was received".
    io->src = (icmp6_in_is_multicast(dst) || a->dst_anycast) ? a->if_addr : dst;
    io->dst = idemip_ip6_src(a->packet);
    io->status = IDEMIP_OK;

    if (msg_len < (embed_word)IDEMIP_ICMP6_HDR_LEN)
    {
        io->bad_len = EMBED_TRUE;
        io->act = IDEMIP_ICMP6_IN_ACT_DISCARD;
        return;
    }
    io->type = idemip_icmp6_type(msg);
    io->code = idemip_icmp6_code(msg);
    io->cksum_ok = icmp6_in_cksum_ok(a->packet, msg, msg_len);
    if (!io->cksum_ok)
    {
        io->act = IDEMIP_ICMP6_IN_ACT_DISCARD;
        return;
    }
    // sec 2.4 (a): an error message of unknown type "MUST be passed to the upper-layer process that
    // originated the packet that caused the error", which is the same path the four sec 3 types take.
    if (!idemip_icmp6_is_informational(msg))
    {
        icmp6_in_error_arrived(io, msg, msg_len);
        return;
    }
    if (io->type != (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST && io->type != (embed_u8)IDEMIP_ICMP6_ECHO_REPLY)
    {
        io->act = IDEMIP_ICMP6_IN_ACT_DISCARD;
        return;
    }
    if (msg_len < (embed_word)IDEMIP_ICMP6_ECHO_HDR_LEN)
    {
        io->bad_len = EMBED_TRUE;
        io->act = IDEMIP_ICMP6_IN_ACT_DISCARD;
        return;
    }
    io->id = idemip_icmp6_id(msg);
    io->seq = idemip_icmp6_seq(msg);
    if (io->type == (embed_u8)IDEMIP_ICMP6_ECHO_REPLY)
    {
        io->act = IDEMIP_ICMP6_IN_ACT_USER;
        return;
    }
    // RFC 4291 sec 2.5.2: "The unspecified address must not be used as the destination address of IPv6 packets", which
    // the reply has.
    if (icmp6_in_is_unspecified(idemip_ip6_src(a->packet)))
    {
        io->act = IDEMIP_ICMP6_IN_ACT_DISCARD;
        return;
    }
    if (a->out_cap < msg_len)
    {
        // sec 4.2 returns the data "entirely and unmodified" and states no truncation, so a buffer
        // that cannot hold it all builds nothing.
        icmp6_in_result_clear(io);
        io->status = IDEMIP_ERR;
        return;
    }
    icmp6_in_build_echo_reply(io, msg, msg_len);
}

// One sec 3 error message about a packet, its head and its clamped quote written by icmpv6.h. sec 2.4
// (c): "Every ICMPv6 error message (type < 128) MUST include as much of the IPv6 offending (invoking)
// packet (the packet that caused the error) as possible without making the error message packet
// exceed the minimum IPv6 MTU".
void idemip_icmp6_in_error(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Icmp6InIo *io = ICMP6_IN_IO(work);
    icmp6_in_result_clear(io);
    io->status = IDEMIP_ERR;
    Icmp6InCtx *ctx = ICMP6_IN_CTX(work);
    if (ctx->ready != ICMP6_IN_READY)
    {
        return;
    }
    const Icmp6InErrArgs *a = &io->err_args;
    io->tokens = ctx->tokens;
    if (a->invoking == EMBED_NULL || a->out == EMBED_NULL || a->if_addr == EMBED_NULL || a->len < IDEMIP_IPV6_HDR_LEN)
    {
        return;
    }
    if (idemip_ip6_version(a->invoking) != IDEMIP_IP6_VERSION)
    {
        return;
    }
    io->type = a->type;
    io->code = a->code;
    if (a->type < (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE || a->type > (embed_u8)IDEMIP_ICMP6_PARAMETER_PROBLEM)
    {
        return; // not one of the four types sec 3 defines
    }
    // sec 3.1 and RFC 4443 sec 3.3 Unused: "It must be initialized to zero by the originator and ignored by the
    // receiver." The RFC 4884 sec 4 length attribute lies in it, and a message with no extension
    // structure carries zero there.
    if ((a->type == (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE || a->type == (embed_u8)IDEMIP_ICMP6_TIME_EXCEEDED) &&
        a->word != 0u)
    {
        return;
    }
    // RFC 8200 sec 3 Payload Length bounds the packet, and a frame carrying padding behind it reads
    // longer, so the quote runs to whichever ends first.
    // The sum can pass 65535. Explicit cast narrows it where it is the smaller one.
    const embed_u32 pkt_len = (embed_u32)IDEMIP_IPV6_HDR_LEN + idemip_ip6_payload_len(a->invoking);
    const embed_word avail = (pkt_len < a->len) ? (embed_word)pkt_len : a->len;
    io->suppress = icmp6_in_suppressed(a, avail);
    if (io->suppress != IDEMIP_ICMP6_IN_SUPPRESS_NONE)
    {
        return; // the rule refused it, and no later call about this packet succeeds
    }
    const embed_word quote = idemip_icmp6_err_quote_len(avail);
    const embed_word out_len = (embed_word)IDEMIP_ICMP6_ERR_HDR_LEN + quote;
    if (a->out_cap < out_len)
    {
        return;
    }
    // sec 2.4 (f) is answered last, so a token is spent only on a message that is actually built.
    if (!icmp6_in_token(ctx, io, a->now_ms))
    {
        return;
    }

    // sec 2.2 (a): "If the message is a response to a message sent to one of the node's unicast
    // addresses, the Source Address of the reply MUST be that same address." (b) covers every other
    // destination the invoking packet could carry - "a multicast group address, an anycast address
    // implemented by the node, or a unicast address that does not belong to the node" - and requires
    // "a unicast address belonging to the node", which is the interface's. A multicast destination is
    // never a node's unicast address, so it takes the interface's whatever the caller reports.
    const embed_u8 *dst = idemip_ip6_dst(a->invoking);
    io->src = (a->dst_local_unicast && !icmp6_in_is_multicast(dst)) ? dst : a->if_addr;
    io->dst = idemip_ip6_src(a->invoking);
    io->out_len = idemip_icmp6_err_build(a->out, a->type, a->code, a->word, a->invoking, avail);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = a->out + IDEMIP_ICMP6_OFF_CKSUM,
               .val = idemip_icmp6_cksum_compute(a->out, io->out_len, io->src, io->dst), .width = MMGR_ENDIAN_16);
    io->status = IDEMIP_OK;
}

#if IDEMIP_ENABLE_FORWARD

// The octets that the message has for the packet: the room of the buffer, and that of a packet of the minimum MTU (RFC
// 4861 sec 4.6.3). Each is at most a multiple of the 8 octets that an option counts.
//
// RFC 4861 sec 9: "The amount of data to include in the Redirected Header option MUST be limited so that the entire
// redirect packet does not exceed the minimum MTU required to support IPv6 as specified in [IPv6]."
static embed_word icmp6_in_redirect_room(const Icmp6InRedirectArgs *a, embed_word head)
{
    const embed_word message = (embed_word)IDEMIP_IPV6_MIN_MTU - IDEMIP_IPV6_HDR_LEN;
    const embed_word most = (a->out_cap < message) ? a->out_cap : message;
    // Explicit cast narrows a room of 1240 octets at most.
    return (embed_word)((most > head) ? ((embed_u32)(most - head) & ~7u) : 0u);
}

// RFC 4861 sec 4.5: the source is "the link-local address assigned to the interface from which this message is sent".
// The target is the destination, and "Otherwise, the target is a better first-hop router and the Target Address MUST be
// the router's link-local address".
static embed_bool icmp6_in_redirect_ok(const Icmp6InRedirectArgs *a)
{
    return (embed_bool)(a->packet != EMBED_NULL && a->out != EMBED_NULL && a->src != EMBED_NULL &&
                        a->target != EMBED_NULL && a->len >= IDEMIP_IPV6_HDR_LEN &&
                        idemip_ip6_version(a->packet) == IDEMIP_IP6_VERSION &&
                        idemip_ip6_addr_type(a->src) == IDEMIP_IP6_TYPE_LINK_LOCAL &&
                        (idemip_ip6_addr_type(a->target) == IDEMIP_IP6_TYPE_LINK_LOCAL ||
                         idemip_bytes_eq(a->target, idemip_ip6_dst(a->packet), IDEMIP_IP6_ADDR_LEN)));
}

// RFC 4861 sec 4.5: "It MUST be initialized to zero by the sender and MUST be ignored by the receiver."
//
// RFC 4861 sec 4.5: "It SHOULD be included (if known)."
// RFC 4861 sec 4.6.3: "They MUST be initialized to zero by the sender and MUST be ignored by the receiver."
// RFC 4861 sec 8.2: "A router MUST limit the rate at which Redirect messages are sent, in order to limit the bandwidth
// and processing costs incurred by the Redirect messages"
void idemip_icmp6_in_redirect(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Icmp6InIo *const io = ICMP6_IN_IO(work);
    icmp6_in_result_clear(io);
    io->status = IDEMIP_ERR;
    const Icmp6InRedirectArgs *const a = &io->redirect_args;
    if (ICMP6_IN_CTX(work)->ready != ICMP6_IN_READY || !icmp6_in_redirect_ok(a))
    {
        return;
    }
    io->type = (embed_u8)IDEMIP_ICMP6_REDIRECT;
    const embed_u8 *const src = idemip_ip6_src(a->packet);
    // RFC 4861 sec 8.2 has a neighbor as the source, and no group as the destination.
    if (icmp6_in_is_multicast(idemip_ip6_dst(a->packet)))
    {
        io->suppress = IDEMIP_ICMP6_IN_SUPPRESS_DST_MCAST;
        return;
    }
    if (icmp6_in_is_unspecified(src) || icmp6_in_is_multicast(src))
    {
        io->suppress = IDEMIP_ICMP6_IN_SUPPRESS_SRC;
        return;
    }
    const embed_word unit = (embed_word)1u << IDEMIP_ICMP6_ND_OPT_UNIT_SHIFT;
    const embed_word lladdr_len = (a->target_ll != EMBED_NULL) ? unit : 0u;
    const embed_word head = (embed_word)IDEMIP_ICMP6_RD_HDR_LEN + lladdr_len + IDEMIP_ICMP6_ND_OPT_OFF_RD_DATA;
    const embed_word room = icmp6_in_redirect_room(a, head);
    if (room < IDEMIP_IPV6_HDR_LEN)
    {
        return;
    }
    // The sum can pass 65535. Explicit cast narrows it where it is the smaller one.
    const embed_u32 packet_len = (embed_u32)IDEMIP_IPV6_HDR_LEN + idemip_ip6_payload_len(a->packet);
    const embed_word avail = (packet_len < a->len) ? (embed_word)packet_len : a->len;
    const embed_word quote = (avail < room) ? avail : room;
    const embed_word data = (quote + unit - 1u) & ~(unit - 1u);
    if (!icmp6_in_token(ICMP6_IN_CTX(work), io, a->now_ms))
    {
        return;
    }
    mmgr_buf_zero(a->out, head + data);
    idemip_icmp6_hdr_write(a->out, (embed_u8)IDEMIP_ICMP6_REDIRECT, 0u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = a->out + IDEMIP_ICMP6_OFF_RD_TARGET, .src = a->target,
               .bytes = IDEMIP_IP6_ADDR_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = a->out + IDEMIP_ICMP6_OFF_RD_DEST, .src = idemip_ip6_dst(a->packet),
               .bytes = IDEMIP_IP6_ADDR_LEN);
    if (a->target_ll != EMBED_NULL)
    {
        embed_u8 *const lladdr = a->out + IDEMIP_ICMP6_RD_HDR_LEN;
        lladdr[IDEMIP_ICMP6_ND_OPT_OFF_TYPE] = (embed_u8)IDEMIP_ICMP6_ND_OPT_TLLA;
        lladdr[IDEMIP_ICMP6_ND_OPT_OFF_LEN] = 1u;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = lladdr + IDEMIP_ICMP6_ND_OPT_OFF_LLADDR, .src = a->target_ll,
                   .bytes = IDEMIP_MAC_LEN);
    }
    embed_u8 *const redirected = a->out + IDEMIP_ICMP6_RD_HDR_LEN + lladdr_len;
    redirected[IDEMIP_ICMP6_ND_OPT_OFF_TYPE] = (embed_u8)IDEMIP_ICMP6_ND_OPT_RD_HDR;
    // Explicit cast narrows the count of 8 octets, which the minimum MTU bounds to 149
    redirected[IDEMIP_ICMP6_ND_OPT_OFF_LEN] =
        (embed_u8)((IDEMIP_ICMP6_ND_OPT_OFF_RD_DATA + data) >> IDEMIP_ICMP6_ND_OPT_UNIT_SHIFT);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = redirected + IDEMIP_ICMP6_ND_OPT_OFF_RD_DATA, .src = a->packet,
               .bytes = quote);
    io->src = a->src;
    io->dst = src;
    io->out_len = head + data;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = a->out + IDEMIP_ICMP6_OFF_CKSUM,
               .val = idemip_icmp6_cksum_compute(a->out, io->out_len, io->src, io->dst), .width = MMGR_ENDIAN_16);
    io->status = IDEMIP_OK;
}

#endif // IDEMIP_ENABLE_FORWARD

EMBED_END_DECLS
