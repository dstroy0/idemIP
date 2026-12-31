// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip6_frag.c
 * @brief The cursor RFC 8200 sec 4.5 walks a packet's Fragmentable Part with.
 *
 * The context is this file's. Every entry is a function of the one pointer it is handed: the operand
 * block and the context are both regions of that borrow, at compile-time offsets, and no entry reads
 * or writes a byte outside it and the caller's own two buffers.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/common_defines.h"
#include "src/ip/ip6_frag.h"

#if IDEMIP_ENABLE_IPV6

#include "src/ip/ipv6_defines.h"

EMBED_BEGIN_DECLS

// The mark clear leaves in the context. A borrow that was never cleared reads zero here and every
// entry but clear refuses it.
#define IP6_FRAG_READY 0x49503646u

// The low three bits of an octet count, which the "8-octet units" of the Fragment Offset clears.
#define IP6_FRAG_UNIT_MASK ((embed_u16)(IDEMIP_IP6_EXT_UNIT - 1u))

// The split in progress: where the packet lies, what the chain walk found once, and how far the
// cursor has walked the Fragmentable Part.
typedef struct
{
    embed_u32 ready;
    const embed_u8 *pkt;
    embed_u32 ident;
    embed_u16 data_len;
    embed_u16 cursor;
    embed_u16 chunk;
    embed_u16 unfrag_len;
    embed_u16 nh_off;
    embed_u16 index;
    embed_u8 next_hdr;
    embed_bool split;
    embed_bool open;
    embed_bool done;
} Ip6FragCtx;

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_IP6_FRAG_OFF_CTX, EMBED_SIZEOF(Ip6FragCtx), IDEMIP_IP6_FRAG_BORROW, "ip6_frag's context");

// The head region carries the operand block and the context, and this unit holds no table, so the
// pair is the whole borrow. ip6_frag.h publishes the offsets; the assert proves the span covers them
// before anything runs.
EMBED_STATIC_ASSERT(IDEMIP_IP6_FRAG_OFF_CTX + EMBED_SIZEOF(Ip6FragCtx) <= IDEMIP_IP6_FRAG_BORROW,
                    "IDEMIP_IP6_FRAG_BORROW is short of the operand block and the context - raise it in "
                    "idemip_config.h");

// The context starts at the end of the operand block, so its offset carries the borrow's alignment.
EMBED_STATIC_ASSERT((IDEMIP_IP6_FRAG_CTX_BYTES & (IDEMIP_ALIGN - 1u)) == 0u,
                    "IDEMIP_IP6_FRAG_CTX_BYTES must be a multiple of IDEMIP_ALIGN");

// The regions, at their offsets in the caller's borrow.
#define IP6_FRAG_IO(w) IDEMIP_IP6_FRAG_IO(w)
#define IP6_FRAG_CTX(w) ((Ip6FragCtx *)(void *)((w) + IDEMIP_IP6_FRAG_OFF_CTX))

// A borrow clear has not run on holds no mark, so every entry but clear refuses it.
static embed_bool ip6_frag_ready(embed_u8 *work)
{
    return (embed_bool)(IP6_FRAG_CTX(work)->ready == IP6_FRAG_READY);
}

// --- the chain walk (RFC 8200 sec 4.5) -------------------------------------

// Where the Per-Fragment headers end and where the Next Header field of the last of them sits.
typedef struct
{
    embed_word unfrag;  ///< octets the Per-Fragment headers span, the fixed header included
    embed_word nh_off;  ///< the Next Header octet of the last of them, which becomes 44
    embed_word ext_end; ///< octets to the upper-layer header, so ext_end - unfrag is what must ride along
    embed_bool fragmented;
    embed_bool ok;
} Ip6FragChain;

// "The Per-Fragment headers must consist of the IPv6 header plus any extension headers that must be
// processed by nodes en route to the destination, that is, all headers up to and including the
// Routing header if present, else the Hop-by-Hop Options header if present, else no extension
// headers." The walk therefore records the end of the last Routing header it steps, or of a
// Hop-by-Hop Options header when no Routing header follows, and keeps going to the upper-layer
// header so the caller can be told what must ride in the first fragment.
//
// idemip_ip6_walk reports where the chain ends and whether a Fragment header is in it, but not where
// the Routing header sat, which is the one thing this split turns on, so the chain is stepped here.
//
// RFC 8504 sec 5.2: "Fragment headers MUST consist of the IPv6 header plus any extension headers that MUST be processed
// by nodes en route to the destination"
static Ip6FragChain ip6_frag_walk(const embed_u8 *pkt, embed_word len)
{
    Ip6FragChain c;
    c.unfrag = IDEMIP_IPV6_HDR_LEN;
    c.nh_off = IDEMIP_IP6_OFF_NEXT_HDR;
    c.ext_end = IDEMIP_IPV6_HDR_LEN;
    c.fragmented = EMBED_FALSE;
    c.ok = EMBED_FALSE;

    embed_word off = IDEMIP_IPV6_HDR_LEN;
    embed_u8 nh = idemip_ip6_next_hdr(pkt);
    embed_u16 hops = 0u;
    while (idemip_ip6_nh_is_ext(nh))
    {
        if (nh == IDEMIP_IP6_NH_FRAGMENT)
        {
            c.fragmented = EMBED_TRUE;
            return c;
        }
        // sec 4.1: the Hop-by-Hop Options header is the one "restricted to appear immediately after an
        // IPv6 header only".
        if (nh == IDEMIP_IP6_NH_HOPOPT && hops != 0u)
        {
            return c;
        }
        // Not measured: the walk runs only over a packet longer than the MTU, and sec 5 puts that at
        // 1280 octets at least, so there are always eight octets left where a header was named. It
        // is written because the two octets read below are that header's, and reading them out of a
        // packet that ended would be reading past it.
        if (off + IDEMIP_IP6_EXT_UNIT > len) // GCOVR_EXCL_BR_LINE
        {
            return c; // GCOVR_EXCL_LINE
        }
        const embed_word step = idemip_ip6_ext_len(pkt + off);
        if (off + step > len)
        {
            return c;
        }
        // Not measured on the last: sec 4.1 restricts a Hop-by-Hop Options header to "immediately
        // after an IPv6 header", which the test at the top of this walk answers, so one that is
        // reached here is the first header. It is written because the unfragmentable part is what
        // ends at this header, and sec 4.5 puts only the headers that must be repeated in it.
        if (nh == IDEMIP_IP6_NH_ROUTING || (nh == IDEMIP_IP6_NH_HOPOPT && hops == 0u)) // GCOVR_EXCL_BR_LINE
        {
            c.unfrag = off + step;
            c.nh_off = off;
        }
        nh = idemip_ip6_ext_next_hdr(pkt + off);
        off += step;
        hops = (embed_u16)(hops + 1u);
    }
    c.ext_end = off;
    c.ok = EMBED_TRUE;
    return c;
}

// --- the split -------------------------------------------------------------

// A packet that fits the path MTU is sent as it is: RFC 8200 sec 4.5 inserts a Fragment header only "In order to send a
// packet that is too large to fit in the MTU of the path to its destination". One that does not is cut, and everything
// the cut needs is measured here once.
//
// RFC 8504 sec 5.1: "nodes MUST NOT generate atomic fragments, i.e., where the fragment is a whole datagram."
// RFC 8504 sec 5.2: "when a node fragments an IPv6 datagram, it MUST include the entire IPv6 Header Chain in the first
// fragment."
// RFC 8200 sec 4.5: "Fragments must not be created that overlap with any other fragments created from the original
// packet."
static void ip6_frag_take(embed_u8 *work)
{
    Ip6FragIo *io = IP6_FRAG_IO(work);
    Ip6FragCtx *ctx = IP6_FRAG_CTX(work);
    const embed_u8 *pkt = io->begin_args.pkt;
    const embed_u16 mtu = io->begin_args.mtu;

    ctx->open = EMBED_FALSE;
    ctx->done = EMBED_FALSE;
    ctx->pkt = EMBED_NULL;

    if (pkt == EMBED_NULL || io->begin_args.len < IDEMIP_IPV6_HDR_LEN || idemip_ip6_version(pkt) != IDEMIP_IP6_VERSION)
    {
        io->err = IDEMIP_IP6_FRAG_ERR_HEADER;
        return;
    }
    // The header and a Payload Length can pass 65535, so the sum has 32 bits.
    const embed_u32 whole_len = (embed_u32)IDEMIP_IPV6_HDR_LEN + idemip_ip6_payload_len(pkt);
    if (whole_len > io->begin_args.len)
    {
        io->err = IDEMIP_IP6_FRAG_ERR_HEADER;
        return;
    }
    // Explicit cast narrows a length that the test above holds in the span of the caller.
    const embed_word pkt_len = (embed_word)whole_len;
    // RFC 8021 sec 4 recommends "that IPv6 atomic fragments be deprecated". An MTU below 1280 is the
    // only reason a node had to send one, so the split refuses it. A packet that fits goes out with
    // no Fragment header.
    if (mtu < IDEMIP_IPV6_MIN_MTU)
    {
        io->err = IDEMIP_IP6_FRAG_ERR_MTU;
        return;
    }

    ctx->pkt = pkt;
    ctx->ident = io->begin_args.ident;
    ctx->unfrag_len = IDEMIP_IPV6_HDR_LEN;
    ctx->nh_off = IDEMIP_IP6_OFF_NEXT_HDR;
    ctx->next_hdr = idemip_ip6_next_hdr(pkt);
    ctx->data_len = (embed_u16)(pkt_len - IDEMIP_IPV6_HDR_LEN);
    ctx->cursor = 0u;
    ctx->index = 0u;
    ctx->chunk = ctx->data_len;
    ctx->split = EMBED_FALSE;

    if (pkt_len > (embed_word)mtu)
    {
        const Ip6FragChain c = ip6_frag_walk(pkt, pkt_len);
        if (c.fragmented)
        {
            ctx->pkt = EMBED_NULL;
            io->err = IDEMIP_IP6_FRAG_ERR_FRAGMENTED;
            return;
        }
        if (!c.ok)
        {
            ctx->pkt = EMBED_NULL;
            io->err = IDEMIP_IP6_FRAG_ERR_HEADER;
            return;
        }

        const embed_word head = c.unfrag + IDEMIP_IP6_FRAG_HDR_LEN;
        if (head + IDEMIP_IP6_EXT_UNIT > (embed_word)mtu)
        {
            ctx->pkt = EMBED_NULL;
            io->err = IDEMIP_IP6_FRAG_ERR_HEADERS;
            return;
        }
        // "The lengths of the fragments must be chosen such that the resulting fragment packets fit
        // within the MTU", and each but the last "is an integer multiple of 8 octets long".
        const embed_u16 chunk = (embed_u16)(((embed_word)mtu - head) & ~(embed_word)IP6_FRAG_UNIT_MASK);
        // RFC 8200: "(3) Extension headers, if any, and the Upper-Layer header. These headers must be in the
        // first fragment." RFC 7112 sec 5 makes it a MUST: "When a host fragments an IPv6 datagram, it
        // MUST include the entire IPv6 Header Chain in the First Fragment." Their octets lead the
        // Fragmentable Part, so the first fragment has to reach past them and into the upper-layer
        // header, never stop on the boundary between them.
        // A caller that knows the upper-layer header's own length names it; one that does not still
        // gets the octet that makes the difference between reaching it and not.
        const embed_word upper = (io->begin_args.upper_hdr_len != 0u) ? (embed_word)io->begin_args.upper_hdr_len : 1u;
        if ((embed_word)chunk < (c.ext_end - c.unfrag) + upper)
        {
            ctx->pkt = EMBED_NULL;
            io->err = IDEMIP_IP6_FRAG_ERR_HEADERS;
            return;
        }

        ctx->unfrag_len = (embed_u16)c.unfrag;
        ctx->nh_off = (embed_u16)c.nh_off;
        ctx->next_hdr = pkt[c.nh_off];
        ctx->data_len = (embed_u16)(pkt_len - c.unfrag);
        ctx->chunk = chunk;
        ctx->split = EMBED_TRUE;
    }

    ctx->open = EMBED_TRUE;
    io->split = ctx->split;
    io->unfrag_len = ctx->unfrag_len;
    io->next_hdr = ctx->next_hdr;
    io->status = IDEMIP_OK;
}

// --- one fragment packet ---------------------------------------------------

// "The Per-Fragment headers of the original packet, with the Payload Length of the original IPv6
// header changed to contain the length of this fragment packet only (excluding the length of the
// IPv6 header itself), and the Next Header field of the last header of the Per-Fragment headers
// changed to 44", then the Fragment header, then the fragment.
static void ip6_frag_emit(const Ip6FragCtx *ctx, embed_u8 *out, embed_u16 chunk, embed_bool more)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = ctx->pkt, .size = ctx->unfrag_len);
    out[ctx->nh_off] = IDEMIP_IP6_NH_FRAGMENT;
    idemip_ip6_set_payload_len(out,
                               (embed_u16)((ctx->unfrag_len - IDEMIP_IPV6_HDR_LEN) + IDEMIP_IP6_FRAG_HDR_LEN + chunk));
    idemip_ip6_frag_build(out + ctx->unfrag_len, ctx->next_hdr, ctx->cursor, more, ctx->ident);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out + ctx->unfrag_len + IDEMIP_IP6_FRAG_HDR_LEN,
               .at = ctx->pkt + ctx->unfrag_len + ctx->cursor, .size = chunk);
}

// The fragment packet the cursor stands on, into the caller's buffer.
//
// RFC 8504 sec 5.1: "IPv6 nodes MUST not create overlapping fragments."
//
// RFC 5722 sec 4: "IPv6 nodes transmitting datagrams that need to be fragmented MUST NOT create overlapping fragments."
static void ip6_frag_write(embed_u8 *work)
{
    Ip6FragIo *io = IP6_FRAG_IO(work);
    Ip6FragCtx *ctx = IP6_FRAG_CTX(work);
    embed_u8 *out = io->next_args.out;

    if (!ctx->open)
    {
        io->err = IDEMIP_IP6_FRAG_ERR_STATE;
        return;
    }
    if (ctx->done)
    {
        io->err = IDEMIP_IP6_FRAG_ERR_DONE;
        return;
    }

    const embed_u16 left = (embed_u16)(ctx->data_len - ctx->cursor);
    const embed_u16 chunk = (embed_u16)((left > ctx->chunk) ? ctx->chunk : left);
    const embed_u16 hdr_len =
        (embed_u16)(ctx->split ? (ctx->unfrag_len + IDEMIP_IP6_FRAG_HDR_LEN) : IDEMIP_IPV6_HDR_LEN);
    const embed_u16 len = (embed_u16)(hdr_len + chunk);
    if (out == EMBED_NULL || io->next_args.cap < (embed_word)len)
    {
        io->err = IDEMIP_IP6_FRAG_ERR_ROOM;
        return;
    }

    const embed_bool more = (embed_bool)(((embed_u32)ctx->cursor + chunk < ctx->data_len) ? EMBED_TRUE : EMBED_FALSE);

    if (!ctx->split)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = ctx->pkt, .size = len);
    }
    else
    {
        ip6_frag_emit(ctx, out, chunk, more);
    }

    io->index = ctx->index;
    io->offset = ctx->cursor;
    io->more = more;
    io->len = len;
    io->hdr_len = hdr_len;
    io->data_len = chunk;
    io->unfrag_len = ctx->unfrag_len;
    io->next_hdr = ctx->next_hdr;
    io->status = IDEMIP_OK;

    ctx->cursor = (embed_u16)(ctx->cursor + chunk);
    ctx->index = (embed_u16)(ctx->index + 1u);
    ctx->done = (embed_bool)(ctx->cursor >= ctx->data_len);
}

// --- the entries -----------------------------------------------------------

void idemip_ip6_frag_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_IP6_FRAG_OFF_CTX, .val = 0,
               .bytes = (embed_word)IDEMIP_IP6_FRAG_BORROW - IDEMIP_IP6_FRAG_OFF_CTX);
    IP6_FRAG_CTX(work)->ready = IP6_FRAG_READY;
    IP6_FRAG_IO(work)->status = IDEMIP_OK;
}

void idemip_ip6_frag_begin(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6FragIo *io = IP6_FRAG_IO(work);
    io->status = IDEMIP_ERR;
    io->err = IDEMIP_IP6_FRAG_ERR_STATE;
    io->split = EMBED_FALSE;
    io->more = EMBED_FALSE;
    io->index = 0u;
    io->offset = 0u;
    io->len = 0u;
    io->hdr_len = 0u;
    io->data_len = 0u;
    io->unfrag_len = 0u;
    io->next_hdr = IDEMIP_IP6_NH_NONE;
    if (!ip6_frag_ready(work))
    {
        return;
    }
    io->err = IDEMIP_IP6_FRAG_ERR_NONE;
    ip6_frag_take(work);
}

void idemip_ip6_frag_next(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6FragIo *io = IP6_FRAG_IO(work);
    io->status = IDEMIP_ERR;
    io->err = IDEMIP_IP6_FRAG_ERR_STATE;
    io->more = EMBED_FALSE;
    io->index = 0u;
    io->offset = 0u;
    io->len = 0u;
    io->hdr_len = 0u;
    io->data_len = 0u;
    if (!ip6_frag_ready(work))
    {
        return;
    }
    io->err = IDEMIP_IP6_FRAG_ERR_NONE;
    ip6_frag_write(work);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6
