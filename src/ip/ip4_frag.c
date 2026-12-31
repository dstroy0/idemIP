// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip4_frag.c
 * @brief The cursor the RFC 791 sec 3.2 fragmentation procedure walks a datagram with.
 *
 * The context is this file's. Every entry is a function of the one pointer it is handed: the operand
 * block and the context are both regions of that borrow, at compile-time offsets, and no entry reads
 * or writes a byte outside it and the caller's own two buffers.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/common_defines.h"
#include "src/ip/ip4_frag.h"

#if IDEMIP_ENABLE_IPV4

#include "src/ip/ipv4_defines.h"

EMBED_BEGIN_DECLS

// The mark clear leaves in the context. A borrow that was never cleared reads zero here and every
// entry but clear refuses it.
#define IP4_FRAG_READY 0x49503446u

// The low three bits of an octet count, which "NFB <- (MTU-IHL*4)/8" then "NFB*8" clears
// (RFC 791 sec 3.2). Masking them off is that pair of operations with no divide.
#define IP4_FRAG_UNIT_MASK ((embed_u16)(IDEMIP_IP4_FRAG_UNIT - 1u))

// The split in progress: where the datagram lies, what the header procedure computed once, and how
// far the cursor has walked its data.
typedef struct
{
    embed_u32 ready;
    const embed_u8 *dgram;
    embed_u16 data_len;
    embed_u16 cursor;
    embed_u16 chunk0;
    embed_u16 chunk;
    embed_u16 units;
    embed_u16 index;
    embed_u8 hdr_len;
    embed_u8 hdr2_len;
    embed_bool omf;
    embed_bool split;
    embed_bool open;
    embed_bool done;
} Ip4FragCtx;

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_IP4_FRAG_OFF_CTX, EMBED_SIZEOF(Ip4FragCtx), IDEMIP_IP4_FRAG_BORROW, "ip4_frag's context");

// The head region carries the operand block and the context, and this unit holds no table, so the
// pair is the whole borrow. ip4_frag.h publishes the offsets; the assert proves the span covers them
// before anything runs.
EMBED_STATIC_ASSERT(IDEMIP_IP4_FRAG_OFF_CTX + EMBED_SIZEOF(Ip4FragCtx) <= IDEMIP_IP4_FRAG_BORROW,
                    "IDEMIP_IP4_FRAG_BORROW is short of the operand block and the context - raise it in "
                    "idemip_config.h");

// The context starts at the end of the operand block, so its offset carries the borrow's alignment.
EMBED_STATIC_ASSERT((IDEMIP_IP4_FRAG_CTX_BYTES & (IDEMIP_ALIGN - 1u)) == 0u,
                    "IDEMIP_IP4_FRAG_CTX_BYTES must be a multiple of IDEMIP_ALIGN");

// The regions, at their offsets in the caller's borrow.
#define IP4_FRAG_IO(w) IDEMIP_IP4_FRAG_IO(w)
#define IP4_FRAG_CTX(w) ((Ip4FragCtx *)(void *)((w) + IDEMIP_IP4_FRAG_OFF_CTX))

// A borrow clear has not run on holds no mark, so every entry but clear refuses it.
static embed_bool ip4_frag_ready(embed_u8 *work)
{
    return (embed_bool)(IP4_FRAG_CTX(work)->ready == IP4_FRAG_READY);
}

// --- the option area (RFC 791 sec 3.1) -------------------------------------

// Walk the option area and copy the options the copied flag marks, returning how many octets they
// span. A null @p out counts them without writing, which is what step (9)'s "length of options not
// copied" is measured with.
//
// "There are two cases for the format of an option: Case 1: A single octet of option-type. Case 2:
// An option-type octet, an option-length octet, and the actual option-data octets. The option-length
// octet counts the option-type octet and the option-length octet as well as the option-data octets."
// End of Option List ends the walk and No Operation is the one other single-octet type; both read
// with the copied flag clear, so neither is ever copied.
static embed_u16 ip4_frag_copy_options(const embed_u8 *dgram, embed_word hdr_len, embed_u8 *out)
{
    embed_u16 copied = 0u;
    embed_word i = IDEMIP_IPV4_HDR_LEN;
    while (i < hdr_len)
    {
        const embed_u8 type = dgram[i];
        if (type == IDEMIP_IP4_FRAG_OPT_EOL)
        {
            break;
        }
        embed_word step = 1u;
        if (type != IDEMIP_IP4_FRAG_OPT_NOP)
        {
            if (i + 1u >= hdr_len)
            {
                break; // a length octet past the header, so nothing further is readable
            }
            step = (embed_word)dgram[i + 1u];
            if (step < IDEMIP_IP4_FRAG_OPT_MIN_LEN || i + step > hdr_len)
            {
                break;
            }
        }
        if ((type & IDEMIP_IP4_FRAG_OPT_COPIED) != 0u)
        {
            if (out != EMBED_NULL)
            {
                EMBED_CALL(proxim.read, ProximusCfg, .dst = out + copied, .at = dgram + i, .size = step);
            }
            copied = (embed_u16)(copied + step);
        }
        i += step;
    }
    return copied;
}

// --- the fragmentation test (RFC 791 sec 3.2) ------------------------------

// "IF TL =< MTU THEN Submit this datagram to the next step in datagram processing ELSE IF DF = 1
// THEN discard the datagram ELSE" cut it. Everything the cut needs is computed once here: the
// reduced header of step (9), and the "NFB*8" data octets of steps (3) and (4) for the first
// fragment and for every one after it.
//
// RFC 791 sec 2.3: "(the second portion might not be an integral multiple of 8 octets, but the first must be)"
static void ip4_frag_take(embed_u8 *work)
{
    Ip4FragIo *io = IP4_FRAG_IO(work);
    Ip4FragCtx *ctx = IP4_FRAG_CTX(work);
    const embed_u8 *dgram = io->begin_args.dgram;
    const embed_u16 mtu = io->begin_args.mtu;

    ctx->open = EMBED_FALSE;
    ctx->done = EMBED_FALSE;
    ctx->dgram = EMBED_NULL;

    if (dgram == EMBED_NULL || io->begin_args.len < IDEMIP_IPV4_HDR_LEN ||
        idemip_ip4_verify(dgram, io->begin_args.len) != IDEMIP_OK)
    {
        io->err = IDEMIP_IP4_FRAG_ERR_HEADER;
        return;
    }
    if (mtu < IDEMIP_IP4_MIN_FORWARD_MTU)
    {
        io->err = IDEMIP_IP4_FRAG_ERR_MTU;
        return;
    }

    const embed_u16 total_len = idemip_ip4_total_len(dgram);
    const embed_u8 hdr_len = (embed_u8)idemip_ip4_hdr_len(dgram);

    // "If an internet datagram is fragmented, its data portion must be broken on 8 octet
    // boundaries." A datagram that already carries MF is one such portion, so its own data length is
    // a nonzero multiple of eight; the tail this would otherwise emit with MF set cannot be named by
    // the 13-bit Fragment Offset. The reassembler refuses the same shape.
    const embed_u16 in_data_len = (embed_u16)(total_len - hdr_len);
    if (idemip_ip4_mf(dgram) && (in_data_len == 0u || (in_data_len & IP4_FRAG_UNIT_MASK) != 0u))
    {
        io->err = IDEMIP_IP4_FRAG_ERR_HEADER;
        return;
    }

    ctx->dgram = dgram;
    ctx->hdr_len = hdr_len;
    ctx->hdr2_len = hdr_len;
    ctx->data_len = (embed_u16)(total_len - hdr_len);
    ctx->units = idemip_ip4_frag_units(dgram);
    ctx->omf = idemip_ip4_mf(dgram);
    ctx->cursor = 0u;
    ctx->index = 0u;
    ctx->chunk0 = ctx->data_len;
    ctx->chunk = ctx->data_len;
    ctx->split = EMBED_FALSE;

    if (total_len > mtu)
    {
        if (idemip_ip4_df(dgram))
        {
            // RFC 791: "If the Don't Fragment flag (DF) bit is set, then internet fragmentation of this
            // datagram is NOT permitted, although it may be discarded." RFC 1191 sec 4 answers it.
            ctx->dgram = EMBED_NULL;
            io->err = IDEMIP_IP4_FRAG_ERR_DF;
            return;
        }

        // step (9): "IHL <- (((OIHL*4)-(length of options not copied))+3)/4", which is the twenty
        // fixed octets plus the copied options, rounded up to a whole 32-bit word.
        const embed_u16 kept = ip4_frag_copy_options(dgram, hdr_len, EMBED_NULL);
        const embed_u8 ihl2 =
            (embed_u8)((IDEMIP_IPV4_HDR_LEN + kept + ((1u << IDEMIP_IP4_IHL_SHIFT) - 1u)) >> IDEMIP_IP4_IHL_SHIFT);

        ctx->hdr2_len = (embed_u8)(ihl2 << IDEMIP_IP4_IHL_SHIFT);
        // steps (3) and (4): "NFB <- (MTU-IHL*4)/8" then "Attach the first NFB*8 data octets".
        ctx->chunk0 = (embed_u16)((mtu - hdr_len) & (embed_u16)~IP4_FRAG_UNIT_MASK);
        ctx->chunk = (embed_u16)((mtu - ctx->hdr2_len) & (embed_u16)~IP4_FRAG_UNIT_MASK);
        ctx->split = EMBED_TRUE;

        // "This format allows 2**13 = 8192 fragments of 8 octets each for a total of 65,536 octets."
        // The last fragment's "FO <- OFO + NFB" has to land inside that field.
        if ((embed_u32)ctx->units + ((embed_u32)ctx->data_len >> IDEMIP_IP4_FRAG_SHIFT) > IDEMIP_IP4_FRAG_OFF_MASK)
        {
            ctx->dgram = EMBED_NULL;
            ctx->split = EMBED_FALSE;
            io->err = IDEMIP_IP4_FRAG_ERR_OFFSET;
            return;
        }
    }

    ctx->open = EMBED_TRUE;
    io->split = ctx->split;
    io->status = IDEMIP_OK;
}

// --- one fragment ----------------------------------------------------------

// RFC 1812 sec 5.2.5 has the reserved bits of the header in each fragment. This is the one in the Flags field. The Type
// of Service has its own octet, which goes with the header.
//
// RFC 1812 sec 5.2.5: "If a router fragments a packet, it MUST copy these bits into each fragment."
static embed_u16 ip4_frag_reserved(const Ip4FragCtx *ctx)
{
    return idemip_ip4_reserved(ctx->dgram) ? (embed_u16)IDEMIP_IP4_FLAG_RESERVED : 0u;
}

// Steps (1) and (5): "Copy the original internet header", then "MF <- 1; TL <- (IHL*4)+(NFB*8);
// Recompute Checksum". The Fragment Offset is the datagram's own, so a fragment of a fragment keeps
// where it already sat.
static void ip4_frag_emit_first(const Ip4FragCtx *ctx, embed_u8 *out, embed_u16 chunk)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = ctx->dgram, .size = ctx->hdr_len);
    idemip_ip4_set_total_len(out, (embed_u16)(ctx->hdr_len + chunk));
    idemip_ip4_set_flags_frag(out, (embed_u16)(ip4_frag_reserved(ctx) | IDEMIP_IP4_FLAG_MF | ctx->units));
    idemip_ip4_recksum(out);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out + ctx->hdr_len, .at = ctx->dgram + ctx->hdr_len, .size = chunk);
}

// Steps (7) through (9): "Selectively copy the internet header (some options are not copied)",
// "Append the remaining data", then correct IHL, Total Length, "FO <- OFO + NFB; MF <- OMF" and the
// checksum. The octets between the last copied option and the end of the reduced header are End of
// Option List, which sec 3.1 uses "if the end of the options would not otherwise coincide with the
// end of the internet header".
//
// RFC 791 sec 3.2: "The internet header must be filled out with octets of zeros."
static void ip4_frag_emit_rest(const Ip4FragCtx *ctx, embed_u8 *out, embed_u16 chunk, embed_u16 units, embed_bool more)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = ctx->dgram, .size = IDEMIP_IPV4_HDR_LEN);
    const embed_u16 kept = ip4_frag_copy_options(ctx->dgram, ctx->hdr_len, out + IDEMIP_IPV4_HDR_LEN);
    // End of Option List is octet 0, so the fill is a clear of frame bytes off the grain.
    EMBED_STATIC_ASSERT(IDEMIP_IP4_FRAG_OPT_EOL == 0u, "the End of Option List fill must be a clear");
    // Explicit cast narrows the fill, 40 octets at most.
    mmgr_buf_zero(out + IDEMIP_IPV4_HDR_LEN + kept, (embed_word)(ctx->hdr2_len - IDEMIP_IPV4_HDR_LEN - kept));
    idemip_ip4_set_ver_ihl(out, (embed_u8)(ctx->hdr2_len >> IDEMIP_IP4_IHL_SHIFT));
    idemip_ip4_set_total_len(out, (embed_u16)(ctx->hdr2_len + chunk));
    idemip_ip4_set_flags_frag(out, (embed_u16)(ip4_frag_reserved(ctx) | (more ? IDEMIP_IP4_FLAG_MF : 0u) | units));
    idemip_ip4_recksum(out);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out + ctx->hdr2_len, .at = ctx->dgram + ctx->hdr_len + ctx->cursor,
               .size = chunk);
}

// The fragment the cursor stands on, into the caller's buffer. A datagram that passed the RFC 791 sec 3.2
// test whole is written unchanged, which is the section's "Submit this datagram to the next step in
// datagram processing".
//
// RFC 1812 sec 4.2.2.7: "When a router fragments an IP datagram, it SHOULD minimize the number of fragments."
// RFC 1812 sec 4.2.2.7: "When a router fragments an IP datagram, it SHOULD send the fragments in order."
// RFC 1812 sec 4.2.2.7: "Routers SHOULD generate the least possible number of IP fragments."
static void ip4_frag_write(embed_u8 *work)
{
    Ip4FragIo *io = IP4_FRAG_IO(work);
    Ip4FragCtx *ctx = IP4_FRAG_CTX(work);
    embed_u8 *out = io->next_args.out;

    if (!ctx->open)
    {
        io->err = IDEMIP_IP4_FRAG_ERR_STATE;
        return;
    }
    if (ctx->done)
    {
        io->err = IDEMIP_IP4_FRAG_ERR_DONE;
        return;
    }

    const embed_bool first = (embed_bool)(ctx->index == 0u);
    const embed_u8 hdr_len = (embed_u8)((!ctx->split || first) ? ctx->hdr_len : ctx->hdr2_len);
    embed_u16 chunk = ctx->data_len;
    if (ctx->split)
    {
        const embed_u16 room = (embed_u16)(first ? ctx->chunk0 : ctx->chunk);
        const embed_u16 left = (embed_u16)(ctx->data_len - ctx->cursor);
        chunk = (embed_u16)((left > room) ? room : left);
    }
    const embed_u16 len = (embed_u16)(hdr_len + chunk);
    if (out == EMBED_NULL || io->next_args.cap < (embed_word)len)
    {
        io->err = IDEMIP_IP4_FRAG_ERR_ROOM;
        return;
    }

    const embed_u16 units = (embed_u16)(ctx->units + (ctx->cursor >> IDEMIP_IP4_FRAG_SHIFT));
    const embed_bool more = (embed_bool)(((embed_u32)ctx->cursor + chunk < ctx->data_len) ? EMBED_TRUE : ctx->omf);

    if (!ctx->split)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = ctx->dgram, .size = len);
    }
    else if (first)
    {
        ip4_frag_emit_first(ctx, out, chunk);
    }
    else
    {
        ip4_frag_emit_rest(ctx, out, chunk, units, more);
    }

    io->index = ctx->index;
    io->units = units;
    io->offset = (embed_u16)(units << IDEMIP_IP4_FRAG_SHIFT);
    io->more = more;
    io->len = len;
    io->hdr_len = hdr_len;
    io->data_len = chunk;
    io->status = IDEMIP_OK;

    ctx->cursor = (embed_u16)(ctx->cursor + chunk);
    ctx->index = (embed_u16)(ctx->index + 1u);
    ctx->done = (embed_bool)(ctx->cursor >= ctx->data_len);
}

// --- the entries -----------------------------------------------------------

void idemip_ip4_frag_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_IP4_FRAG_OFF_CTX, .val = 0,
               .bytes = (embed_word)IDEMIP_IP4_FRAG_BORROW - IDEMIP_IP4_FRAG_OFF_CTX);
    IP4_FRAG_CTX(work)->ready = IP4_FRAG_READY;
    IP4_FRAG_IO(work)->status = IDEMIP_OK;
}

// RFC 1812 sec 5.2.6: "a router MUST support IP fragmentation."
// RFC 6864 sec 4.3: "IPv4 datagrams whose DF=1 MUST NOT be fragmented."
void idemip_ip4_frag_begin(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4FragIo *io = IP4_FRAG_IO(work);
    io->status = IDEMIP_ERR;
    io->err = IDEMIP_IP4_FRAG_ERR_STATE;
    io->split = EMBED_FALSE;
    io->more = EMBED_FALSE;
    io->index = 0u;
    io->units = 0u;
    io->offset = 0u;
    io->len = 0u;
    io->hdr_len = 0u;
    io->data_len = 0u;
    if (!ip4_frag_ready(work))
    {
        return;
    }
    io->err = IDEMIP_IP4_FRAG_ERR_NONE;
    ip4_frag_take(work);
}

// RFC 1812 sec 4.2.2.7: "Fragmentation, as described in [INTERNET:1], MUST be supported by a router."
void idemip_ip4_frag_next(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4FragIo *io = IP4_FRAG_IO(work);
    io->status = IDEMIP_ERR;
    io->err = IDEMIP_IP4_FRAG_ERR_STATE;
    io->more = EMBED_FALSE;
    io->index = 0u;
    io->units = 0u;
    io->offset = 0u;
    io->len = 0u;
    io->hdr_len = 0u;
    io->data_len = 0u;
    if (!ip4_frag_ready(work))
    {
        return;
    }
    io->err = IDEMIP_IP4_FRAG_ERR_NONE;
    ip4_frag_write(work);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4
