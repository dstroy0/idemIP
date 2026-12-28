// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip4_ident.c
 * @brief The RFC 6864 Identification source, in the caller's borrow.
 *
 * The context is a region of the one pointer each entry is handed, at a compile-time offset, and no
 * entry reads or writes a byte outside it. Two borrows therefore share nothing.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/ip/ip4_ident.h"
#include "src/permute.h" // the permutation inside a block

// A build that compiles every source compiles this one with the feature off too, so the body
// compiles only under the feature.
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_IDENT

EMBED_BEGIN_DECLS

// The one definition, private to this TU. A borrow that was never cleared carries no mark, so every
// entry refuses it. next is the value the counter gives on the next take. used holds one bit for
// each block that gave a value, and last_ms holds the millisecond of the last value of each block. pass counts
// the times that the counter went through the space.
typedef struct
{
    embed_u32 ready;
    embed_u32 used;
    embed_u32 last_ms[1u << IDEMIP_IP4_IDENT_BLOCK_SHIFT];
#if IDEMIP_ENABLE_IP4_IDENT_PERMUTE
    embed_u32 pass;
    embed_u8 key[IDEMIP_PERMUTE_KEY_BYTES];
#endif
    embed_u16 next;
} Ip4IdentCtx;

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_IP4_IDENT_OFF_CTX, EMBED_SIZEOF(Ip4IdentCtx), IDEMIP_IP4_IDENT_BORROW,
                     "ip4_ident's context");

EMBED_STATIC_ASSERT(
    IDEMIP_IP4_IDENT_OFF_CTX + EMBED_SIZEOF(Ip4IdentCtx) <= IDEMIP_IP4_IDENT_BORROW,
    "IDEMIP_IP4_IDENT_BORROW is short of the operand block and the context - raise it in idemip_config.h");

#if IDEMIP_ENABLE_IP4_IDENT_PERMUTE
EMBED_STATIC_ASSERT(IDEMIP_PERMUTE_WORK_BYTES <= IDEMIP_IP4_IDENT_PERMUTE_BYTES,
                    "IDEMIP_IP4_IDENT_PERMUTE_BYTES is short of the work region of permute.h - raise it");
#endif

// The mark clear leaves.
#define IP4_IDENT_READY 0x49504944u

// The regions, at their offsets in the caller's borrow.
#define IP4_IDENT_CTX(w) ((Ip4IdentCtx *)(void *)((w) + IDEMIP_IP4_IDENT_OFF_CTX))
#define IP4_IDENT_IO(w) IDEMIP_IP4_IDENT_IO(w)

// The value for the counter. The block bits stay, and the permutation places the rest. The tweak is the pass and the
// block, which has five bits at the most.
static embed_u16 ip4_ident_value(embed_u8 *work, embed_u16 count)
{
#if IDEMIP_ENABLE_IP4_IDENT_PERMUTE
    const Ip4IdentCtx *const ctx = IP4_IDENT_CTX(work);
    const embed_u32 block = (embed_u32)count >> IDEMIP_IP4_IDENT_BLOCK_BITS;
    const IdemIpPermuteArgs args = {.work = work + IDEMIP_IP4_IDENT_OFF_PERMUTE,
                                    .key = ctx->key,
                                    .tweak = (ctx->pass << 5) | block,
                                    .value = (embed_u32)count & (IDEMIP_IP4_IDENT_BLOCK_VALUES - 1u),
                                    .width = (embed_u8)IDEMIP_IP4_IDENT_BLOCK_BITS};
    // Explicit cast narrows 16 bits: the block bits above the bits of a place inside the block.
    return (embed_u16)((block << IDEMIP_IP4_IDENT_BLOCK_BITS) | permute.forward(&args));
#else
    (void)work;
    return count;
#endif
}

// --- the entries -----------------------------------------------------------

// The context is contiguous from IDEMIP_IP4_IDENT_OFF_CTX to the end of the borrow, so one store
// clears it. No block has given a value, so the first pass through the space waits on none.
void idemip_ip4_ident_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    Ip4IdentIo *io = IP4_IDENT_IO(work);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_IP4_IDENT_OFF_CTX, .val = 0,
               .bytes = (embed_word)IDEMIP_IP4_IDENT_BORROW - IDEMIP_IP4_IDENT_OFF_CTX);
    Ip4IdentCtx *ctx = IP4_IDENT_CTX(work);
#if IDEMIP_ENABLE_IP4_IDENT_PERMUTE
    if (io->key == EMBED_NULL)
    {
        io->id = 0u;
        io->status = IDEMIP_ERR; // without a key the values are predictable
        return;
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = ctx->key, .at = io->key, .size = (embed_word)IDEMIP_PERMUTE_KEY_BYTES);
#endif
    ctx->next = io->start;
    ctx->ready = IP4_IDENT_READY;
    io->id = 0u;
    io->status = IDEMIP_OK;
}

// RFC 6864 sec 5.2: "Sources of non-atomic IPv4 datagrams MUST rate-limit their output to comply with
// the ID uniqueness requirements." The values of a block go out in order, so each value of a block
// went out no later than the last value of that block. The first value of a block thus waits until
// the last value of the pass before is one MDL old, and each later value of the block is safe once it
// goes. A block that the first pass began in its middle counts as whole.
//
// RFC 791 sec 2.3: "The originating protocol module of an internet datagram sets the identification field to a value
// that must be unique for that source-destination pair and protocol for the time the datagram will be active in the
// internet system."
//
// RFC 791 sec 3.2: "the sender must choose the Identifier to be unique for this source, destination pair and
// protocol for the time the datagram (or any fragment of it) could be alive in the internet"
void idemip_ip4_ident_take(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4IdentIo *io = IP4_IDENT_IO(work);
    io->status = IDEMIP_ERR;
    io->id = 0u;
    Ip4IdentCtx *ctx = IP4_IDENT_CTX(work);
    if (ctx->ready != IP4_IDENT_READY)
    {
        return;
    }
    const embed_u16 value = ctx->next;
    const embed_u32 block = (embed_u32)value >> (16u - IDEMIP_IP4_IDENT_BLOCK_SHIFT);
    const embed_u32 bit = 1u << block;
    const embed_bool first =
        (((embed_u32)value & (IDEMIP_IP4_IDENT_BLOCK_VALUES - 1u)) == 0u) ? EMBED_TRUE : EMBED_FALSE;
    if (first && (ctx->used & bit) != 0u && (io->now_ms - ctx->last_ms[block]) < (embed_u32)IDEMIP_IP4_IDENT_MDL_MS)
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    ctx->used |= bit;
    ctx->last_ms[block] = io->now_ms;
    // Explicit cast narrows the sum to 16 bits: the counter wraps from 65535 to 0.
    ctx->next = (embed_u16)((embed_u32)value + 1u);
    io->id = ip4_ident_value(work, value);
#if IDEMIP_ENABLE_IP4_IDENT_PERMUTE
    if (ctx->next == 0u)
    {
        ctx->pass += 1u;
    }
#endif
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_IDENT
