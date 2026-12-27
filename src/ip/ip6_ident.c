// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip6_ident.c
 * @brief The Identification of IPv6 fragments, a counter under a keyed permutation, in the caller's borrow.
 *
 * permute.h leaves its work region at zero, so the key is in the context alone.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/ip/ip6_ident.h"

#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP6_IDENT

#include "src/permute.h" // the permutation

EMBED_BEGIN_DECLS

// The one definition, private to this TU. A borrow without a clear carries no mark.
typedef struct
{
    embed_u32 ready;
    embed_u32 count;
    embed_u8 key[IDEMIP_PERMUTE_KEY_BYTES];
    embed_bool keyed;
} Ip6IdentCtx;

IDEMIP_ASSERT_REGION(IDEMIP_IP6_IDENT_OFF_CTX, EMBED_SIZEOF(Ip6IdentCtx), IDEMIP_IP6_IDENT_CTX_BYTES,
                     "ip6_ident's context");

EMBED_STATIC_ASSERT(IDEMIP_PERMUTE_WORK_BYTES <= IDEMIP_IP6_IDENT_PERMUTE_BYTES,
                    "IDEMIP_IP6_IDENT_PERMUTE_BYTES is short of the work region of permute.h - raise it");
EMBED_STATIC_ASSERT((IDEMIP_IP6_IDENT_OFF_PERMUTE & (IDEMIP_ALIGN - 1u)) == 0u,
                    "the work region must start on IDEMIP_ALIGN: the hash reads it as words");

#define IP6_IDENT_READY 0x49503649u

#define IP6_IDENT_CTX(w) ((Ip6IdentCtx *)(void *)((w) + IDEMIP_IP6_IDENT_OFF_CTX))
#define IP6_IDENT_IO(w) IDEMIP_IP6_IDENT_IO(w)

// Octets from the context to the end of the borrow, which clear zeroes.
#define IP6_IDENT_STATE_BYTES ((embed_word)IDEMIP_IP6_IDENT_BORROW - (embed_word)IDEMIP_IP6_IDENT_OFF_CTX)

void idemip_ip6_ident_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_IP6_IDENT_OFF_CTX, .val = 0, .bytes = IP6_IDENT_STATE_BYTES);
    IP6_IDENT_CTX(work)->ready = IP6_IDENT_READY;
    IP6_IDENT_IO(work)->ident = 0u;
    IP6_IDENT_IO(work)->status = IDEMIP_OK;
}

void idemip_ip6_ident_seed(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6IdentIo *const io = IP6_IDENT_IO(work);
    Ip6IdentCtx *const ctx = IP6_IDENT_CTX(work);
    io->status = IDEMIP_ERR;
    if (ctx->ready != IP6_IDENT_READY || io->key == EMBED_NULL)
    {
        return;
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = ctx->key, .at = io->key, .size = (embed_word)IDEMIP_PERMUTE_KEY_BYTES);
    ctx->keyed = EMBED_TRUE;
    io->status = IDEMIP_OK;
}

// The count wraps after 2^32 packets, and the values then come in the same order again.
//
// RFC 8504 sec 5.1: "nodes SHOULD avoid using predictable Fragment Identification values in Fragment headers"
// RFC 8200 sec 4.5: "The Identification must be different than that of any other fragmented packet sent recently*"
void idemip_ip6_ident_take(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6IdentIo *const io = IP6_IDENT_IO(work);
    Ip6IdentCtx *const ctx = IP6_IDENT_CTX(work);
    io->status = IDEMIP_ERR;
    io->ident = 0u;
    if (ctx->ready != IP6_IDENT_READY || !ctx->keyed)
    {
        return;
    }
    const IdemIpPermuteArgs args = {
        .work = work + IDEMIP_IP6_IDENT_OFF_PERMUTE, .key = ctx->key, .value = ctx->count, .width = 32u};
    io->ident = permute.forward(&args);
    ctx->count += 1u;
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP6_IDENT
