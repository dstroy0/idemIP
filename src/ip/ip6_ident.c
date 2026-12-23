// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip6_ident.c
 * @brief The Identification of IPv6 fragments, a counter under a keyed permutation, in the caller's borrow.
 *
 * The block and the work region hold the key while the hash runs, so a take zeroes both before it returns.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/ip/ip6_ident.h"

#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP6_IDENT

#include "src/sha256.h" // the round function

EMBED_BEGIN_DECLS

// The one definition, private to this TU. A borrow without a clear carries no mark.
typedef struct
{
    uint32_t ready;
    uint32_t count;
    uint8_t key[IDEMIP_IP6_IDENT_SECRET_BYTES];
    embed_bool keyed;
} Ip6IdentCtx;

IDEMIP_ASSERT_REGION(IDEMIP_IP6_IDENT_OFF_CTX, sizeof(Ip6IdentCtx), IDEMIP_IP6_IDENT_CTX_BYTES, "ip6_ident's context");

// The rounds of FF1, NIST SP 800-38G sec 5.1 step 6.
#define IP6_IDENT_ROUNDS 10u

// The input of one round: the number of the round, one half of the value, and the key.
#define IP6_IDENT_OFF_HALF 1u
#define IP6_IDENT_OFF_KEY 3u
#define IP6_IDENT_INPUT_BYTES (IP6_IDENT_OFF_KEY + (size_t)IDEMIP_IP6_IDENT_SECRET_BYTES)

EMBED_STATIC_ASSERT(IDEMIP_IP6_IDENT_OFF_HASH + IDEMIP_IP6_IDENT_HASH_BYTES <= IDEMIP_IP6_IDENT_BORROW,
                    "IDEMIP_IP6_IDENT_BORROW is short of the context, the block and the work region");
EMBED_STATIC_ASSERT(IDEMIP_SHA256_WORK_BYTES <= IDEMIP_IP6_IDENT_HASH_BYTES,
                    "IDEMIP_IP6_IDENT_HASH_BYTES is short of the SHA-256 work region - raise it in idemip_config.h");
EMBED_STATIC_ASSERT((IDEMIP_IP6_IDENT_OFF_HASH & (IDEMIP_ALIGN - 1u)) == 0u,
                    "the work region must start on IDEMIP_ALIGN: the hash reads it as words");
EMBED_STATIC_ASSERT(IDEMIP_IP6_IDENT_BLOCK_BYTES >= 3u + IDEMIP_IP6_IDENT_SECRET_BYTES,
                    "IDEMIP_IP6_IDENT_BLOCK_BYTES is short of the input of a round - raise it in idemip_config.h");
EMBED_STATIC_ASSERT(IDEMIP_IP6_IDENT_SECRET_BYTES >= 16u, "the key is at least 128 bits");

#define IP6_IDENT_READY 0x49503649u

#define IP6_IDENT_CTX(w) ((Ip6IdentCtx *)(void *)((w) + IDEMIP_IP6_IDENT_OFF_CTX))
#define IP6_IDENT_IO(w) IDEMIP_IP6_IDENT_IO(w)
#define IP6_IDENT_BLOCK(w) ((w) + IDEMIP_IP6_IDENT_OFF_BLOCK)
#define IP6_IDENT_HASH(w) ((w) + IDEMIP_IP6_IDENT_OFF_HASH)

// Octets from the context to the end of the borrow, which clear zeroes.
#define IP6_IDENT_STATE_BYTES ((size_t)IDEMIP_IP6_IDENT_BORROW - (size_t)IDEMIP_IP6_IDENT_OFF_CTX)

// Octets of the two work regions, which a take leaves at zero.
#define IP6_IDENT_SCRATCH_BYTES ((size_t)IDEMIP_IP6_IDENT_BORROW - (size_t)IDEMIP_IP6_IDENT_OFF_BLOCK)

// NIST SP 800-38G sec 4.5 has the structure: each round takes one half through the keyed function and combines the
// result with the other half, then the halves change places. A round can be undone for any function, so the whole is
// a permutation. The input of a round has one length, so no input is the start of another.
static uint32_t ip6_ident_permute(uint8_t *work, uint32_t count)
{
    uint8_t *const block = IP6_IDENT_BLOCK(work);
    uint32_t left = count >> 16;
    uint32_t right = count & 0xFFFFu;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = block + IP6_IDENT_OFF_KEY, .at = IP6_IDENT_CTX(work)->key,
               .size = (size_t)IDEMIP_IP6_IDENT_SECRET_BYTES);
    for (uint8_t step = 0u; step < IP6_IDENT_ROUNDS; step++)
    {
        block[0] = step;
        // Explicit cast narrows a half, which is 16 bits.
        idemip_wr16(block + IP6_IDENT_OFF_HALF, (uint16_t)right);
        sha256.digest(IP6_IDENT_HASH(work), block, IP6_IDENT_INPUT_BYTES);
        const uint32_t mixed = left ^ (sha256.word(IP6_IDENT_HASH(work), 7u) & 0xFFFFu);
        left = right;
        right = mixed;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = block, .val = 0, .bytes = IP6_IDENT_SCRATCH_BYTES);
    return (left << 16) | right;
}

void idemip_ip6_ident_clear(uint8_t *work)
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

void idemip_ip6_ident_seed(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    Ip6IdentIo *const io = IP6_IDENT_IO(work);
    Ip6IdentCtx *const ctx = IP6_IDENT_CTX(work);
    io->status = IDEMIP_ERR;
    if (ctx->ready != IP6_IDENT_READY || io->key == NULL)
    {
        return;
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = ctx->key, .at = io->key, .size = (size_t)IDEMIP_IP6_IDENT_SECRET_BYTES);
    ctx->keyed = EMBED_TRUE;
    io->status = IDEMIP_OK;
}

// The count wraps after 2^32 packets, and the values then come in the same order again.
void idemip_ip6_ident_take(uint8_t *work)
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
    io->ident = ip6_ident_permute(work, ctx->count);
    ctx->count += 1u;
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP6_IDENT
