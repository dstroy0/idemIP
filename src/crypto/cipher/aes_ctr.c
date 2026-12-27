// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file aes_ctr.c
 * @brief The counter mode of SP 800-38A sec 6.5, two blocks at a time, in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "endian/endian.h"
#include "src/crypto/cipher/aes_ctr.h"
#include "src/crypto/mix.h"

#if IDEMIP_ENABLE_AES_CTR

EMBED_BEGIN_DECLS

#define AES_CTR_OCTETS (IDEMIP_AES_CTR_RUN * IDEMIP_AES_BLOCK) ///< the blocks of one run of the cipher

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    embed_u32 cipher[IDEMIP_AES_WORK_BYTES / 4u]; ///< the expanded key and the state of the cipher
    embed_u8 stream[AES_CTR_OCTETS];              ///< the counter blocks of one run, and then their key stream
} AesCtrWork;
EMBED_STATIC_ASSERT(EMBED_SIZEOF(AesCtrWork) == IDEMIP_AES_CTR_WORK_BYTES,
                    "IDEMIP_AES_CTR_WORK_BYTES must span the cipher and the blocks of one run");

#define AES_CTR_WORK(w) ((AesCtrWork *)(void *)(w))
#define AES_CIPHER(set) ((embed_u8 *)(void *)(set)->cipher)

// SP 800-38D sec 6.2 and SP 800-38A sec B.1, the standard incrementing function: add 1 to the octets of the counter,
// which the two masks name. The carry comes from the bits of the sum, so the time does not depend on the value.
static void aes_ctr_step(embed_u64 *high, embed_u64 *low, embed_u64 high_mask, embed_u64 low_mask)
{
    const embed_u64 sum = *low + 1u;
    // The high bit of the low half goes from 1 to 0 only where the half was all ones.
    const embed_u64 carry = (*low & ~sum) >> 63;
    *low = (*low & ~low_mask) | (sum & low_mask);
    *high = (*high & ~high_mask) | ((*high + carry) & high_mask);
}

embed_bool idemip_aes_ctr_key(embed_u8 *work, const embed_u8 *key, embed_word len)
{
    return aes.key(AES_CIPHER(AES_CTR_WORK(work)), key, len);
}

void idemip_aes_ctr_encrypt(embed_u8 *work, const embed_u8 *in, embed_u8 *out)
{
    aes.encrypt(AES_CIPHER(AES_CTR_WORK(work)), in, out, 1u);
}

// SP 800-38A sec 6.5: "The sequence of counters must have the property that each block in the sequence is different
// from every other block." SP 800-38A sec B.2: "The number of blocks, n, in any message must satisfy n < 2m."
// Thus a text with too many blocks for the octets of its counter is a refusal.
//
// SP 800-38A sec B.2: "Procedures should be established to ensure the maintenance of the state of the final counter
// block of the latest encrypted message". The call leaves the next block at the counter.
//
// SP 800-38D sec 6.5 steps 1 to 9 is this mode with a counter of 32 bits.
// SP 800-38A sec 6.5: the cipher of each counter block is the key stream, and the last block uses the first octets of
// its own.
// SP 800-38A sec F.5.1, SP 800-38A sec F.5.2, SP 800-38A sec F.5.5 and SP 800-38A sec F.5.6 have examples of it.
embed_bool idemip_aes_ctr_crypt(embed_u8 *work, embed_u8 *counter, embed_u32 width, const embed_u8 *in, embed_u8 *out,
                                embed_word len)
{
    AesCtrWork *const set = AES_CTR_WORK(work);
    const embed_u8 *from = in;
    embed_u8 *to = out;
    embed_word left = len;
    const embed_u64 total = ((embed_u64)len / IDEMIP_AES_BLOCK) + (((len % IDEMIP_AES_BLOCK) != 0u) ? 1u : 0u);
    if (width < 8u && (total >> (width << 3)) != 0u)
    {
        return EMBED_FALSE;
    }
    // A text with no octets takes no block. Below this, the counter has one octet or more, so no shift is of 64 bits.
    if (left == 0u)
    {
        return EMBED_TRUE;
    }
    // The octets of the counter in each half of its block.
    const embed_u32 low_width = (width < 8u) ? width : 8u;
    const embed_u32 high_width = width - low_width;
    const embed_u64 low_mask = ~0ULL >> (64u - (low_width << 3));
    const embed_u64 high_mask = (high_width == 0u) ? 0u : (~0ULL >> (64u - (high_width << 3)));
    embed_u64 high = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = counter, .width = MMGR_ENDIAN_64);
    embed_u64 low = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = counter + 8, .width = MMGR_ENDIAN_64);
    while (left != 0u)
    {
        const embed_word now = (left < AES_CTR_OCTETS) ? left : AES_CTR_OCTETS;
        // Explicit cast narrows the blocks of one round.
        const embed_word blocks = (embed_word)((now + IDEMIP_AES_BLOCK - 1u) / IDEMIP_AES_BLOCK);
        for (embed_word block = 0u; block < blocks; block++)
        {
            EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->stream + (block * IDEMIP_AES_BLOCK), .val = high,
                       .width = MMGR_ENDIAN_64);
            EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->stream + (block * IDEMIP_AES_BLOCK) + 8u, .val = low,
                       .width = MMGR_ENDIAN_64);
            aes_ctr_step(&high, &low, high_mask, low_mask);
        }
        aes.encrypt(AES_CIPHER(set), set->stream, set->stream, blocks);
        idemip_mix(to, from, set->stream, now);
        from += now;
        to += now;
        left -= now;
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = counter, .val = high, .width = MMGR_ENDIAN_64);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = counter + 8, .val = low, .width = MMGR_ENDIAN_64);
    return EMBED_TRUE;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_AES_CTR
