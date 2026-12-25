// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file aes_ctr.c
 * @brief The counter mode of SP 800-38A sec 6.5, two blocks at a time, in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/cipher/aes_ctr.h"

#if IDEMIP_ENABLE_AES_CTR

EMBED_BEGIN_DECLS

#define AES_CTR_PAIR (2u * IDEMIP_AES_BLOCK) ///< the blocks of one pass of the cipher

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    uint32_t cipher[IDEMIP_AES_WORK_BYTES / 4u]; ///< the expanded key and the state of the cipher
    uint8_t counter[AES_CTR_PAIR];               ///< the counter blocks of one pass
    uint8_t stream[AES_CTR_PAIR];                ///< the key stream of one pass
} AesCtrWork;
EMBED_STATIC_ASSERT(sizeof(AesCtrWork) == IDEMIP_AES_CTR_WORK_BYTES,
                    "IDEMIP_AES_CTR_WORK_BYTES must span the cipher, the counter blocks and the key stream");

#define AES_CTR_WORK(w) ((AesCtrWork *)(void *)(w))
#define AES_CIPHER(set) ((uint8_t *)(void *)(set)->cipher)

// SP 800-38A sec B.1, the standard incrementing function: add 1 to the last @p width octets of the block. The carry
// goes through each of them, so the time does not depend on the value.
static void aes_ctr_step(uint8_t *counter, uint32_t width)
{
    uint32_t carry = 1u;
    for (uint32_t back = 1u; back <= width; back++)
    {
        carry += counter[IDEMIP_AES_BLOCK - back];
        // Explicit cast narrows the sum to its low octet. The rest of it is the carry.
        counter[IDEMIP_AES_BLOCK - back] = (uint8_t)(carry & 0xFFu);
        carry >>= 8;
    }
}

embed_bool idemip_aes_ctr_key(uint8_t *work, const uint8_t *key, size_t len)
{
    return aes.key(AES_CIPHER(AES_CTR_WORK(work)), key, len);
}

void idemip_aes_ctr_encrypt(uint8_t *work, const uint8_t *in, uint8_t *out)
{
    aes.encrypt(AES_CIPHER(AES_CTR_WORK(work)), in, out, 1u);
}

// SP 800-38A sec 6.5: the cipher of each counter block is the key stream, and the last block uses the first octets of
// its own.
void idemip_aes_ctr_crypt(uint8_t *work, uint8_t *counter, uint32_t width, const uint8_t *in, uint8_t *out, size_t len)
{
    AesCtrWork *const set = AES_CTR_WORK(work);
    const uint8_t *from = in;
    uint8_t *to = out;
    size_t left = len;
    while (left != 0u)
    {
        const size_t now = (left < AES_CTR_PAIR) ? left : AES_CTR_PAIR;
        const size_t blocks = (now + IDEMIP_AES_BLOCK - 1u) / IDEMIP_AES_BLOCK;
        for (size_t block = 0u; block < blocks; block++)
        {
            EMBED_CALL(proxim.read, ProximusCfg, .dst = set->counter + (block * IDEMIP_AES_BLOCK), .at = counter,
                       .size = (size_t)IDEMIP_AES_BLOCK);
            aes_ctr_step(counter, width);
        }
        aes.encrypt(AES_CIPHER(set), set->counter, set->stream, blocks);
        for (size_t at = 0u; at < now; at++)
        {
            // Explicit cast narrows the promoted result back to its octet.
            to[at] = (uint8_t)(from[at] ^ set->stream[at]);
        }
        from += now;
        to += now;
        left -= now;
    }
}

void idemip_aes_ctr_wipe(uint8_t *work)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = (size_t)IDEMIP_AES_CTR_WORK_BYTES);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_AES_CTR
