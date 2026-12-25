// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file aes_cmac.c
 * @brief The SP 800-38B CMAC over AES-128, in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/aes_cmac.h"
#include "src/crypto/cipher/aes.h"

EMBED_BEGIN_DECLS

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    uint32_t cipher[IDEMIP_AES128_WORK_BYTES / 4u]; ///< the expanded key and the state of the cipher
    uint8_t chain[IDEMIP_AES_CMAC_LEN];             ///< the chain value of SP 800-38B sec 6.2
    uint8_t block[IDEMIP_AES_CMAC_LEN];             ///< the block in progress
    uint32_t held;                                  ///< its octets
    uint32_t pad;
} AesCmacWork;
EMBED_STATIC_ASSERT(sizeof(AesCmacWork) == IDEMIP_AES_CMAC_WORK_BYTES,
                    "IDEMIP_AES_CMAC_WORK_BYTES must span the cipher, the two blocks and the count");

#define AES_WORK(w) ((AesCmacWork *)(void *)(w))

#define AES_CIPHER(set) ((uint8_t *)(void *)(set)->cipher)

// The cipher over the chain value, in place.
static void aes_cmac_cipher(AesCmacWork *set)
{
    aes.encrypt(AES_CIPHER(set), set->chain, set->chain, 1u);
}

// --- the MAC ---------------------------------------------------------------

static void aes_cmac_fold(AesCmacWork *set)
{
    for (uint32_t at = 0u; at < IDEMIP_AES_CMAC_LEN; at++)
    {
        // Explicit cast narrows the promoted result back to its octet.
        set->chain[at] = (uint8_t)(set->chain[at] ^ set->block[at]);
    }
}

// SP 800-38B sec 6.1 steps 2 and 3: a shift by one bit to the left, with 0x87 folded in where a bit goes out. The mask
// is all ones or all zeros, so no branch depends on the key.
static void aes_cmac_double(uint8_t *value)
{
    const uint32_t mask = 0u - ((uint32_t)value[0] >> 7);
    for (uint32_t at = 0u; at + 1u < IDEMIP_AES_CMAC_LEN; at++)
    {
        // Explicit cast narrows the shifted pair back to its octet.
        value[at] = (uint8_t)(((uint32_t)value[at] << 1) | ((uint32_t)value[at + 1u] >> 7));
    }
    // Explicit cast narrows the shifted octet, whose high bit the mask has.
    value[IDEMIP_AES_CMAC_LEN - 1u] = (uint8_t)(((uint32_t)value[IDEMIP_AES_CMAC_LEN - 1u] << 1) ^ (mask & 0x87u));
}

// SP 800-38B sec 6.2 step 5, the chain value of zeros. Sec 5.2: "The underlying block cipher shall be approved". This
// one is AES-128.
void idemip_aes_cmac_begin(uint8_t *work, const uint8_t *key)
{
    AesCmacWork *const set = AES_WORK(work);
    (void)aes.key(AES_CIPHER(set), key, IDEMIP_AES128_KEY_LEN);
    mmgr_buf_zero(set->chain, IDEMIP_AES_CMAC_LEN);
    set->held = 0u;
}

// SP 800-38B sec 6.2 steps 2, 3 and 6. A full block waits until another octet comes, because the last block takes a
// subkey first.
void idemip_aes_cmac_take(uint8_t *work, const uint8_t *msg, size_t len)
{
    AesCmacWork *const set = AES_WORK(work);
    const uint8_t *at = msg;
    size_t left = len;
    while (left != 0u)
    {
        if (set->held == IDEMIP_AES_CMAC_LEN)
        {
            aes_cmac_fold(set);
            aes_cmac_cipher(set);
            set->held = 0u;
        }
        const size_t room = (size_t)(IDEMIP_AES_CMAC_LEN - set->held);
        const size_t part = (left < room) ? left : room;
        EMBED_CALL(proxim.read, ProximusCfg, .dst = set->block + set->held, .at = at, .size = part);
        at += part;
        left -= part;
        // Explicit cast narrows the count, which is sixteen at most.
        set->held += (uint32_t)part;
    }
}

// SP 800-38B sec 6.2 steps 1, 4, 7 and 8: a full last block takes K1. A short one takes the bit 1, zeros and K2. The
// subkeys come from the cipher of the zero block, SP 800-38B sec 6.1 steps 1 and 4, so the last block folds into the
// chain value and waits. A shorter tag is the first octets of the value.
const uint8_t *idemip_aes_cmac_finish(uint8_t *work)
{
    AesCmacWork *const set = AES_WORK(work);
    const embed_bool full = (embed_bool)(set->held == IDEMIP_AES_CMAC_LEN);
    if (!full)
    {
        set->block[set->held] = 0x80u;
        set->held++;
        mmgr_buf_zero(set->block + set->held, (size_t)(IDEMIP_AES_CMAC_LEN - set->held));
    }
    aes_cmac_fold(set);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->block, .at = set->chain, .size = (size_t)IDEMIP_AES_CMAC_LEN);
    mmgr_buf_zero(set->chain, IDEMIP_AES_CMAC_LEN);
    aes_cmac_cipher(set);
    aes_cmac_double(set->chain);
    if (!full)
    {
        aes_cmac_double(set->chain);
    }
    aes_cmac_fold(set);
    aes_cmac_cipher(set);
    return set->chain;
}

// SP 800-38B sec 5.3: "Any intermediate value in the computation of the subkey, in particular, CIPHK(0b), shall also be
// secret." Sec 6.1 has the rule again: "any intermediate value in the computation of the subkey, in particular,
// CIPHK(0b), shall be secret". The working set is the one place that holds them.
void idemip_aes_cmac_wipe(uint8_t *work)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = (size_t)IDEMIP_AES_CMAC_WORK_BYTES);
}

EMBED_END_DECLS
