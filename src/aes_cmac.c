// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file aes_cmac.c
 * @brief The SP 800-38B CMAC over AES-128, in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "endian/endian.h"
#include "src/aes_cmac.h"
#include "src/crypto/cipher/aes.h"
#include "src/crypto/mix.h"

EMBED_BEGIN_DECLS

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    embed_u32 cipher[IDEMIP_AES128_WORK_BYTES / 4u]; ///< the expanded key and the state of the cipher
    embed_u8 chain[IDEMIP_AES_CMAC_LEN];             ///< the chain value of SP 800-38B sec 6.2
    embed_u8 block[IDEMIP_AES_CMAC_LEN];             ///< the block in progress
    embed_u32 held;                                  ///< its octets
    embed_u32 pad;
} AesCmacWork;
EMBED_STATIC_ASSERT(EMBED_SIZEOF(AesCmacWork) == IDEMIP_AES_CMAC_WORK_BYTES,
                    "IDEMIP_AES_CMAC_WORK_BYTES must span the cipher, the two blocks and the count");

#define AES_WORK(w) ((AesCmacWork *)(void *)(w))

#define AES_CIPHER(set) ((embed_u8 *)(void *)(set)->cipher)

// The cipher over the chain value, in place.
static void aes_cmac_cipher(AesCmacWork *set)
{
    aes.encrypt(AES_CIPHER(set), set->chain, set->chain, 1u);
}

// --- the MAC ---------------------------------------------------------------

static void aes_cmac_fold(AesCmacWork *set)
{
    idemip_mix(set->chain, set->chain, set->block, IDEMIP_AES_CMAC_LEN);
}

// SP 800-38B sec 6.1 steps 2 and 3: a shift by one bit to the left, with 0x87 folded in where a bit goes out. The mask
// is all ones or all zeros, so no branch depends on the key.
static void aes_cmac_double(embed_u8 *value)
{
    const embed_u64 high = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = value, .width = MMGR_ENDIAN_64);
    const embed_u64 low = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = value + 8, .width = MMGR_ENDIAN_64);
    const embed_u64 mask = 0u - (high >> 63);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = value, .val = (high << 1) | (low >> 63), .width = MMGR_ENDIAN_64);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = value + 8, .val = (low << 1) ^ (mask & 0x87u),
               .width = MMGR_ENDIAN_64);
}

// SP 800-38B sec 6.2 step 5, the chain value of zeros. Sec 5.2: "The underlying block cipher shall be approved". This
// one is AES-128.
void idemip_aes_cmac_begin(embed_u8 *work, const embed_u8 *key)
{
    AesCmacWork *const set = AES_WORK(work);
    (void)aes.key(AES_CIPHER(set), key, IDEMIP_AES128_KEY_LEN);
    mmgr_buf_zero(set->chain, IDEMIP_AES_CMAC_LEN);
    set->held = 0u;
}

// SP 800-38B sec 6.2 steps 2, 3 and 6. A full block waits until another octet comes, because the last block takes a
// subkey first.
void idemip_aes_cmac_take(embed_u8 *work, const embed_u8 *msg, embed_word len)
{
    AesCmacWork *const set = AES_WORK(work);
    const embed_u8 *at = msg;
    embed_word left = len;
    while (left != 0u)
    {
        if (set->held == IDEMIP_AES_CMAC_LEN)
        {
            aes_cmac_fold(set);
            aes_cmac_cipher(set);
            set->held = 0u;
        }
        const embed_word room = (embed_word)(IDEMIP_AES_CMAC_LEN - set->held);
        const embed_word part = (left < room) ? left : room;
        EMBED_CALL(proxim.read, ProximusCfg, .dst = set->block + set->held, .at = at, .size = part);
        at += part;
        left -= part;
        // Explicit cast narrows the count, which is sixteen at most.
        set->held += (embed_u32)part;
    }
}

// SP 800-38B sec 6.2 steps 1, 4, 7 and 8: a full last block takes K1. A short one takes the bit 1, zeros and K2. The
// subkeys come from the cipher of the zero block, SP 800-38B sec 6.1 steps 1 and 4, so the last block folds into the
// chain value and waits. A shorter tag is the first octets of the value.
//
// RFC 4493 sec 2.2: "If the size of the input message block is equal to a positive multiple of the block size (namely,
// 128 bits), the last block shall be exclusive-OR'ed with K1 before processing." RFC 4493 sec 2.2: "Otherwise, the last
// block shall be padded with 10^i (notation is described in section 2.1) and exclusive-OR'ed with K2." RFC 4493
// sec 2.4: "If the input length is 0 (null), the number of blocks to be processed shall be 1, and the flag shall be
// marked as not-complete-block (false)."
const embed_u8 *idemip_aes_cmac_finish(embed_u8 *work)
{
    AesCmacWork *const set = AES_WORK(work);
    const embed_bool full = (embed_bool)(set->held == IDEMIP_AES_CMAC_LEN);
    if (!full)
    {
        set->block[set->held] = 0x80u;
        set->held++;
        mmgr_buf_zero(set->block + set->held, (embed_word)(IDEMIP_AES_CMAC_LEN - set->held));
    }
    aes_cmac_fold(set);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->block, .at = set->chain, .size = (embed_word)IDEMIP_AES_CMAC_LEN);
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

EMBED_END_DECLS
