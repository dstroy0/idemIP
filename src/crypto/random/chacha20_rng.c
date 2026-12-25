// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file chacha20_rng.c
 * @brief Random octets from the key stream of ChaCha20, in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/random/chacha20_rng.h"

#if IDEMIP_ENABLE_CHACHA20_RNG

EMBED_BEGIN_DECLS

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    uint64_t drawn;                                   ///< the octets that the calls had from this key of the platform
    Chacha20RngSeed seed;                             ///< the generator of the platform
    uint32_t keyed;                                   ///< 1 where the platform gave a key
    uint8_t key[IDEMIP_CHACHA20_KEY_LEN];             ///< the key, and the nonce behind it
    uint8_t nonce[IDEMIP_CHACHA20_NONCE64_LEN];       ///< one read of the platform fills the two
    uint8_t next[IDEMIP_CHACHA20_KEY_LEN];            ///< the next key
    uint32_t cipher[IDEMIP_CHACHA20_WORK_BYTES / 4u]; ///< the cipher
} RngWork;
EMBED_STATIC_ASSERT(sizeof(RngWork) <= IDEMIP_CHACHA20_RNG_WORK_BYTES,
                    "IDEMIP_CHACHA20_RNG_WORK_BYTES must span the platform, the count, the keys and the cipher");
EMBED_STATIC_ASSERT(offsetof(RngWork, nonce) == offsetof(RngWork, key) + IDEMIP_CHACHA20_KEY_LEN,
                    "the nonce must be behind the key, because one read of the platform fills the two");
EMBED_STATIC_ASSERT(IDEMIP_RNG_RESEED_BYTES >= 1u, "IDEMIP_RNG_RESEED_BYTES must be 1 or more");

#define RNG_WORK(w) ((RngWork *)(void *)(w))

void idemip_chacha20_rng_begin(uint8_t *work, Chacha20RngSeed seed)
{
    idemip_chacha20_rng_wipe(work);
    RNG_WORK(work)->seed = seed;
}

embed_bool idemip_chacha20_rng_reseed(uint8_t *work)
{
    RngWork *const set = RNG_WORK(work);
    // A platform that fails can leave octets there, so the generator has no key until a read passes.
    set->keyed = 0u;
    if (!set->seed(work + offsetof(RngWork, key), IDEMIP_CHACHA20_KEY_LEN + IDEMIP_CHACHA20_NONCE64_LEN))
    {
        return EMBED_FALSE;
    }
    set->keyed = 1u;
    set->drawn = 0u;
    return EMBED_TRUE;
}

// The block 0 of the key stream has the next key, and the octets of the caller start at the block 1. Thus no octet goes
// to a caller and stays here. The nonce has 64 bits and so has the counter, so the cipher has no refusal.
embed_bool idemip_chacha20_rng_fill(uint8_t *work, uint8_t *out, size_t len)
{
    RngWork *const set = RNG_WORK(work);
    uint8_t *const cipher = (uint8_t *)(void *)set->cipher;
    const embed_bool spent =
        (embed_bool)(set->drawn >= IDEMIP_RNG_RESEED_BYTES || (uint64_t)len >= (IDEMIP_RNG_RESEED_BYTES - set->drawn));
    if ((set->keyed == 0u || spent) && !idemip_chacha20_rng_reseed(work))
    {
        return EMBED_FALSE;
    }
    mmgr_buf_zero(set->next, IDEMIP_CHACHA20_KEY_LEN);
    mmgr_buf_zero(out, len);
    (void)chacha20.key(cipher, set->key, set->nonce, IDEMIP_CHACHA20_NONCE64_LEN);
    (void)chacha20.crypt(cipher, 0u, set->next, set->next, IDEMIP_CHACHA20_KEY_LEN);
    (void)chacha20.crypt(cipher, 1u, out, out, len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->key, .at = set->next, .size = (size_t)IDEMIP_CHACHA20_KEY_LEN);
    // The cipher has the old key and the last block of the key stream.
    chacha20.wipe(cipher);
    mmgr_buf_zero(set->next, IDEMIP_CHACHA20_KEY_LEN);
    set->drawn += len;
    return EMBED_TRUE;
}

void idemip_chacha20_rng_wipe(uint8_t *work)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = (size_t)IDEMIP_CHACHA20_RNG_WORK_BYTES);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_CHACHA20_RNG
