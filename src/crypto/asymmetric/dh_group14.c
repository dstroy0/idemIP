// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dh_group14.c
 * @brief The Diffie-Hellman exchange in group 14, in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/asymmetric/dh_group14.h"

#if IDEMIP_ENABLE_DH_GROUP14

#include "src/crypto/asymmetric/modn.h"
#include "src/crypto/reveal.h"

EMBED_BEGIN_DECLS

#define DH_WORDS (IDEMIP_DH_GROUP14_LEN / 4u)

// RFC 3526 sec 3, the prime p = 2^2048 - 2^1984 - 1 + 2^64 * { [2^1918 pi] + 124476 }, with the low word first.
static const uint32_t DH_PRIME[DH_WORDS] = {
    0xFFFFFFFFu, 0xFFFFFFFFu, 0x8AACAA68u, 0x15728E5Au, 0x98FA0510u, 0x15D22618u, 0xEA956AE5u, 0x3995497Cu,
    0x95581718u, 0xDE2BCBF6u, 0x6F4C52C9u, 0xB5C55DF0u, 0xEC07A28Fu, 0x9B2783A2u, 0x180E8603u, 0xE39E772Cu,
    0x2E36CE3Bu, 0x32905E46u, 0xCA18217Cu, 0xF1746C08u, 0x4ABC9804u, 0x670C354Eu, 0x7096966Du, 0x9ED52907u,
    0x208552BBu, 0x1C62F356u, 0xDCA3AD96u, 0x83655D23u, 0xFD24CF5Fu, 0x69163FA8u, 0x1C55D39Au, 0x98DA4836u,
    0xA163BF05u, 0xC2007CB8u, 0xECE45B3Du, 0x49286651u, 0x7C4B1FE6u, 0xAE9F2411u, 0x5A899FA5u, 0xEE386BFBu,
    0xF406B7EDu, 0x0BFF5CB6u, 0xA637ED6Bu, 0xF44C42E9u, 0x625E7EC6u, 0xE485B576u, 0x6D51C245u, 0x4FE1356Du,
    0xF25F1437u, 0x302B0A6Du, 0xCD3A431Bu, 0xEF9519B3u, 0x8E3404DDu, 0x514A0879u, 0x3B139B22u, 0x020BBEA6u,
    0x8A67CC74u, 0x29024E08u, 0x80DC1CD1u, 0xC4C6628Bu, 0x2168C234u, 0xC90FDAA2u, 0xFFFFFFFFu, 0xFFFFFFFFu,
};

// 2^4096 modulo the prime.
static const uint32_t DH_SQUARE[DH_WORDS] = {
    0x125FB664u, 0x477122CEu, 0x9B38D313u, 0xB03548FBu, 0x6FD412C1u, 0x4C2153FFu, 0x873F9BC6u, 0x2A092B50u,
    0xFCB7F5F9u, 0xBBC71629u, 0x36BD84E7u, 0x4BEC06E1u, 0x6B020CB1u, 0x27BA725Au, 0xED939EEBu, 0xF8115426u,
    0x8A0E30D9u, 0x4BC1B187u, 0x258633FFu, 0x5620820Eu, 0x785A3071u, 0x074ED6ABu, 0x81F1CB61u, 0xF228105Fu,
    0x4E2E6F7Fu, 0x570E436Fu, 0xD7450BD9u, 0x5CA52FF7u, 0x75F10A7Eu, 0x552272D2u, 0x739C7978u, 0xAC2B7925u,
    0x325B54D0u, 0xA2F88257u, 0xE8D72BD5u, 0xBC821C9Du, 0x866D2986u, 0xDBD442B3u, 0x70C4B2CEu, 0x9478951Bu,
    0x94910C76u, 0x5D998FB3u, 0x7E300867u, 0xF273B293u, 0x38569F92u, 0x8C106BBEu, 0x14E992C5u, 0xF83C92CBu,
    0xED6880DDu, 0xD85D6E7Eu, 0xBE06A1DFu, 0xEB5B276Fu, 0xFA11E105u, 0x2A492090u, 0x19EA00BEu, 0x63BDD96Du,
    0x0A1698ABu, 0x27238297u, 0x9240C974u, 0x8A3A686Cu, 0x66613000u, 0x3ED85703u, 0x628B3197u, 0x0CD37A33u,
};

// The low word of the prime is 2^32 - 1, so -1 / p modulo 2^32 is 1.
static const ModnModulus DH_MODULUS = {
    .value = DH_PRIME, .square = DH_SQUARE, .inverse = 1u, .words = DH_WORDS, .bits = 2048u};

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    uint32_t secret[DH_WORDS];
    uint32_t base[DH_WORDS];  ///< the number that goes to the power
    uint32_t power[DH_WORDS]; ///< the result, and a limit of a range in front of it
    uint32_t table[IDEMIP_MODN_TABLE(DH_WORDS)];
    uint32_t wide[IDEMIP_MODN_WIDE(DH_WORDS)];
} DhWork;
EMBED_STATIC_ASSERT(sizeof(DhWork) == IDEMIP_DH_GROUP14_WORK_BYTES,
                    "IDEMIP_DH_GROUP14_WORK_BYTES must span the numbers, the table and the scratch");

#define DH_WORK(w) ((DhWork *)(void *)(w))

// RFC 8268 sec 4: "DH Public Key values MUST be checked and both conditions: 1 < e < p-1 1 < f < p-1 MUST be true."
// The scratch gets p - 1. The return is 1 where the number is in the range.
static uint32_t dh_permitted(const uint32_t *number, uint32_t *scratch)
{
    idemip_modn_take(scratch, DH_PRIME, 1u, DH_WORDS);
    scratch[0] -= 1u;
    return idemip_modn_less(idemip_modn_one, number, DH_WORDS) & idemip_modn_less(number, scratch, DH_WORDS);
}

// Read the secret number. The return is 1 where it has a permitted length and is in the range of RFC 4253 sec 8, 1 < x
// < q. That verdict is public, because a refused number makes no key.
//
// RFC 3526 sec 1: "The exponent size used in the Diffie-Hellman must be selected so that it matches other parts of the
// system."
static uint32_t dh_secret(DhWork *set, const uint8_t *secret, size_t len)
{
    if (len < IDEMIP_DH_GROUP14_SECRET_MIN || len > IDEMIP_DH_GROUP14_LEN)
    {
        return 0u;
    }
    idemip_modn_read(set->secret, DH_WORDS, secret, len);
    // The prime is odd, so half of it without its low bit is q.
    uint32_t above = 0u;
    for (uint32_t at = DH_WORDS; at > 0u; at--)
    {
        set->power[at - 1u] = (DH_PRIME[at - 1u] >> 1) | (above << 31);
        above = DH_PRIME[at - 1u];
    }
    const uint32_t good =
        idemip_modn_less(idemip_modn_one, set->secret, DH_WORDS) & idemip_modn_less(set->secret, set->power, DH_WORDS);
    idemip_reveal(&good, sizeof good);
    return good;
}

// The number in base to the power of the secret, at @p out. The public number of this side is in the range of RFC 8268
// sec 4 too: 2 has the prime order q, so 2^x is not 1 and not p - 1. The range is a part of the return, so a fault of
// an accelerator does not go to the peer.
//
// RFC 8268 sec 4: "Values not within these bounds MUST NOT be sent or accepted by either side."
static embed_bool dh_power(DhWork *set, size_t len, uint8_t *out)
{
    idemip_modn_begin();
    idemip_modn_enter(set->base, set->base, &DH_MODULUS, set->wide);
    // Explicit cast narrows the count of the words, which is 64 at most.
    idemip_modn_power(set->power, set->base, set->secret, (uint32_t)((len + 3u) >> 2), &DH_MODULUS, set->table,
                      set->wide);
    idemip_modn_leave(set->power, set->power, &DH_MODULUS, set->wide);
    idemip_modn_end();
    idemip_modn_write(out, IDEMIP_DH_GROUP14_LEN, set->power);
    // The caller ends the exchange on this verdict, so it is public.
    const uint32_t good = dh_permitted(set->power, set->base);
    idemip_reveal(&good, sizeof good);
    return (embed_bool)(good != 0u);
}

embed_bool idemip_dh_group14_public_key(uint8_t *work, const uint8_t *secret, size_t secret_len, uint8_t *out)
{
    DhWork *const set = DH_WORK(work);
    if (dh_secret(set, secret, secret_len) == 0u)
    {
        return EMBED_FALSE;
    }
    // RFC 3526 sec 3: the generator is 2.
    idemip_modn_add(set->base, idemip_modn_one, idemip_modn_one, &DH_MODULUS);
    return dh_power(set, secret_len, out);
}

// RFC 8268 sec 4: "If either one of these conditions is violated, then the key exchange fails."
embed_bool idemip_dh_group14_shared(uint8_t *work, const uint8_t *secret, size_t secret_len, const uint8_t *peer,
                                    uint8_t *out)
{
    DhWork *const set = DH_WORK(work);
    if (dh_secret(set, secret, secret_len) == 0u)
    {
        return EMBED_FALSE;
    }
    idemip_modn_read(set->base, DH_WORDS, peer, IDEMIP_DH_GROUP14_LEN);
    if (dh_permitted(set->base, set->power) == 0u)
    {
        return EMBED_FALSE;
    }
    return dh_power(set, secret_len, out);
}

void idemip_dh_group14_wipe(uint8_t *work)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = (size_t)IDEMIP_DH_GROUP14_WORK_BYTES);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_DH_GROUP14
