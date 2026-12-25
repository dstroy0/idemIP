// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file hmac_drbg.c
 * @brief HMAC_DRBG of SP 800-90A sec 10.1.2 with SHA-512, in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/random/hmac_drbg.h"

#if IDEMIP_ENABLE_HMAC_DRBG

#include "src/crypto/same.h"

EMBED_BEGIN_DECLS

#define DRBG_SEED_BITS 384u    ///< SP 800-90C sec 5.2.1, the min-entropy of a first seed: 3/2 of the strength
#define DRBG_RESEED_BITS 256u  ///< SP 800-90C sec 5.2.3, the min-entropy of a new seed
#define DRBG_OUTPUT_MAX 16384u ///< SP 800-90C sec 5.3 item 6, the octets of output from one seed: 2^17 bits
#define DRBG_KAT_FIRST 256u    ///< the octets of the first request of the known-answer test

EMBED_STATIC_ASSERT(IDEMIP_HMAC_DRBG_RESEED_INTERVAL >= 1u && IDEMIP_HMAC_DRBG_RESEED_INTERVAL <= 0x1000000000000u,
                    "IDEMIP_HMAC_DRBG_RESEED_INTERVAL must be 1 to 2^48, SP 800-90A sec 10.1 Table 2");

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    uint64_t requests; ///< reseed_counter of SP 800-90A sec 10.1.2.1
    uint64_t octets;   ///< the octets of output from this seed
    uint32_t state;    ///< an HmacDrbgState
    uint32_t pad;
    uint8_t key[IDEMIP_SHA512_LEN];               ///< K of SP 800-90A sec 10.1.2.1
    uint8_t value[IDEMIP_SHA512_LEN];             ///< V of SP 800-90A sec 10.1.2.1
    uint8_t seed[IDEMIP_HMAC_DRBG_SEED_BYTES];    ///< the samples of a seed, or the output of the known-answer test
    uint64_t hmac[IDEMIP_SHA512_WORK_BYTES / 8u]; ///< the HMAC-SHA-512
} DrbgWork;
EMBED_STATIC_ASSERT(sizeof(DrbgWork) == IDEMIP_HMAC_DRBG_WORK_BYTES,
                    "IDEMIP_HMAC_DRBG_WORK_BYTES must span the counters, K, V, the seed and the HMAC");
EMBED_STATIC_ASSERT(IDEMIP_ENTROPY_SAMPLES(DRBG_SEED_BITS) <= IDEMIP_HMAC_DRBG_SEED_BYTES &&
                        DRBG_KAT_FIRST <= IDEMIP_HMAC_DRBG_SEED_BYTES,
                    "IDEMIP_HMAC_DRBG_SEED_BYTES must span the samples of a seed and the known-answer test");

#define DRBG_WORK(w) ((DrbgWork *)(void *)(w))
#define DRBG_HMAC(set) ((uint8_t *)(void *)(set)->hmac)

// SP 800-90A sec 11.3: the inputs and the output of the known-answer test, the COUNT 0 of a SHA-512 section of the CAVP
// file drbgvectors_pr_false/HMAC_DRBG.rsp. The section has a personalization string and additional inputs of 256 bits.
static const uint8_t DRBG_KAT_ENTROPY[32] = {
    0xda, 0x74, 0x0c, 0xbc, 0x36, 0x05, 0x7a, 0x8e, 0x28, 0x2a, 0xe7, 0x17, 0xfe, 0x7d, 0xfb, 0xb2,
    0x45, 0xe9, 0xe5, 0xd4, 0x99, 0x08, 0xa0, 0x11, 0x9c, 0x5d, 0xbc, 0xf0, 0xa1, 0xf2, 0xd5, 0xab,
};
static const uint8_t DRBG_KAT_NONCE[16] = {
    0x46, 0x56, 0x1f, 0xf6, 0x12, 0x21, 0x7b, 0xa3, 0xff, 0x91, 0xba, 0xa0, 0x6d, 0x4b, 0x54, 0x40,
};
static const uint8_t DRBG_KAT_PERSONALIZATION[32] = {
    0xfc, 0x22, 0x72, 0x93, 0x52, 0x3e, 0xcb, 0x5b, 0x1e, 0x28, 0xc8, 0x78, 0x63, 0x62, 0x66, 0x27,
    0xd9, 0x58, 0xac, 0xc5, 0x58, 0xa6, 0x72, 0xb1, 0x48, 0xce, 0x19, 0xe2, 0xab, 0xd2, 0xdd, 0xe4,
};
static const uint8_t DRBG_KAT_RESEED_ENTROPY[32] = {
    0x1d, 0x61, 0xd4, 0xd8, 0xa4, 0x1c, 0x32, 0x54, 0xb9, 0x21, 0x04, 0xfd, 0x55, 0x5a, 0xda, 0xe0,
    0x56, 0x9d, 0x18, 0x35, 0xbb, 0x52, 0x65, 0x7e, 0xc7, 0xfb, 0xba, 0x0f, 0xe0, 0x35, 0x79, 0xc5,
};
static const uint8_t DRBG_KAT_RESEED_ADDITIONAL[32] = {
    0xb9, 0xed, 0x8e, 0x35, 0xad, 0x01, 0x8a, 0x37, 0x5b, 0x61, 0x18, 0x9c, 0x8d, 0x36, 0x5b, 0x00,
    0x50, 0x7c, 0xb1, 0xb4, 0x51, 0x0d, 0x21, 0xca, 0xc2, 0x12, 0x35, 0x6b, 0x5b, 0xba, 0xa8, 0xb2,
};
static const uint8_t DRBG_KAT_FIRST_ADDITIONAL[32] = {
    0xb7, 0x99, 0x89, 0x98, 0xea, 0xf9, 0xe5, 0xd3, 0x4e, 0x64, 0xff, 0x7f, 0x03, 0xde, 0x76, 0x5b,
    0x31, 0xf4, 0x07, 0x89, 0x9d, 0x20, 0x53, 0x55, 0x73, 0xe6, 0x70, 0xc1, 0xb4, 0x02, 0xc2, 0x6a,
};
static const uint8_t DRBG_KAT_SECOND_ADDITIONAL[32] = {
    0x20, 0x89, 0xd4, 0x9d, 0x63, 0xe0, 0xc4, 0xdf, 0x58, 0x87, 0x9d, 0x0c, 0xb1, 0xba, 0x99, 0x8e,
    0x5b, 0x3d, 0x1a, 0x77, 0x86, 0xb7, 0x85, 0xe7, 0xcf, 0x13, 0xca, 0x5e, 0xa5, 0xe3, 0x3c, 0xfd,
};
static const uint8_t DRBG_KAT_RETURNED[64] = {
    0x5b, 0x70, 0xf3, 0xe4, 0xda, 0x95, 0x26, 0x42, 0x33, 0xef, 0xba, 0xb1, 0x55, 0xb8, 0x28, 0xd4,
    0xe2, 0x31, 0xb6, 0x7c, 0xc9, 0x27, 0x57, 0xfe, 0xca, 0x40, 0x7c, 0xc9, 0x61, 0x5a, 0x66, 0x08,
    0x71, 0xcb, 0x07, 0xad, 0x1a, 0x2e, 0x9a, 0x99, 0x41, 0x2f, 0xed, 0xa8, 0xee, 0x34, 0xdc, 0x9c,
    0x57, 0xfa, 0x08, 0xd3, 0xf8, 0x22, 0x5b, 0x30, 0xd2, 0x98, 0x87, 0xd2, 0x09, 0x07, 0xd1, 0x23,
};

// V = HMAC(K, V).
static void drbg_step(DrbgWork *set)
{
    uint8_t *const hmac = DRBG_HMAC(set);
    sha512.hmac_begin(hmac, set->key, IDEMIP_SHA512_LEN);
    sha512.take(hmac, set->value, IDEMIP_SHA512_LEN);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->value, .at = sha512.hmac_finish(hmac),
               .size = (size_t)IDEMIP_SHA512_LEN);
}

// SP 800-90A sec 10.1.2.2 steps 1 to 6. The provided data is the three inputs in their order. The second pass runs
// where that data has octets.
static void drbg_update(DrbgWork *set, const HmacDrbgInput *input)
{
    static const uint8_t round_octet[2] = {0x00u, 0x01u};
    uint8_t *const hmac = DRBG_HMAC(set);
    const uint32_t rounds = (input->entropy_len != 0u || input->more_len != 0u) ? 2u : 1u;
    for (uint32_t pass = 0u; pass < rounds; pass++)
    {
        sha512.hmac_begin(hmac, set->key, IDEMIP_SHA512_LEN);
        sha512.take(hmac, set->value, IDEMIP_SHA512_LEN);
        sha512.take(hmac, &round_octet[pass], 1u);
        sha512.take(hmac, input->entropy, input->entropy_len);
        sha512.take(hmac, input->nonce, input->nonce_len);
        sha512.take(hmac, input->more, input->more_len);
        EMBED_CALL(proxim.read, ProximusCfg, .dst = set->key, .at = sha512.hmac_finish(hmac),
                   .size = (size_t)IDEMIP_SHA512_LEN);
        drbg_step(set);
    }
}

// SP 800-90A sec 10.1.2.3 step 5 and sec 10.1.2.4 step 3: the seed is new.
static void drbg_fresh(DrbgWork *set)
{
    set->requests = 1u;
    set->octets = 0u;
    set->state = HMAC_DRBG_SEEDED;
}

// The octets of an input are no more than SP 800-90A sec 10.1 Table 2 has.
static embed_bool drbg_long(size_t len)
{
    // Explicit cast widens the length, because a size_t of 32 bits does not have the limit.
    return (embed_bool)((uint64_t)len > IDEMIP_HMAC_DRBG_INPUT_MAX);
}

void idemip_hmac_drbg_begin(uint8_t *work)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = (size_t)IDEMIP_HMAC_DRBG_WORK_BYTES);
}

// SP 800-90A sec 10.1.2.3 steps 1 to 6.
embed_bool idemip_hmac_drbg_instantiate(uint8_t *work, const HmacDrbgInput *input)
{
    DrbgWork *const set = DRBG_WORK(work);
    if (set->state == HMAC_DRBG_ERROR || input->entropy_len < IDEMIP_HMAC_DRBG_ENTROPY_MIN ||
        input->nonce_len < IDEMIP_HMAC_DRBG_NONCE_MIN || drbg_long(input->entropy_len) || drbg_long(input->nonce_len) ||
        drbg_long(input->more_len))
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = set->key, .val = 0x00, .bytes = (size_t)IDEMIP_SHA512_LEN);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = set->value, .val = 0x01, .bytes = (size_t)IDEMIP_SHA512_LEN);
    drbg_update(set, input);
    drbg_fresh(set);
    return EMBED_TRUE;
}

// SP 800-90A sec 10.1.2.4 steps 1 to 4. A nonce is not part of it, so an input with one is not right.
embed_bool idemip_hmac_drbg_reseed(uint8_t *work, const HmacDrbgInput *input)
{
    DrbgWork *const set = DRBG_WORK(work);
    if (set->state != HMAC_DRBG_SEEDED || input->entropy_len < IDEMIP_HMAC_DRBG_ENTROPY_MIN || input->nonce_len != 0u ||
        drbg_long(input->entropy_len) || drbg_long(input->more_len))
    {
        return EMBED_FALSE;
    }
    drbg_update(set, input);
    drbg_fresh(set);
    return EMBED_TRUE;
}

// SP 800-90A sec 10.1.2.5 steps 1 to 8.
embed_bool idemip_hmac_drbg_generate(uint8_t *work, const uint8_t *more, size_t more_len, uint8_t *out, size_t len)
{
    DrbgWork *const set = DRBG_WORK(work);
    const HmacDrbgInput input = {.more = more, .more_len = more_len};
    if (set->state != HMAC_DRBG_SEEDED || set->requests > IDEMIP_HMAC_DRBG_RESEED_INTERVAL || len == 0u ||
        len > IDEMIP_HMAC_DRBG_REQUEST_MAX || drbg_long(more_len))
    {
        return EMBED_FALSE;
    }
    if (more_len != 0u)
    {
        drbg_update(set, &input);
    }
    size_t done = 0u;
    while (done < len)
    {
        const size_t left = len - done;
        const size_t now = (left < IDEMIP_SHA512_LEN) ? left : IDEMIP_SHA512_LEN;
        drbg_step(set);
        EMBED_CALL(proxim.read, ProximusCfg, .dst = out + done, .at = set->value, .size = now);
        done += now;
    }
    drbg_update(set, &input);
    set->requests++;
    set->octets += len;
    return EMBED_TRUE;
}

// SP 800-90A sec 11.3.2 to sec 11.3.4: one instantiate, one reseed and two requests. The octets of the second request
// must be those of the vector. Each input has a right length, so the compare tests the four calls.
embed_bool idemip_hmac_drbg_self_test(uint8_t *work)
{
    DrbgWork *const set = DRBG_WORK(work);
    if (set->state == HMAC_DRBG_ERROR)
    {
        return EMBED_FALSE;
    }
    const HmacDrbgInput first = {.entropy = DRBG_KAT_ENTROPY,
                                 .entropy_len = sizeof DRBG_KAT_ENTROPY,
                                 .nonce = DRBG_KAT_NONCE,
                                 .nonce_len = sizeof DRBG_KAT_NONCE,
                                 .more = DRBG_KAT_PERSONALIZATION,
                                 .more_len = sizeof DRBG_KAT_PERSONALIZATION};
    const HmacDrbgInput second = {.entropy = DRBG_KAT_RESEED_ENTROPY,
                                  .entropy_len = sizeof DRBG_KAT_RESEED_ENTROPY,
                                  .more = DRBG_KAT_RESEED_ADDITIONAL,
                                  .more_len = sizeof DRBG_KAT_RESEED_ADDITIONAL};
    (void)idemip_hmac_drbg_instantiate(work, &first);
    (void)idemip_hmac_drbg_reseed(work, &second);
    (void)idemip_hmac_drbg_generate(work, DRBG_KAT_FIRST_ADDITIONAL, sizeof DRBG_KAT_FIRST_ADDITIONAL, set->seed,
                                    DRBG_KAT_FIRST);
    (void)idemip_hmac_drbg_generate(work, DRBG_KAT_SECOND_ADDITIONAL, sizeof DRBG_KAT_SECOND_ADDITIONAL, set->seed,
                                    sizeof DRBG_KAT_RETURNED);
    const embed_bool good = idemip_same(set->seed, DRBG_KAT_RETURNED, sizeof DRBG_KAT_RETURNED);
    idemip_hmac_drbg_begin(work);
    set->state = good ? HMAC_DRBG_EMPTY : HMAC_DRBG_ERROR;
    return good;
}

// SP 800-90C sec 5.2: a generator with no seed tests itself and takes its first seed. SP 800-90C sec 5.3 item 6: a
// generator with enough requests or enough output takes a new one.
static embed_bool drbg_seed(uint8_t *work, uint8_t *source)
{
    DrbgWork *const set = DRBG_WORK(work);
    const embed_bool first = (embed_bool)(set->state != HMAC_DRBG_SEEDED);
    if (!first && set->requests <= IDEMIP_HMAC_DRBG_RESEED_INTERVAL && set->octets < DRBG_OUTPUT_MAX)
    {
        return EMBED_TRUE;
    }
    const uint32_t bits = first ? DRBG_SEED_BITS : DRBG_RESEED_BITS;
    if ((first && !idemip_hmac_drbg_self_test(work)) || !entropy_source.get(source, set->seed, bits))
    {
        return EMBED_FALSE;
    }
    // SP 800-90A sec 8.6.7: the last octets of a first seed are its nonce.
    const size_t nonce_len = first ? IDEMIP_HMAC_DRBG_NONCE_MIN : 0u;
    const size_t entropy_len = IDEMIP_ENTROPY_SAMPLES(bits) - nonce_len;
    const HmacDrbgInput input = {
        .entropy = set->seed, .entropy_len = entropy_len, .nonce = set->seed + entropy_len, .nonce_len = nonce_len};
    const embed_bool good = first ? idemip_hmac_drbg_instantiate(work, &input) : idemip_hmac_drbg_reseed(work, &input);
    mmgr_buf_zero(set->seed, IDEMIP_HMAC_DRBG_SEED_BYTES);
    return good;
}

embed_bool idemip_hmac_drbg_draw(uint8_t *work, uint8_t *source, uint8_t *out, size_t len)
{
    if (len == 0u || len > IDEMIP_HMAC_DRBG_REQUEST_MAX || !drbg_seed(work, source))
    {
        return EMBED_FALSE;
    }
    return idemip_hmac_drbg_generate(work, NULL, 0u, out, len);
}

HmacDrbgState idemip_hmac_drbg_state(const uint8_t *work)
{
    // Explicit cast gives the word its enumeration. Each write of it is an HmacDrbgState.
    return (HmacDrbgState)((const DrbgWork *)(const void *)work)->state;
}

void idemip_hmac_drbg_wipe(uint8_t *work)
{
    DrbgWork *const set = DRBG_WORK(work);
    const uint32_t state = (set->state == HMAC_DRBG_ERROR) ? HMAC_DRBG_ERROR : HMAC_DRBG_EMPTY;
    idemip_hmac_drbg_begin(work);
    set->state = state;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_HMAC_DRBG
