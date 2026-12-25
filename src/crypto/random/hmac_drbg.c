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

#define DRBG_ENTROPY_BITS 256u ///< SP 800-90A sec 8.6.3, the min-entropy of an entropy input: the strength
#define DRBG_NONCE_BITS 128u   ///< SP 800-90A sec 8.6.7, the min-entropy of a nonce: half of the strength
#define DRBG_OUTPUT_MAX 16384u ///< SP 800-90C sec 5.3 item 6, the octets of output from one seed: 2^17 bits
#define DRBG_KAT_FIRST 256u    ///< the octets of the first request of the known-answer test

EMBED_STATIC_ASSERT(IDEMIP_HMAC_DRBG_RESEED_INTERVAL >= 1u && IDEMIP_HMAC_DRBG_RESEED_INTERVAL <= 0x1000000000000u,
                    "IDEMIP_HMAC_DRBG_RESEED_INTERVAL must be 1 to 2^48, SP 800-90A sec 10.1 Table 2");
EMBED_STATIC_ASSERT(IDEMIP_HMAC_DRBG_TEST_INTERVAL >= 1u, "IDEMIP_HMAC_DRBG_TEST_INTERVAL must be 1 or more");

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    uint64_t requests;       ///< reseed_counter of SP 800-90A sec 10.1.2.1
    uint64_t octets;         ///< the octets of output from this seed
    uint32_t state;          ///< an HmacDrbgState
    uint32_t seeds;          ///< the seeds since the last known-answer test
    const uint8_t *personal; ///< the personalization string of the draws
    size_t personal_len;
    uint8_t key[IDEMIP_SHA512_LEN];               ///< K of SP 800-90A sec 10.1.2.1
    uint8_t value[IDEMIP_SHA512_LEN];             ///< V of SP 800-90A sec 10.1.2.1
    uint8_t seed[IDEMIP_HMAC_DRBG_SEED_BYTES];    ///< the samples of a seed, or the output of the known-answer test
    uint64_t hmac[IDEMIP_SHA512_WORK_BYTES / 8u]; ///< the HMAC-SHA-512
} DrbgWork;
EMBED_STATIC_ASSERT(
    sizeof(DrbgWork) <= IDEMIP_HMAC_DRBG_WORK_BYTES,
    "IDEMIP_HMAC_DRBG_WORK_BYTES must span the counters, the personalization string, K, V, the seed and the HMAC");
EMBED_STATIC_ASSERT(IDEMIP_ENTROPY_SAMPLES(DRBG_ENTROPY_BITS) + IDEMIP_ENTROPY_SAMPLES(DRBG_NONCE_BITS) <=
                            IDEMIP_HMAC_DRBG_SEED_BYTES &&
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

// SP 800-90A sec 10.1.2.2 steps 1c to 6c. The provided data is the three inputs in their order. The second pass runs
// where that data has octets.
//
// SP 800-90A sec 10.1.2: "The same hash function shall be used throughout an HMAC_DRBG instantiation."
// SP 800-90A sec 10.1.2.2: "Figure 10: HMAC_DRBG_Update Function The following or an equivalent process shall be used
// as the HMAC_DRBG_Update function."
// SP 800-90A sec 10.1 step 2; SP 800-90A sec 10.1.2.2 steps 1, 2, 3, 1b, 2b, 1c, 2c, 3c, 4c, 5c and 6c.
//
// SP 800-90C sec 2.7 step 1.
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
    // SP 800-90C sec 2.7 step 1: "Shall destroy intermediate values before exiting the function".
    mmgr_buf_zero(hmac, IDEMIP_SHA512_WORK_BYTES);
}

// SP 800-90A sec 10.1.2.3 step 5c and SP 800-90A sec 10.1.2.4 step 3c: the seed is new.
//
// SP 800-90A sec 7.3; SP 800-90A sec 8.3 step 1; SP 800-90A sec 10.1.2.1 step 1.
static void drbg_fresh(DrbgWork *set)
{
    set->requests = 1u;
    set->octets = 0u;
    set->seeds++;
    set->state = HMAC_DRBG_SEEDED;
}

// The octets of an input are no more than SP 800-90A sec 10.1 Table 2 has.
static embed_bool drbg_long(size_t len)
{
    // Explicit cast widens the length, because a size_t of 32 bits does not have the limit.
    return (embed_bool)((uint64_t)len > IDEMIP_HMAC_DRBG_INPUT_MAX);
}

// SP 800-90A sec 9.4 step 2: no octet of the internal state stays. The address of the personalization string does.
static void drbg_clear(uint8_t *work, uint32_t state)
{
    DrbgWork *const set = DRBG_WORK(work);
    const uint8_t *const personal = set->personal;
    const size_t personal_len = set->personal_len;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = (size_t)IDEMIP_HMAC_DRBG_WORK_BYTES);
    set->personal = personal;
    set->personal_len = personal_len;
    set->state = state;
}

// SP 800-90A sec 7.2: "A personalization string should be used during DRBG instantiation; when used, the
// personalization string is combined with the entropy input bits and possibly a nonce to create the initial DRBG
// seed."
// SP 800-90A sec 8.6.1: "A personalization string should also be used; requirements for the personalization string
// are discussed in Section 8.7.1."
// SP 800-90A sec 7.2.
//
// SP 800-90C sec 2.4.1: "An implementation should allow the use of a personalization string."
// SP 800-90C sec 2.4.1.
void idemip_hmac_drbg_begin(uint8_t *work, const uint8_t *personal, size_t personal_len)
{
    DrbgWork *const set = DRBG_WORK(work);
    set->personal = personal;
    set->personal_len = personal_len;
    drbg_clear(work, HMAC_DRBG_UNTESTED);
}

// SP 800-90A sec 10.1.2.3 steps 1c to 6c.
//
// SP 800-90A sec 9.1: "The following or an equivalent process shall be used to instantiate a DRBG."
// SP 800-90A sec 10.1.2.3: "The following process or its equivalent shall be used as the instantiate algorithm for
// this DRBG mechanism (see step 9 of"
// SP 800-90A sec 9.1 steps 5, 9e, 11e and 12e; SP 800-90A sec 7.4 step 1; SP 800-90A sec 10.1.2.3 steps 1, 2, 3, 4,
// 1b, 1c, 2c, 3c, 4c, 5c and 6c.
//
// SP 800-90C sec 2.8.1 step 1; SP 800-90C sec 2.8.1.1.
static void drbg_instantiate(DrbgWork *set, const HmacDrbgInput *input)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = set->key, .val = 0x00, .bytes = (size_t)IDEMIP_SHA512_LEN);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = set->value, .val = 0x01, .bytes = (size_t)IDEMIP_SHA512_LEN);
    drbg_update(set, input);
    drbg_fresh(set);
}

// SP 800-90A sec 8.6.1: "Entropy input shall always be used in the construction of a seed; requirements for the
// entropy input are discussed in Section 8.6.3."
// SP 800-90A sec 8.6.1: "Except for the case noted below, a nonce shall be used; requirements for the nonce are
// discussed in Section 8.6.7."
// SP 800-90A sec 8.6.4: "The minimum length of the seed depends on the DRBG mechanism and the security strength
// required by the consuming application, but shall be at least the number of bits of entropy required."
// SP 800-90A sec 9: "The length for the string shall be equal to or greater than min_length bits, and less than or
// equal to max_length bits."
// SP 800-90A sec 9.1: "The maximum length of the personalization string (max_personalization_string_length) is
// implementation dependent, but shall be less than or equal to the maximum length specified for the given DRBG
// mechanism (see Section 10)."
// SP 800-90A sec 9.1: "The maximum length of the entropy_input is implementation dependent, but shall be less than or
// equal to the specified maximum length for the selected DRBG"
// SP 800-90A sec 9.1: "If any status other than SUCCESS is returned, either no state_handle or an invalid
// state_handle shall be returned to the consuming application."
// SP 800-90A sec 9.1: "Comment: This step shall include any appropriate checks on the acceptability of the nonce."
// SP 800-90A sec 11.3.1: "Known-answer tests shall be conducted on each DRBG function within a boundary or sub-
// boundary prior to the first use of that DRBG (e.g., during the power-on self-testing sequence)."
// SP 800-90A sec 9.1 steps 1, 3b, 1c, 2c, 3e and 1d.
//
// SP 800-90C sec 2.5: "RBG input (e.g., entropy bits and a personalization string during instantiation) shall enter
// an RBG only as specified in the functions described in Sec. 2.8."
embed_bool idemip_hmac_drbg_instantiate(uint8_t *work, const HmacDrbgInput *input)
{
    DrbgWork *const set = DRBG_WORK(work);
    if (set->state == HMAC_DRBG_ERROR || input->entropy_len < IDEMIP_HMAC_DRBG_ENTROPY_MIN ||
        input->nonce_len < IDEMIP_HMAC_DRBG_NONCE_MIN || drbg_long(input->entropy_len) || drbg_long(input->nonce_len) ||
        drbg_long(input->more_len))
    {
        return EMBED_FALSE;
    }
    if (set->state == HMAC_DRBG_UNTESTED && !idemip_hmac_drbg_self_test(work))
    {
        return EMBED_FALSE;
    }
    drbg_instantiate(set, input);
    return EMBED_TRUE;
}

// SP 800-90A sec 10.1.2.4 steps 1c to 4c. A nonce is not part of it, so an input with one is not right.
//
// SP 800-90A sec 8.6.8: "The reseeding of the DRBG shall be performed in accordance with the specification for a
// given DRBG mechanism."
// SP 800-90A sec 9.2: "The following or an equivalent process shall be used to reseed the DRBG instantiation."
// SP 800-90A sec 10.1.2.4: "The following process or its equivalent shall be used as the reseed algorithm for this
// DRBG mechanism (see step 6 of"
// SP 800-90A sec 9.2: "The maximum length of the additional_input (max_additional_input_length) is implementation
// dependent, but shall be less than or equal to the maximum value specified for the given DRBG mechanism (see Section
// 10)."
// SP 800-90A sec 9.2: "The maximum length of the entropy_input is implementation dependent, but shall be less than or
// equal to the specified maximum length for the selected DRBG mechanism (see Section 10)."
// SP 800-90A sec 7.4 step 3; SP 800-90A sec 8.6.2; SP 800-90A sec 9.2 steps 1, 3, 2b, 3d, 6d, 1b, 1c and 1d; SP
// 800-90A sec 10.1.2.4 steps 1, 2, 3, 1b, 1c, 2c, 3c and 4c.
//
// SP 800-90C sec 2.8.1.3.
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

// SP 800-90C sec 5.2.3: "the DRBG shall either be reseeded or re-instantiated before executing the DRBG_Generate
// function if it has output 217 or more bits since instantiation or the last reseed process".
//
// SP 800-90A sec 8.6.8: "Implementations shall enforce the limits on seedlife specified for the DRBG mechanism used
// or more stringent limits selected by the implementer."
// SP 800-90A sec 8.6.8: "When a DRBG's maximum seedlife is reached, the DRBG shall not generate outputs until it has
// been reseeded."
//
// SP 800-90C sec 5.3: "The DRBG shall be reseeded before generating output if the DRBG has produced 217 or more bits
// of output since instantiation or the last reseeding process."
// SP 800-90C sec 5.2.3 step 2; SP 800-90C sec 5.3 step 6.
static embed_bool drbg_spent(const DrbgWork *set)
{
    return (embed_bool)(set->requests > IDEMIP_HMAC_DRBG_RESEED_INTERVAL || set->octets >= DRBG_OUTPUT_MAX);
}

// SP 800-90A sec 10.1.2.5 steps 1c to 8c. The working state of SP 800-90A sec 10.1.2.5 step 1 is the working set.
//
// SP 800-90A sec 9: "A function need not be implemented using such envelopes, but the function shall have equivalent
// functionality."
// SP 800-90A sec 9.3.1: "The following or an equivalent process shall be used to generate pseudorandom bits."
// SP 800-90A sec 10.1.2.5: "The following process or its equivalent shall be used as the generate algorithm for this
// DRBG mechanism (see step 8 of"
// SP 800-90A sec 11.2: "A DRBG mechanism shall be designed to be tested to ensure that the product is correctly
// implemented."
// SP 800-90A sec 11.2: "A testing interface shall be available for this purpose in order to allow the insertion of
// input and the extraction of output for testing."
// SP 800-90A sec 8.1: "A DRBG shall be instantiated prior to the generation of output by the DRBG."
// SP 800-90A sec 8.6: "When a DRBG is used to generate pseudorandom bits, a seed shall be acquired prior to the
// generation of output bits by the DRBG."
// SP 800-90A sec 9.1: "A DRBG shall be instantiated prior to the generation of pseudorandom bits."
// SP 800-90A sec 8.5: "of the DRBG internal state and intermediate values in computations involving these secret
// parts shall not affect any information that leaves the DRBG mechanism boundary, except as specified for"
// SP 800-90A sec 9.3.1: "The max_number_of_bits_per_request is implementation dependent, but shall be less than or
// equal to the value provided in Section 10 for a"
// SP 800-90A sec 9.3.1: "The maximum length of the additional_input (max_additional_input_length) is implementation
// dependent, but shall be less than or equal to the specified maximum length for the selected DRBG mechanism (see
// Section 10)."
// SP 800-90A sec 9.3.1: "If any status other than SUCCESS is returned, a Null string shall be returned as the
// pseudorandom bits. 2. pseudorandom_bits: The pseudorandom bits that were requested or a Null string."
// SP 800-90A sec 10.1: "Table 2 specifies the values that shall be used for the function envelopes6 and DRBG
// algorithm for each approved hash function. 6 Discussed in Section 9."
// SP 800-90A sec 7.4 step 2; SP 800-90A sec 9.3 steps 1, 3, 4 and 5; SP 800-90A sec 9.3.1 steps 2, 5, 1b, 2c, 8d,
// 10d, 11d, 1d, 1c, 2d and 4d; SP 800-90A sec 10.1.2.5 steps 2, 3, 1b, 2b, 3b, 2c, 3c, 4c, 5c, 6c, 7c, 8c and 1c; SP
// 800-90A sec 8.5 step 3.
//
// SP 800-90C sec 5.3: "The RBG shall employ an approved and validated DRBG from [SP_800-90A] whose components are
// capable of providing the targeted security strength for the RBG."
// SP 800-90C sec 2.7 steps 2 and 3; SP 800-90C sec 2.8.1 step 2; SP 800-90C sec 2.8.1.2; SP 800-90C sec 5.3 step 1.
embed_bool idemip_hmac_drbg_generate(uint8_t *work, const uint8_t *more, size_t more_len, uint8_t *out, size_t len)
{
    DrbgWork *const set = DRBG_WORK(work);
    const HmacDrbgInput input = {.more = more, .more_len = more_len};
    if (set->state != HMAC_DRBG_SEEDED || drbg_spent(set) || len == 0u || len > IDEMIP_HMAC_DRBG_REQUEST_MAX ||
        drbg_long(more_len))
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
//
// SP 800-90A sec 8.5: "Each DRBG mechanism boundary or sub-boundary shall contain a health test function to test the
// “health” of other DRBG-mechanism functions within that boundary."
// SP 800-90A sec 11: "Health tests on the DRBG mechanism shall be implemented within a DRBG mechanism boundary or
// sub-boundary in order to determine that the process continues to operate as designed and implemented."
// SP 800-90A sec 11: "Therefore, entropy input used for testing shall not be used for normal operational use."
// SP 800-90A sec 11.2: "All DRBG functions included in an implementation shall be tested, including the health test
// functionality."
// SP 800-90A sec 11.3: "A DRBG implementation shall perform self-tests to obtain assurance that the DRBG continues to
// operate as designed and implemented (health testing)."
// SP 800-90A sec 11.3: "The testing function(s) within a DRBG mechanism boundary (or sub-boundary) shall test each
// DRBG mechanism function within that boundary (or sub-boundary), with the possible exception of the health test
// function itself."
// SP 800-90A sec 11.3: "The results from known-answer-tests (see Section 11.3.1) shall not be output as random bits
// during normal operation."
// SP 800-90A sec 11.3.1: "Known-answer testing shall be conducted as specified below."
// SP 800-90A sec 11.3.1: "With the possible exception of the health test function itself, testing shall be performed
// on all implemented DRBG mechanism functions within a DRBG boundary (if all"
// SP 800-90A sec 11.3.2: "Known-answer tests on the instantiate function shall use a security strength that will be
// available during normal operations."
// SP 800-90A sec 11.3.2: "A representative fixed value and length of the entropy_input, nonce and
// personalization_string (if supported) shall be used; the value of the entropy_input used during testing shall not
// be intentionally"
// SP 800-90A sec 11.3.2: "An implementation should provide a capability to test the instantiate function on demand."
// SP 800-90A sec 11.3.3: "During generate-function testing, a representative fixed value and length for the
// requested_number_of_bits and additional_input (if supported) shall be used."
// SP 800-90A sec 11.3.3: "Bits generated during health testing shall not be output as pseudorandom bits."
// SP 800-90A sec 11.3.3: "An implementation should provide a capability to test the generate function on demand."
// SP 800-90A sec 11.3.4: "Known-answer testing of the reseed function shall use the security_strength in the internal
// state of the (testing) instantiation to be reseeded."
// SP 800-90A sec 11.3.4: "A representative value of the entropy_input and additional_input (if supported) shall be
// used (see Sections 8.3 and 10)."
// SP 800-90A sec 11.3.4: "An implementation should provide a capability to test the reseed function on demand."
// SP 800-90A sec 11.3: "However, errors encountered during health testing shall be handled as discussed in Section
// 11.4.2."
// SP 800-90A sec 11.3: "All data output from the DRBG mechanism boundary (or sub-boundary) shall be inhibited while
// these tests are performed."
// SP 800-90A sec 11.3.1: "In this case, the DRBG mechanism shall enter an error state and output an error indicator
// (see Section 11.4)."
// SP 800-90A sec 11.4.1: "Catastrophic errors (i.e., errors indicated by the CATASTROPHIC_ERROR_FLAG in the
// pseudocode) detected during normal operation shall be treated in the same manner as an error detected during health
// testing (see Section 11.4.2)."
// SP 800-90A sec 11.4.2: "Errors detected during health testing shall be perceived as catastrophic DRBG failures."
// SP 800-90A sec 11.4.2: "When a DRBG fails a health test or a catastrophic error is detected during normal
// operation, the DRBG shall enter an error state and output an error indicator."
// SP 800-90A sec 11.4.2: "The DRBG shall not perform any instantiate, generate or reseed operations while in the
// error state, and pseudorandom bits shall not be output when an error state exists."
// SP 800-90A sec 11.4.2: "When in an error state, user intervention (e.g., power cycling of the DRBG) shall be
// required to exit the error state, and the DRBG shall be re- instantiated"
// SP 800-90A sec 7.4 step 5.
//
// SP 800-90C sec 8.1.2.2: "When such failures are detected that affect the RBG, the RBG operation shall be
// terminated."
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
    drbg_instantiate(set, &first);
    (void)idemip_hmac_drbg_reseed(work, &second);
    (void)idemip_hmac_drbg_generate(work, DRBG_KAT_FIRST_ADDITIONAL, sizeof DRBG_KAT_FIRST_ADDITIONAL, set->seed,
                                    DRBG_KAT_FIRST);
    (void)idemip_hmac_drbg_generate(work, DRBG_KAT_SECOND_ADDITIONAL, sizeof DRBG_KAT_SECOND_ADDITIONAL, set->seed,
                                    sizeof DRBG_KAT_RETURNED);
    const embed_bool good = idemip_same(set->seed, DRBG_KAT_RETURNED, sizeof DRBG_KAT_RETURNED);
    drbg_clear(work, good ? HMAC_DRBG_EMPTY : HMAC_DRBG_ERROR);
    return good;
}

// SP 800-90C sec 8.1.1: "a request for health testing shall be issued to the RBG components (e.g., the DRBG and any
// entropy source)".
//
// SP 800-90C sec 8: "Health testing shall be performed on all RBGs that claim compliance with this recommendation
// (see Sec. 8.1)."
// SP 800-90C sec 8.1: "An RBG shall support the health tests specified in [SP_800-90A] and [SP_800-90B] as well as
// perform health"
embed_bool idemip_hmac_drbg_health_test(uint8_t *work, uint8_t *source)
{
    return (embed_bool)(idemip_hmac_drbg_self_test(work) && entropy_source.test(source));
}

// SP 800-90A sec 11.3.3: "known-answer tests should be performed at reasonable intervals". A generator that had its
// number of seeds tests itself again and starts with a first seed.
//
// SP 800-90C sec 5.2: a generator with no seed tests itself and takes its first seed. SP 800-90C sec 5.3 item 6: a
// generator with enough requests or enough output takes a new one.
//
// SP 800-90A sec 7: "A DRBG shall implement an approved DRBG mechanism from SP 800-90A and at least one approved
// randomness"
// SP 800-90A sec 7.1: "At a minimum, the randomness source shall provide input that supports the security strength
// requested by the DRBG mechanism."
// SP 800-90A sec 8.2: "A DRBG is instantiated using a seed and may be reseeded; when reseeded, the seed shall be
// different than the seed used for instantiation."
// SP 800-90A sec 8.6: "The seed and its use by a DRBG mechanism shall be generated and handled as specified in the
// following subsections."
// SP 800-90A sec 8.6.3: "The entropy input shall have entropy that is equal to or greater than the security strength
// of the instantiation."
// SP 800-90A sec 8.6.7: "The nonce shall be either: a."
// SP 800-90A sec 8.6.7: "Each nonce shall be unique to the cryptographic module in which instantiation is performed,
// but need not be secret."
// SP 800-90A sec 8.6.7: "A nonce shall be generated within a cryptographic module boundary."
// SP 800-90A sec 8.6.9: "The seed that is used to initialize one instantiation of a DRBG shall not be intentionally
// used to reseed the same instantiation or used as the seed for another DRBG instantiation."
// SP 800-90A sec 8.6.9: "In addition, a DRBG instantiation shall not reseed itself."
// SP 800-90A sec 8.8: "being reseeded (i.e., an amount that is at least equal to the security strength) must be
// provided to the DRBG in a way that ensures that knowledge of the"
// SP 800-90A sec 9: "The entropy input and nonce shall be provided as discussed in Sections 8.6.5 and 8.6.7 and in
// [SP 800-90C]."
// SP 800-90A sec 9.1: "Required information not provided by the consuming application during instantiation (This
// information shall not be provided by the consuming application as an input parameter during the instantiate"
// SP 800-90A sec 9.2: "Required information not provided by the consuming application during reseeding (This
// information shall not be provided by the consuming application as an input parameter during the reseed"
// SP 800-90A sec 9.2: "This input shall not be provided by the DRBG instantiation being reseeded."
// SP 800-90A sec 7.1: "The entropy input and the seed shall be kept secret."
// SP 800-90A sec 8.6.6: "The entropy input and the resulting seed shall be handled in a manner that is consistent
// with the security required for the data protected by the consuming application."
// SP 800-90A sec 8.6.6: "to generate keys, then the entropy inputs and seeds used to generate the keys shall (at a
// minimum) be protected at the same security strength as the keys."
// SP 800-90A sec 8.6.6: "For this reason, the entropy input shall be treated as a critical security parameter (CSP)
// during cryptographic module validation."
// SP 800-90A sec 8.6.10: "The seed used by a DRBG and the entropy input used to create that seed shall not
// intentionally be used for other purposes (e.g., domain parameter or prime number generation)."
// SP 800-90A sec 8.6.5; SP 800-90A sec 8.6.7 step 1; SP 800-90A sec 9.1 steps 3, 4, 6e, 8e and 7e; SP 800-90A sec 9.2
// steps 2, 4d and 5d; SP 800-90A sec 9.3 step 2; SP 800-90A sec 9.3.1 steps 7d and 9d; SP 800-90A sec 9.3.2.
//
// SP 800-90C sec 2.4.2: "If the seed material is provided by an entropy source, it must contain at least s bits of
// min-entropy."
// SP 800-90C sec 3.1: "The output produced from multiple entropy-source calls to a single validated entropy source or
// by calls to multiple independent, validated entropy sources shall be concatenated into a single bitstring."
// SP 800-90C sec 5.2.1: "For CTR_DRBG with a derivation function, Hash_DRBG, or HMAC_DRBG used as the DRBG, the
// entropy sources shall provide 3s/2 bits of entropy to establish the security strength."
// SP 800-90C sec 5.2.3: "The DRBG shall then be reseeded or re- instantiated before the next execution of a
// DRBG_Generate function."
// SP 800-90C sec 5.2.3: "The Get_randomness_source_input call in SP 800-90A shall be replaced with the following: 1."
// SP 800-90C sec 5.3: "One or more validated entropy sources shall be used to instantiate and reseed the DRBG."
// SP 800-90C sec 5.3: "The DRBG shall be instantiated before first use (i.e., before providing output for use by a
// consuming application)."
// SP 800-90C sec 5.3: "If a reseed capability is implemented, the DRBG shall be reseeded using any healthy validated
// entropy source(s) used for instantiation."
// SP 800-90C sec 5.3: "derivation function, Hash_DRBG, or HMAC_DRBG, a bitstring with at least 3s/2 bits of entropy
// shall be obtained from the entropy sources to instantiate the DRBG at a security strength"
// SP 800-90C sec 5.3: "When reseeding is performed, a bitstring with at least s bits of entropy shall be obtained
// from the entropy source(s)."
// SP 800-90C sec 5.3: "A specific entropy-source output (or portion thereof) shall not be reused (e.g., it is
// destroyed after use)."
// SP 800-90C sec 3.1: "1) If a physical entropy source reports a failure, the error shall be reported to the
// consuming application as soon as possible."
// SP 800-90C sec 3.1: "The failed entropy source shall not be accessed to obtain entropy until the condition that
// caused the failure has been corrected and operational tests have been successfully passed."
// SP 800-90C sec 3.1: "1) A failure from any entropy source shall be reported to the consuming application."
// SP 800-90C sec 3.1: "This failed entropy source shall not be accessed to obtain entropy until the condition that
// caused the failure has"
// SP 800-90C sec 5.3: "When a validated entropy source reports a failure, the failure shall be handled as discussed
// in item 10 of Sec. 2.6."
// SP 800-90C sec 8.1.2.1: "If all entropy sources credited with providing entropy report failures, the RBG operation
// shall be terminated (e.g., stopped) until an entropy source is repaired and successfully tested for correct
// operation."
// SP 800-90C sec 2.8.1.4; SP 800-90C sec 2.8.2; SP 800-90C sec 3.1 step 3; SP 800-90C sec 5.2.3 step 2b; SP 800-90C
// sec 5.3 steps 3, 4, 5, 8, 11 and 12.
static embed_bool drbg_seed(uint8_t *work, uint8_t *source, embed_bool asked)
{
    DrbgWork *const set = DRBG_WORK(work);
    const embed_bool first =
        (embed_bool)(set->state != HMAC_DRBG_SEEDED || set->seeds >= IDEMIP_HMAC_DRBG_TEST_INTERVAL);
    if (!asked && set->state == HMAC_DRBG_SEEDED && !drbg_spent(set))
    {
        return EMBED_TRUE;
    }
    const size_t entropy_len = IDEMIP_ENTROPY_SAMPLES(DRBG_ENTROPY_BITS);
    const size_t nonce_len = first ? IDEMIP_ENTROPY_SAMPLES(DRBG_NONCE_BITS) : 0u;
    // A source that failed gives nothing until the test on demand of the application passes.
    if (entropy_source.state(source) == ENTROPY_FAILED || (first && !idemip_hmac_drbg_health_test(work, source)) ||
        !entropy_source.get(source, set->seed, DRBG_ENTROPY_BITS) ||
        (first && !entropy_source.get(source, set->seed + entropy_len, DRBG_NONCE_BITS)))
    {
        mmgr_buf_zero(set->seed, IDEMIP_HMAC_DRBG_SEED_BYTES);
        return EMBED_FALSE;
    }
    const HmacDrbgInput input = {.entropy = set->seed,
                                 .entropy_len = entropy_len,
                                 .nonce = set->seed + entropy_len,
                                 .nonce_len = nonce_len,
                                 .more = first ? set->personal : NULL,
                                 .more_len = first ? set->personal_len : 0u};
    const embed_bool good = first ? idemip_hmac_drbg_instantiate(work, &input) : idemip_hmac_drbg_reseed(work, &input);
    mmgr_buf_zero(set->seed, IDEMIP_HMAC_DRBG_SEED_BYTES);
    return good;
}

// SP 800-90A sec 11.1: "A set of documentation shall be developed that will provide assurance to users and validators
// that the DRBG mechanisms in this Recommendation have been implemented properly."
// SP 800-90A sec 11.1: "This documentation shall consist of the following as a minimum"
// SP 800-90A sec 11.3.1: "Documentation shall be provided that addresses the continued integrity of the health tests
// (see Section 11.1)."
//
// SP 800-90C sec 5.2.2: "The request shall result in the execution of a DRBG_Generate function by the DRBG"
// SP 800-90C sec 5.2.2: "The DRBG_Generate function returns the status of the process, which shall also be returned
// to the application in response to the DRBG_Generate_request."
// SP 800-90C sec 8.2: "Documentation shall be developed that will provide assurance to testers that an RBG that
// claims compliance with this recommendation has been implemented correctly."
// SP 800-90C sec 8.2: "This documentation shall include the following as a minimum"
// SP 800-90C sec 5.1 step 1.
embed_bool idemip_hmac_drbg_draw(uint8_t *work, uint8_t *source, uint8_t *out, size_t len)
{
    if (len == 0u || len > IDEMIP_HMAC_DRBG_REQUEST_MAX || !drbg_seed(work, source, EMBED_FALSE))
    {
        return EMBED_FALSE;
    }
    return idemip_hmac_drbg_generate(work, NULL, 0u, out, len);
}

// SP 800-90C sec 5.2.3: "If the DRBG receives a DRBG_Reseed_request", it takes a new seed.
//
// SP 800-90C sec 5.2.3: "The DRBG_Reseed function returns the status of the reseed process, which shall be returned
// to the application if requested using a DRBG_Reseed_request."
// SP 800-90C sec 5.2.3 step 1.
embed_bool idemip_hmac_drbg_renew(uint8_t *work, uint8_t *source)
{
    return drbg_seed(work, source, EMBED_TRUE);
}

// SP 800-90A sec 11.4: "The error handling routines should indicate the type of error."
HmacDrbgState idemip_hmac_drbg_state(const uint8_t *work)
{
    // Explicit cast gives the word its enumeration. Each write of it is an HmacDrbgState.
    return (HmacDrbgState)((const DrbgWork *)(const void *)work)->state;
}

// SP 800-90A sec 8.5: "In addition, a boundary or sub-boundary that contains an instantiate function shall contain an
// uninstantiate function in order to terminate an instantiation."
// SP 800-90A sec 9.4: "The following or an equivalent process shall be used to remove (i.e., uninstantiate) a DRBG
// instantiation: Uninstantiate_function (state_handle): 1. state_handle: A pointer or index that indicates the
// internal state to be “released”."
// SP 800-90A sec 11.2: "Note that when the uninstantiate function is tested, testing shall demonstrate that the
// internal state has been zeroized."
// SP 800-90A sec 7.4 step 4; SP 800-90A sec 9.4 steps 2, 1d and 2e.
void idemip_hmac_drbg_wipe(uint8_t *work)
{
    DrbgWork *const set = DRBG_WORK(work);
    drbg_clear(work, (set->state == HMAC_DRBG_ERROR) ? HMAC_DRBG_ERROR : HMAC_DRBG_UNTESTED);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_HMAC_DRBG
