// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// HMAC_DRBG of SP 800-90A sec 10.1.2 with SHA-512, and the draws of SP 800-90C sec 5. The values are from a second
// program, which gives the vector of the CAVP in the self test too.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/crypto/random/hmac_drbg.h"
#include "src/sha256.h"

#include <unity.h>

void setUp(void)
{
    // Nothing to arrange: every case builds the state it needs.
}
void tearDown(void)
{
    // Nothing to release: this suite holds no allocation, only file-scope storage.
}

// The working set, on eight octets so its words are aligned.
static uint64_t g_words[(IDEMIP_HMAC_DRBG_WORK_BYTES + 7u) / 8u];
#define WORK ((uint8_t *)(void *)g_words)

// The noise of this suite: an xorshift generator, a source that repeats one value, one that has too many zeros, and one
// that gives nothing.
enum
{
    NOISE_GOOD,
    NOISE_STUCK,
    NOISE_ZEROS,
    NOISE_NONE,
};
static uint32_t g_noise_kind;
static uint32_t g_noise_word;
static uint32_t g_noise_count;
static uint32_t g_noise_end; // the samples that the source has

static void noise_set(uint32_t kind)
{
    g_noise_kind = kind;
    g_noise_word = 0x9E3779B9u;
    g_noise_count = 0u;
    g_noise_end = UINT32_MAX;
}

static embed_bool noise(uint8_t *samples, size_t count)
{
    for (size_t at = 0u; at < count; at++)
    {
        g_noise_word ^= g_noise_word << 13;
        g_noise_word ^= g_noise_word >> 17;
        g_noise_word ^= g_noise_word << 5;
        samples[at] = (uint8_t)(g_noise_word >> 24);
        if (g_noise_kind == NOISE_STUCK)
        {
            samples[at] = 0x5Au;
        }
        else if (g_noise_kind == NOISE_ZEROS && (g_noise_count % 4u) != 3u)
        {
            samples[at] = 0u;
        }
        g_noise_count++;
    }
    return (embed_bool)(g_noise_kind != NOISE_NONE && g_noise_count <= g_noise_end);
}

static uint64_t g_source_words[(IDEMIP_ENTROPY_SOURCE_WORK_BYTES + 7u) / 8u];
#define SOURCE ((uint8_t *)(void *)g_source_words)
// The samples of a first seed: an entropy input of 256 bits and a nonce of 128 bits.
#define FIRST_SAMPLES (IDEMIP_ENTROPY_SAMPLES(256u) + IDEMIP_ENTROPY_SAMPLES(128u))
static uint64_t g_hash_words[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
#define HASH ((uint8_t *)(void *)g_hash_words)
static uint8_t g_out[IDEMIP_HMAC_DRBG_REQUEST_MAX + 1u];

static void fill(uint8_t *out, size_t len, uint32_t step, uint32_t start)
{
    for (size_t at = 0u; at < len; at++)
    {
        out[at] = (uint8_t)((at * step) + start);
    }
}

// A generator with no seed, over noise of one kind.
static void draw_begin(uint32_t kind)
{
    noise_set(kind);
    entropy_source.begin(SOURCE, noise);
    hmac_drbg.begin(WORK, NULL, 0u);
}

// A generator with a seed of fixed octets.
static HmacDrbgInput seed_fixed(void)
{
    static uint8_t octets[48];
    const HmacDrbgInput input = {.entropy = octets, .entropy_len = 32u, .nonce = octets + 32, .nonce_len = 16u};
    fill(octets, sizeof octets, 1u, 1u);
    hmac_drbg.begin(WORK, NULL, 0u);
    TEST_ASSERT_TRUE(hmac_drbg.instantiate(WORK, &input));
    return input;
}

static const uint8_t SWEEP[32] = {
    0x0b, 0xfa, 0x32, 0xe7, 0x33, 0xac, 0x80, 0x23, 0xde, 0xd5, 0x03, 0xa6, 0x55, 0x90, 0x97, 0x21,
    0x34, 0x7a, 0x8f, 0xf9, 0x84, 0x65, 0xc2, 0xee, 0x41, 0xb6, 0xa2, 0xf5, 0x2d, 0x4b, 0xae, 0xde,
};
#if IDEMIP_NOISE_MIN_ENTROPY == 8u
static const uint8_t DRAWS[32] = {
    0x11, 0x0a, 0x3b, 0x6f, 0x86, 0x6d, 0x89, 0x23, 0x31, 0x1c, 0xd4, 0xf2, 0xa2, 0x3b, 0x41, 0x0d,
    0x30, 0x68, 0x90, 0xc1, 0x2a, 0xe2, 0xb7, 0x84, 0x6c, 0xfd, 0x39, 0x13, 0x06, 0x31, 0x54, 0xaa,
};
#elif IDEMIP_NOISE_MIN_ENTROPY == 64u
static const uint8_t DRAWS[32] = {
    0x02, 0xa1, 0x67, 0x78, 0x1e, 0xe4, 0xd8, 0x1d, 0xf5, 0x83, 0x35, 0x33, 0xa4, 0xc2, 0x4f, 0xed,
    0x16, 0xe2, 0x99, 0xf4, 0xe2, 0xcf, 0xf6, 0xd3, 0xbf, 0xff, 0x76, 0x78, 0x47, 0xa0, 0x63, 0xda,
};
#endif

// SP 800-90A sec 10.1.2.2 to sec 10.1.2.5, with inputs of many lengths, with and without the additional input.
//
// SP 800-90A sec 9.1: "The following or an equivalent process shall be used to instantiate a DRBG."
// SP 800-90A sec 10.1.2.3: "The following process or its equivalent shall be used as the instantiate algorithm for
// this DRBG mechanism (see step 9 of"
// SP 800-90A sec 10.1.2: "The same hash function shall be used throughout an HMAC_DRBG instantiation."
// SP 800-90A sec 10.1.2.2: "Figure 10: HMAC_DRBG_Update Function The following or an equivalent process shall be used
// as the HMAC_DRBG_Update function."
// SP 800-90A sec 8.6.8: "The reseeding of the DRBG shall be performed in accordance with the specification for a
// given DRBG mechanism."
// SP 800-90A sec 9.2: "The following or an equivalent process shall be used to reseed the DRBG instantiation."
// SP 800-90A sec 10.1.2.4: "The following process or its equivalent shall be used as the reseed algorithm for this
// DRBG mechanism (see step 6 of"
// SP 800-90A sec 9: "A function need not be implemented using such envelopes, but the function shall have equivalent
// functionality."
// SP 800-90A sec 9.3.1: "The following or an equivalent process shall be used to generate pseudorandom bits."
// SP 800-90A sec 10.1.2.5: "The following process or its equivalent shall be used as the generate algorithm for this
// DRBG mechanism (see step 8 of"
// SP 800-90A sec 11.2: "A DRBG mechanism shall be designed to be tested to ensure that the product is correctly
// implemented."
// SP 800-90A sec 11.2: "A testing interface shall be available for this purpose in order to allow the insertion of
// input and the extraction of output for testing."
// SP 800-90A sec 9.1 steps 5, 9e, 11e and 12e; SP 800-90A sec 7.4 steps 1, 3 and 2; SP 800-90A sec 10.1.2.3 steps 1,
// 2, 3, 4, 1b, 1c, 2c, 3c, 4c, 5c and 6c; SP 800-90A sec 10.1 step 2; SP 800-90A sec 10.1.2.2 steps 1, 2, 3, 1b, 2b,
// 1c, 2c, 3c, 4c, 5c and 6c; SP 800-90A sec 7.3; SP 800-90A sec 8.3 step 1; SP 800-90A sec 10.1.2.1 step 1; SP
// 800-90A sec 8.6.2; SP 800-90A sec 9.2 steps 1, 3, 2b, 3d and 6d; SP 800-90A sec 10.1.2.4 steps 1, 2, 3, 1b, 1c, 2c,
// 3c and 4c; SP 800-90A sec 9.3 steps 1, 3, 4 and 5; SP 800-90A sec 9.3.1 steps 2, 5, 1b, 2c, 8d, 10d and 11d; SP
// 800-90A sec 10.1.2.5 steps 2, 3, 1b, 2b, 3b, 2c, 3c, 4c, 5c, 6c, 7c and 8c.
//
// SP 800-90C sec 5.3: "The RBG shall employ an approved and validated DRBG from [SP_800-90A] whose components are
// capable of providing the targeted security strength for the RBG."
// SP 800-90C sec 2.8.1 steps 1 and 2; SP 800-90C sec 2.8.1.1; SP 800-90C sec 2.8.1.3; SP 800-90C sec 2.7 steps 2 and
// 3; SP 800-90C sec 2.8.1.2; SP 800-90C sec 5.3 step 1.
void test_each_length_gives_the_values_of_the_second_program(void)
{
    sha256.begin(HASH);
    for (uint32_t len = 1u; len < 200u; len++)
    {
        uint8_t entropy[72];
        uint8_t nonce[24];
        uint8_t more[70];
        HmacDrbgInput input = {.entropy = entropy, .entropy_len = 32u + (len % 40u)};
        input.nonce = nonce;
        input.nonce_len = 16u + (len % 9u);
        input.more = more;
        input.more_len = len % 70u;
        fill(entropy, input.entropy_len, 7u, len);
        fill(nonce, input.nonce_len, 5u, len);
        fill(more, input.more_len, 3u, len);
        hmac_drbg.begin(WORK, NULL, 0u);
        TEST_ASSERT_TRUE(hmac_drbg.instantiate(WORK, &input));
        TEST_ASSERT_TRUE(hmac_drbg.generate(WORK, more, input.more_len, g_out, len));
        sha256.take(HASH, g_out, len);
        input.entropy_len = 32u + (len % 5u);
        input.nonce_len = 0u;
        fill(entropy, input.entropy_len, 9u, len);
        TEST_ASSERT_TRUE(hmac_drbg.reseed(WORK, &input));
        g_out[len] = 0xEEu;
        TEST_ASSERT_TRUE(hmac_drbg.generate(WORK, NULL, 0u, g_out, len));
        TEST_ASSERT_EQUAL_HEX8(0xEEu, g_out[len]);
        sha256.take(HASH, g_out, len);
    }
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SWEEP, sha256.finish(HASH), sizeof SWEEP);
}

// SP 800-90C sec 5.2 and sec 5.3 item 6: the first seed has 384 bits, and one of 256 bits comes behind 2^17 bits of
// output.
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
// SP 800-90A sec 11.1: "A set of documentation shall be developed that will provide assurance to users and validators
// that the DRBG mechanisms in this Recommendation have been implemented properly."
// SP 800-90A sec 11.1: "This documentation shall consist of the following as a minimum"
// SP 800-90A sec 11.3.1: "Documentation shall be provided that addresses the continued integrity of the health tests
// (see Section 11.1)."
// SP 800-90A sec 8.6.5; SP 800-90A sec 8.6.7 step 1; SP 800-90A sec 9.1 steps 3, 4, 6e and 8e; SP 800-90A sec 9.2
// steps 2 and 4d; SP 800-90A sec 9.3 step 2; SP 800-90A sec 9.3.1 steps 7d and 9d; SP 800-90A sec 9.3.2.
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
// SP 800-90C sec 5.2.2: "The request shall result in the execution of a DRBG_Generate function by the DRBG"
// SP 800-90C sec 5.2.2: "The DRBG_Generate function returns the status of the process, which shall also be returned
// to the application in response to the DRBG_Generate_request."
// SP 800-90C sec 8.2: "Documentation shall be developed that will provide assurance to testers that an RBG that
// claims compliance with this recommendation has been implemented correctly."
// SP 800-90C sec 8.2: "This documentation shall include the following as a minimum"
// SP 800-90C sec 2.8.1.4; SP 800-90C sec 2.8.2; SP 800-90C sec 3.1 step 3; SP 800-90C sec 5.2.3 step 2b; SP 800-90C
// sec 5.3 steps 3, 4, 5 and 8; SP 800-90C sec 5.1 step 1.
void test_the_draws_take_their_seeds(void)
{
    static const uint32_t lengths[6] = {64u, 16319u, 1u, 1u, 65536u, 100u};
    draw_begin(NOISE_GOOD);
    sha256.begin(HASH);
    for (uint32_t row = 0u; row < 6u; row++)
    {
        TEST_ASSERT_TRUE(hmac_drbg.draw(WORK, SOURCE, g_out, lengths[row]));
        sha256.take(HASH, g_out, lengths[row]);
        const uint32_t more = (row < 3u) ? 0u : ((row < 5u) ? 1u : 2u);
        TEST_ASSERT_EQUAL_UINT32(1024u + FIRST_SAMPLES + (more * IDEMIP_ENTROPY_SAMPLES(256u)), g_noise_count);
    }
#if IDEMIP_NOISE_MIN_ENTROPY == 8u || IDEMIP_NOISE_MIN_ENTROPY == 64u
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DRAWS, sha256.finish(HASH), sizeof DRAWS);
#endif
}

// SP 800-90A sec 10.1.2.5 step 1: a generator with too many requests needs a new seed. The draw takes it, and the
// generate entry has a refusal.
//
// SP 800-90A sec 8.1: "A DRBG shall be instantiated prior to the generation of output by the DRBG."
// SP 800-90A sec 8.6: "When a DRBG is used to generate pseudorandom bits, a seed shall be acquired prior to the
// generation of output bits by the DRBG."
// SP 800-90A sec 9.1: "A DRBG shall be instantiated prior to the generation of pseudorandom bits."
// SP 800-90A sec 9.3.1 step 1d; SP 800-90A sec 10.1.2.5 step 1c.
void test_the_number_of_requests_from_one_seed(void)
{
    draw_begin(NOISE_GOOD);
    TEST_ASSERT_FALSE(hmac_drbg.generate(WORK, NULL, 0u, g_out, 1u));
    for (uint64_t request = 0u; request < IDEMIP_HMAC_DRBG_RESEED_INTERVAL; request++)
    {
        TEST_ASSERT_TRUE(hmac_drbg.draw(WORK, SOURCE, g_out, 1u));
    }
    const uint32_t before = g_noise_count;
    TEST_ASSERT_FALSE(hmac_drbg.generate(WORK, NULL, 0u, g_out, 1u));
    TEST_ASSERT_TRUE(hmac_drbg.draw(WORK, SOURCE, g_out, 1u));
    TEST_ASSERT_EQUAL_UINT32(before + IDEMIP_ENTROPY_SAMPLES(256u), g_noise_count);
    TEST_ASSERT_TRUE(hmac_drbg.generate(WORK, NULL, 0u, g_out, 1u));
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
void test_one_seed_has_a_limit_of_output(void)
{
    HmacDrbgInput input = seed_fixed();
    input.nonce_len = 0u;
    TEST_ASSERT_TRUE(hmac_drbg.generate(WORK, NULL, 0u, g_out, 16383u));
    TEST_ASSERT_TRUE(hmac_drbg.generate(WORK, NULL, 0u, g_out, 1u));
    g_out[0] = 9u;
    TEST_ASSERT_FALSE(hmac_drbg.generate(WORK, NULL, 0u, g_out, 1u));
    TEST_ASSERT_EQUAL_HEX8(9u, g_out[0]);
    TEST_ASSERT_TRUE(hmac_drbg.reseed(WORK, &input));
    TEST_ASSERT_TRUE(hmac_drbg.generate(WORK, NULL, 0u, g_out, 1u));
}

// The seed and the state of the HMAC are zeros after a draw. They are the last octets of the working set.
//
// SP 800-90C sec 5.3: "A specific entropy-source output (or portion thereof) shall not be reused (e.g., it is
// destroyed after use)."
// SP 800-90C sec 2.7 step 1; SP 800-90C sec 5.3 step 11.
//
// SP 800-90A sec 7.1: "The entropy input and the seed shall be kept secret."
// SP 800-90A sec 8.6.6: "The entropy input and the resulting seed shall be handled in a manner that is consistent
// with the security required for the data protected by the consuming application."
// SP 800-90A sec 8.6.6: "to generate keys, then the entropy inputs and seeds used to generate the keys shall (at a
// minimum) be protected at the same security strength as the keys."
// SP 800-90A sec 8.6.6: "For this reason, the entropy input shall be treated as a critical security parameter (CSP)
// during cryptographic module validation."
// SP 800-90A sec 8.6.10: "The seed used by a DRBG and the entropy input used to create that seed shall not
// intentionally be used for other purposes (e.g., domain parameter or prime number generation)."
void test_no_octet_of_a_seed_stays(void)
{
    const size_t secret = IDEMIP_HMAC_DRBG_SEED_BYTES + IDEMIP_SHA512_WORK_BYTES;
    draw_begin(NOISE_GOOD);
    for (uint32_t turn = 0u; turn < 2u; turn++)
    {
        TEST_ASSERT_TRUE(hmac_drbg.draw(WORK, SOURCE, g_out, 16384u));
        TEST_ASSERT_EACH_EQUAL_HEX8(0u, WORK + IDEMIP_HMAC_DRBG_WORK_BYTES - secret, secret);
    }
    // A noise source that ends between the entropy input and the nonce leaves no octet too.
    draw_begin(NOISE_GOOD);
    g_noise_end = 1024u + IDEMIP_ENTROPY_SAMPLES(256u);
    TEST_ASSERT_FALSE(hmac_drbg.draw(WORK, SOURCE, g_out, 1u));
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, WORK + IDEMIP_HMAC_DRBG_WORK_BYTES - secret, secret);
    TEST_ASSERT_EQUAL(HMAC_DRBG_EMPTY, hmac_drbg.state(WORK));
}

// SP 800-90C sec 5.2.3: "If the DRBG receives a DRBG_Reseed_request", it takes a new seed.
//
// SP 800-90C sec 5.2.3: "The DRBG_Reseed function returns the status of the reseed process, which shall be returned
// to the application if requested using a DRBG_Reseed_request."
// SP 800-90C sec 5.2.3 step 1.
void test_a_new_seed_on_request(void)
{
    draw_begin(NOISE_GOOD);
    TEST_ASSERT_TRUE(hmac_drbg.renew(WORK, SOURCE));
    TEST_ASSERT_EQUAL_UINT32(1024u + FIRST_SAMPLES, g_noise_count);
    TEST_ASSERT_TRUE(hmac_drbg.renew(WORK, SOURCE));
    TEST_ASSERT_EQUAL_UINT32(1024u + FIRST_SAMPLES + IDEMIP_ENTROPY_SAMPLES(256u), g_noise_count);
    g_noise_kind = NOISE_NONE;
    TEST_ASSERT_FALSE(hmac_drbg.renew(WORK, SOURCE));
    TEST_ASSERT_TRUE(hmac_drbg.draw(WORK, SOURCE, g_out, 1u));
}

// SP 800-90C sec 8.1.1: "a request for health testing shall be issued to the RBG components (e.g., the DRBG and any
// entropy source)". A source that failed gives no seed until the test on demand passes.
//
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
// SP 800-90C sec 8: "Health testing shall be performed on all RBGs that claim compliance with this recommendation
// (see Sec. 8.1)."
// SP 800-90C sec 8.1: "An RBG shall support the health tests specified in [SP_800-90A] and [SP_800-90B] as well as
// perform health"
// SP 800-90C sec 5.3 step 12.
void test_the_health_test_reaches_the_source(void)
{
    draw_begin(NOISE_GOOD);
    TEST_ASSERT_TRUE(hmac_drbg.draw(WORK, SOURCE, g_out, 1u));
    uint32_t before = g_noise_count;
    TEST_ASSERT_TRUE(hmac_drbg.health_test(WORK, SOURCE));
    TEST_ASSERT_EQUAL_UINT32(before + 1024u, g_noise_count);
    TEST_ASSERT_EQUAL(HMAC_DRBG_EMPTY, hmac_drbg.state(WORK));
    g_noise_kind = NOISE_STUCK;
    TEST_ASSERT_FALSE(hmac_drbg.health_test(WORK, SOURCE));
    TEST_ASSERT_EQUAL(ENTROPY_FAILED, entropy_source.state(SOURCE));
    g_noise_kind = NOISE_GOOD;
    before = g_noise_count;
    TEST_ASSERT_FALSE(hmac_drbg.draw(WORK, SOURCE, g_out, 1u));
    TEST_ASSERT_EQUAL_UINT32(before, g_noise_count);
    TEST_ASSERT_TRUE(hmac_drbg.health_test(WORK, SOURCE));
    TEST_ASSERT_TRUE(hmac_drbg.draw(WORK, SOURCE, g_out, 1u));
}

// SP 800-90A sec 8.7.1: the draws use the personalization string of the begin entry. The same noise gives other output
// with it, and the output is the one of an instantiate with the string.
//
// SP 800-90A sec 7.2: "A personalization string should be used during DRBG instantiation; when used, the
// personalization string is combined with the entropy input bits and possibly a nonce to create the initial DRBG
// seed."
// SP 800-90A sec 8.6.1: "A personalization string should also be used; requirements for the personalization string
// are discussed in Section 8.7.1."
// SP 800-90A sec 7.2.
//
// SP 800-90C sec 2.4.1: "An implementation should allow the use of a personalization string."
// SP 800-90C sec 2.4.1.
void test_a_draw_uses_the_personalization_string(void)
{
    static const uint8_t name[5] = {1u, 2u, 3u, 4u, 5u};
    uint8_t plain[32];
    uint8_t personal[32];
    uint8_t seed[FIRST_SAMPLES];
    draw_begin(NOISE_GOOD);
    TEST_ASSERT_TRUE(hmac_drbg.draw(WORK, SOURCE, plain, sizeof plain));
    draw_begin(NOISE_GOOD);
    hmac_drbg.begin(WORK, name, sizeof name);
    TEST_ASSERT_TRUE(hmac_drbg.draw(WORK, SOURCE, personal, sizeof personal));
    TEST_ASSERT_TRUE(EMBED_CALL(memor.cmp, MemoriaCfg, .src = plain, .other = personal, .bytes = sizeof plain) != 0);
    draw_begin(NOISE_GOOD);
    TEST_ASSERT_TRUE(entropy_source.get(SOURCE, seed, 256u));
    TEST_ASSERT_TRUE(entropy_source.get(SOURCE, seed + IDEMIP_ENTROPY_SAMPLES(256u), 128u));
    const HmacDrbgInput input = {.entropy = seed,
                                 .entropy_len = sizeof seed - 16u,
                                 .nonce = seed + sizeof seed - 16,
                                 .nonce_len = 16u,
                                 .more = name,
                                 .more_len = sizeof name};
    TEST_ASSERT_TRUE(hmac_drbg.instantiate(WORK, &input));
    TEST_ASSERT_TRUE(hmac_drbg.generate(WORK, NULL, 0u, plain, sizeof plain));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(plain, personal, sizeof plain);
}

// SP 800-90A sec 11.3.3: "known-answer tests should be performed at reasonable intervals". The seed behind the test is
// a first one, with 384 bits.
void test_the_known_answer_test_comes_again(void)
{
    draw_begin(NOISE_GOOD);
    for (uint32_t seed = 0u; seed < IDEMIP_HMAC_DRBG_TEST_INTERVAL; seed++)
    {
        TEST_ASSERT_TRUE(hmac_drbg.draw(WORK, SOURCE, g_out, 16384u));
    }
    const uint32_t before = g_noise_count;
    TEST_ASSERT_TRUE(hmac_drbg.draw(WORK, SOURCE, g_out, 16384u));
    TEST_ASSERT_EQUAL_UINT32(before + 1024u + FIRST_SAMPLES, g_noise_count);
    TEST_ASSERT_TRUE(hmac_drbg.draw(WORK, SOURCE, g_out, 1u));
    TEST_ASSERT_EQUAL_UINT32(before + 1024u + FIRST_SAMPLES + IDEMIP_ENTROPY_SAMPLES(256u), g_noise_count);
}

// A source that gives nothing stops the draw, for a first seed and for a new one. The generator stays as it was.
//
// SP 800-90A sec 9.1 step 7e; SP 800-90A sec 9.2 step 5d.
void test_a_draw_with_no_entropy(void)
{
    draw_begin(NOISE_NONE);
    g_out[0] = 9u;
    TEST_ASSERT_FALSE(hmac_drbg.draw(WORK, SOURCE, g_out, 1u));
    TEST_ASSERT_EQUAL(HMAC_DRBG_EMPTY, hmac_drbg.state(WORK));
    g_noise_kind = NOISE_GOOD;
    TEST_ASSERT_TRUE(hmac_drbg.draw(WORK, SOURCE, g_out, 16384u));
    g_noise_kind = NOISE_NONE;
    g_out[0] = 9u;
    TEST_ASSERT_FALSE(hmac_drbg.draw(WORK, SOURCE, g_out, 1u));
    TEST_ASSERT_EQUAL_HEX8(9u, g_out[0]);
    TEST_ASSERT_EQUAL(HMAC_DRBG_SEEDED, hmac_drbg.state(WORK));
    g_noise_kind = NOISE_GOOD;
    TEST_ASSERT_TRUE(hmac_drbg.draw(WORK, SOURCE, g_out, 1u));
}

// SP 800-90A sec 10.1 Table 2 and sec 8.6.7: the lengths of the inputs and of a request.
//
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
// SP 800-90A sec 9.2: "The maximum length of the additional_input (max_additional_input_length) is implementation
// dependent, but shall be less than or equal to the maximum value specified for the given DRBG mechanism (see Section
// 10)."
// SP 800-90A sec 9.2: "The maximum length of the entropy_input is implementation dependent, but shall be less than or
// equal to the specified maximum length for the selected DRBG mechanism (see Section 10)."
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
// SP 800-90A sec 9.1 steps 1, 3b, 1c, 2c, 3e and 1d; SP 800-90A sec 9.2 steps 1b, 1c and 1d; SP 800-90A sec 8.5 step
// 3; SP 800-90A sec 9.3.1 steps 1c, 2d and 4d.
//
// SP 800-90C sec 2.5: "RBG input (e.g., entropy bits and a personalization string during instantiation) shall enter
// an RBG only as specified in the functions described in Sec. 2.8."
void test_what_the_generator_refuses(void)
{
    static uint8_t before[IDEMIP_HMAC_DRBG_WORK_BYTES];
    const HmacDrbgInput good = seed_fixed();
    EMBED_CALL(proxim.read, ProximusCfg, .dst = before, .at = WORK, .size = sizeof before);
    HmacDrbgInput input = good;
    input.entropy_len = 31u;
    TEST_ASSERT_FALSE(hmac_drbg.instantiate(WORK, &input));
    input = good;
    input.nonce_len = 15u;
    TEST_ASSERT_FALSE(hmac_drbg.instantiate(WORK, &input));
    TEST_ASSERT_FALSE(hmac_drbg.reseed(WORK, &good));
    input.nonce_len = 0u;
    input.entropy_len = 31u;
    TEST_ASSERT_FALSE(hmac_drbg.reseed(WORK, &input));
    TEST_ASSERT_FALSE(hmac_drbg.generate(WORK, NULL, 0u, g_out, 0u));
    TEST_ASSERT_FALSE(hmac_drbg.generate(WORK, NULL, 0u, g_out, IDEMIP_HMAC_DRBG_REQUEST_MAX + 1u));
    TEST_ASSERT_FALSE(hmac_drbg.draw(WORK, SOURCE, g_out, 0u));
    TEST_ASSERT_FALSE(hmac_drbg.draw(WORK, SOURCE, g_out, IDEMIP_HMAC_DRBG_REQUEST_MAX + 1u));
#if SIZE_MAX > 0xFFFFFFFFu
    const size_t past = 0x100000001u;
    input = good;
    input.entropy_len = past;
    TEST_ASSERT_FALSE(hmac_drbg.instantiate(WORK, &input));
    input = good;
    input.nonce_len = past;
    TEST_ASSERT_FALSE(hmac_drbg.instantiate(WORK, &input));
    input = good;
    input.more_len = past;
    TEST_ASSERT_FALSE(hmac_drbg.instantiate(WORK, &input));
    input.nonce_len = 0u;
    TEST_ASSERT_FALSE(hmac_drbg.reseed(WORK, &input));
    input.more_len = 0u;
    input.entropy_len = past;
    TEST_ASSERT_FALSE(hmac_drbg.reseed(WORK, &input));
    TEST_ASSERT_FALSE(hmac_drbg.generate(WORK, g_out, past, g_out, 1u));
#endif
    TEST_ASSERT_EQUAL_HEX8_ARRAY(before, WORK, sizeof before);
}

// SP 800-90A sec 11.3 and sec 9.4. The two leave a generator with no seed.
//
// SP 800-90A sec 8.5: "In addition, a boundary or sub-boundary that contains an instantiate function shall contain an
// uninstantiate function in order to terminate an instantiation."
// SP 800-90A sec 9.4: "The following or an equivalent process shall be used to remove (i.e., uninstantiate) a DRBG
// instantiation: Uninstantiate_function (state_handle): 1. state_handle: A pointer or index that indicates the
// internal state to be “released”."
// SP 800-90A sec 11.2: "Note that when the uninstantiate function is tested, testing shall demonstrate that the
// internal state has been zeroized."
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
// SP 800-90A sec 7.4 steps 4 and 5; SP 800-90A sec 9.4 steps 2, 1d and 2e.
void test_the_self_test_and_the_wipe(void)
{
    HmacDrbgInput input = seed_fixed();
    TEST_ASSERT_EQUAL(HMAC_DRBG_SEEDED, hmac_drbg.state(WORK));
    TEST_ASSERT_TRUE(hmac_drbg.self_test(WORK));
    // The state is the word at 16.
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, WORK, 16u);
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, WORK + 20, IDEMIP_HMAC_DRBG_WORK_BYTES - 20u);
    TEST_ASSERT_EQUAL(HMAC_DRBG_EMPTY, hmac_drbg.state(WORK));
    input = seed_fixed();
    hmac_drbg.wipe(WORK);
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, WORK, IDEMIP_HMAC_DRBG_WORK_BYTES);
    input.nonce_len = 0u;
    TEST_ASSERT_FALSE(hmac_drbg.reseed(WORK, &input));
}
