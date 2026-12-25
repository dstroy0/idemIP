// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The entropy source of SP 800-90B sec 4.3 and sec 4.4. The cutoffs are from a second program, which adds the binomial
// distribution and gives the values of SP 800-90B Table 2 too.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/crypto/random/entropy_source.h"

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
static uint64_t g_words[(IDEMIP_ENTROPY_SOURCE_WORK_BYTES + 7u) / 8u];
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

static void noise_set(uint32_t kind)
{
    g_noise_kind = kind;
    g_noise_word = 0x9E3779B9u;
    g_noise_count = 0u;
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
    return (embed_bool)(g_noise_kind != NOISE_NONE);
}

static uint8_t g_out[IDEMIP_ENTROPY_SAMPLES(IDEMIP_ENTROPY_BITS_MAX) + 1u];

static void source_begin(uint32_t kind)
{
    noise_set(kind);
    entropy_source.begin(WORK, noise);
}

static const uint16_t CUTOFFS[64] = {
    506u, 483u, 458u, 432u, 406u, 382u, 358u, 336u, 315u, 296u, 277u, 260u, 244u, 229u, 215u, 201u,
    189u, 178u, 167u, 157u, 148u, 139u, 131u, 123u, 116u, 109u, 103u, 97u,  92u,  87u,  82u,  78u,
    74u,  70u,  66u,  63u,  60u,  57u,  54u,  51u,  49u,  47u,  44u,  42u,  41u,  39u,  37u,  35u,
    34u,  33u,  31u,  30u,  29u,  28u,  27u,  26u,  25u,  24u,  23u,  22u,  21u,  21u,  20u,  19u,
};

// SP 800-90B sec 4.4.2, the cutoff for each min-entropy of a sample. SP 800-90B sec 4.4.1 has 6 for 8 bits.
//
// SP 800-90B sec 4.2: "run continuously on all digitized samples obtained from the noise source, and so tests must
// have a very low probability of raising a false alarm during the normal operation"
// SP 800-90B sec 4.3: "The submitter shall specify and document a false positive probability suitable for their
// application."
// SP 800-90B sec 4.4: "The developer of the entropy source shall determine a reasonable probability of type I error
// (and corresponding cutoff values), based the details of the entropy source and its consuming application."
// SP 800-90B sec 4.3 step 3.
void test_the_cutoffs(void)
{
    for (uint32_t eighths = 1u; eighths <= 64u; eighths++)
    {
        TEST_ASSERT_EQUAL_UINT32(CUTOFFS[eighths - 1u], entropy_source.cutoff(eighths));
    }
    TEST_ASSERT_EQUAL_UINT32(0u, entropy_source.cutoff(0u));
    TEST_ASSERT_EQUAL_UINT32(0u, entropy_source.cutoff(65u));
    TEST_ASSERT_TRUE((IDEMIP_ENTROPY_RCT_CUTOFF - 1u) * IDEMIP_NOISE_MIN_ENTROPY >= 320u);
    TEST_ASSERT_TRUE((IDEMIP_ENTROPY_RCT_CUTOFF - 2u) * IDEMIP_NOISE_MIN_ENTROPY < 320u);
}

// SP 800-90B sec 4.3 item 4: the first call tests 1024 samples, and no caller gets them.
//
// SP 800-90B sec 4.2: "tests were run.6 The samples drawn from the noise source during the startup tests shall not be
// available for normal operations until the tests are completed; these samples may"
// SP 800-90B sec 4.2: "The specific conditions in which the startup tests must be run for FIPS-validated
// cryptographic modules"
// SP 800-90B sec 4.3: "The entropy source's startup tests shall run the continuous health tests over at least 1024
// consecutive samples."
// SP 800-90B sec 4.3: "The entropy source shall support on-demand testing."
// SP 800-90B sec 4.3: "The on-demand tests shall include at least the same testing done by the start-up tests."
// SP 800-90B sec 4.3 steps 4 and 5.
//
// SP 800-90C sec 3.1: "The Get_entropy_bitstring process shall not provide output for RBG operations unless the
// bitstring contains sufficient entropy to fulfill the entropy request."
// SP 800-90C sec 2.6 steps 5 and 7; SP 800-90C sec 3.1 step 5.
void test_the_startup_test_comes_first(void)
{
    source_begin(NOISE_GOOD);
    TEST_ASSERT_EQUAL(ENTROPY_UNTESTED, entropy_source.state(WORK));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_out, .val = 0xEE, .bytes = sizeof g_out);
    TEST_ASSERT_TRUE(entropy_source.get(WORK, g_out, 384u));
    TEST_ASSERT_EQUAL(ENTROPY_READY, entropy_source.state(WORK));
    TEST_ASSERT_EQUAL_UINT32(1024u + IDEMIP_ENTROPY_SAMPLES(384u), g_noise_count);
    TEST_ASSERT_EQUAL_HEX8(0xEEu, g_out[IDEMIP_ENTROPY_SAMPLES(384u)]);
    TEST_ASSERT_TRUE(entropy_source.get(WORK, g_out, IDEMIP_ENTROPY_BITS_MAX));
    TEST_ASSERT_EQUAL_UINT32(1024u + IDEMIP_ENTROPY_SAMPLES(384u) + IDEMIP_ENTROPY_SAMPLES(IDEMIP_ENTROPY_BITS_MAX),
                             g_noise_count);

    // The octets are the samples behind the 1024 of the test.
    static uint8_t samples[1024u + 64u];
    noise_set(NOISE_GOOD);
    (void)noise(samples, sizeof samples);
    source_begin(NOISE_GOOD);
    TEST_ASSERT_TRUE(entropy_source.get(WORK, g_out, 8u * IDEMIP_NOISE_MIN_ENTROPY));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(samples + 1024, g_out, 64u);
}

void test_a_call_out_of_its_range_takes_no_sample(void)
{
    source_begin(NOISE_GOOD);
    g_out[0] = 9u;
    TEST_ASSERT_FALSE(entropy_source.get(WORK, g_out, 0u));
    TEST_ASSERT_FALSE(entropy_source.get(WORK, g_out, IDEMIP_ENTROPY_BITS_MAX + 1u));
    TEST_ASSERT_EQUAL_HEX8(9u, g_out[0]);
    TEST_ASSERT_EQUAL_UINT32(0u, g_noise_count);
}

// SP 800-90B sec 4.4.1: a source that repeats one value fails at the cutoff. SP 800-90B sec 4.3 item 2 and item 5: it
// gives nothing until the test on demand passes.
//
// SP 800-90B sec 4.2: "Samples collected from the noise source during on- demand health tests shall not be available
// for use until the tests are completed, however these samples may"
// SP 800-90B sec 4.3: "The documentation shall specify the approach used for on-demand testing."
// SP 800-90B sec 4.3: "The submitter shall provide documentation that specifies all entropy source health tests and
// their rationale."
// SP 800-90B sec 4.3: "The documentation shall include a description of the health tests, source code, the rate and
// conditions under"
// SP 800-90B sec 4.3: "When the health tests fail, the entropy source shall notify the consuming application (e.g.,
// the RBG) of the error condition."
// SP 800-90B sec 4.3: "In the case where a persistent failure is detected, the entropy source shall not produce any
// outputs."
// SP 800-90B sec 4.1 steps 1, 2 and 3; SP 800-90B sec 4.3 steps 7 and 2.
//
// SP 800-90C sec 3.1: "Any entropy collected by the failed entropy source during the execution of the
// Get_entropy_bitstring process in which the error is reported shall not be used."
// SP 800-90C sec 3.1: "the Get_entropy_bitstring process shall behave as follows"
// SP 800-90C sec 3.1: "A bitstring containing entropy should not have been provided by that entropy source when a
// failure was reported"
// SP 800-90C sec 3.1 step 4.
void test_a_stuck_source_stops(void)
{
    source_begin(NOISE_GOOD);
    TEST_ASSERT_TRUE(entropy_source.test(WORK));
    g_noise_kind = NOISE_STUCK;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_out, .val = 0xEE, .bytes = sizeof g_out);
    TEST_ASSERT_FALSE(entropy_source.get(WORK, g_out, IDEMIP_ENTROPY_BITS_MAX));
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, g_out, sizeof g_out - 1u);
    TEST_ASSERT_EQUAL(ENTROPY_FAILED, entropy_source.state(WORK));

    noise_set(NOISE_GOOD);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_out, .val = 0xEE, .bytes = sizeof g_out);
    TEST_ASSERT_FALSE(entropy_source.get(WORK, g_out, 8u));
    TEST_ASSERT_EQUAL_UINT32(0u, g_noise_count);
    TEST_ASSERT_EQUAL_HEX8(0u, g_out[0]);
    TEST_ASSERT_TRUE(entropy_source.test(WORK));
    TEST_ASSERT_TRUE(entropy_source.get(WORK, g_out, 8u));
}

// One less than the cutoff passes the Repetition Count Test, and the cutoff does not.
static uint32_t g_repeats;
static embed_bool repeats(uint8_t *samples, size_t count)
{
    (void)noise(samples, count);
    if (g_noise_count > 1024u)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = samples, .val = 0x33,
                   .bytes = (g_repeats < count) ? g_repeats : count);
        samples[g_repeats] = 0x34u;
    }
    return EMBED_TRUE;
}
// SP 800-90B sec 4.4.1 steps 1, 2, 3, 4 and 5.
void test_the_exact_cutoff_of_the_repetitions(void)
{
    for (uint32_t less = 0u; less < 2u; less++)
    {
        noise_set(NOISE_GOOD);
        g_repeats = IDEMIP_ENTROPY_RCT_CUTOFF - less;
        entropy_source.begin(WORK, repeats);
        TEST_ASSERT_EQUAL(less == 1u, entropy_source.get(WORK, g_out, 8u * IDEMIP_NOISE_MIN_ENTROPY));
    }
}

// SP 800-90B sec 4.4.2: three zeros in four samples pass the first test, and stop the source in its first window.
//
// SP 800-90B sec 4.3: "The health tests shall include both continuous and start-up tests."
// SP 800-90B sec 4.3: "The continuous tests shall include either: a."
// SP 800-90B sec 4.3: "Health tests shall be performed on the noise source samples before any conditioning is done."
// SP 800-90B sec 4.4.2: "The window size W is selected based on the alphabet size, and shall be assigned to 1024 if
// the noise source is binary (that is, the noise"
// SP 800-90B sec 4.3 steps 1 and 6; SP 800-90B sec 4.4.2 steps 1, 2, 3 and 4.
void test_a_source_with_too_many_zeros_stops(void)
{
    source_begin(NOISE_ZEROS);
    TEST_ASSERT_FALSE(entropy_source.test(WORK));
    TEST_ASSERT_EQUAL(ENTROPY_FAILED, entropy_source.state(WORK));
    TEST_ASSERT_TRUE(g_noise_count <= IDEMIP_ENTROPY_APT_WINDOW);
}

// A noise source that gives nothing is no failure of a test, so the source tries again.
//
// SP 800-90C sec 2.6 step 10.
void test_a_source_with_no_samples(void)
{
    source_begin(NOISE_NONE);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_out, .val = 0xEE, .bytes = sizeof g_out);
    TEST_ASSERT_FALSE(entropy_source.get(WORK, g_out, 256u));
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, g_out, IDEMIP_ENTROPY_SAMPLES(256u));
    TEST_ASSERT_EQUAL(ENTROPY_UNTESTED, entropy_source.state(WORK));
    noise_set(NOISE_GOOD);
    TEST_ASSERT_TRUE(entropy_source.get(WORK, g_out, 256u));
    entropy_source.wipe(WORK);
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, WORK, IDEMIP_ENTROPY_SOURCE_WORK_BYTES);
}
