// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file entropy_source.c
 * @brief The entropy source of SP 800-90B sec 4.3 and sec 4.4, in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/random/entropy_source.h"

#if IDEMIP_ENABLE_ENTROPY_SOURCE

#include "src/crypto/reveal.h"

EMBED_BEGIN_DECLS

#define ENTROPY_PART 64u        ///< the samples of one call of the noise source in the startup test
#define ENTROPY_EIGHTHS_MAX 64u ///< the most min-entropy of a sample of one octet, in eighths of a bit

EMBED_STATIC_ASSERT(IDEMIP_NOISE_MIN_ENTROPY >= 1u && IDEMIP_NOISE_MIN_ENTROPY <= ENTROPY_EIGHTHS_MAX,
                    "IDEMIP_NOISE_MIN_ENTROPY must be 1 to 64 eighths of a bit for a sample of one octet");
EMBED_STATIC_ASSERT(IDEMIP_ENTROPY_STARTUP_SAMPLES % ENTROPY_PART == 0u,
                    "the startup test must have a whole number of parts");

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    EntropyNoise noise;    ///< the noise source of the caller
    uint32_t repeat_count; ///< B of SP 800-90B sec 4.4.1, and 0 in front of the first sample
    uint32_t window_count; ///< B of SP 800-90B sec 4.4.2
    uint32_t window_at;    ///< the place of the next sample in its window
    uint8_t state;         ///< an EntropyState
    uint8_t repeat_value;  ///< A of SP 800-90B sec 4.4.1
    uint8_t window_value;  ///< A of SP 800-90B sec 4.4.2
    uint8_t pad;
    uint8_t part[ENTROPY_PART]; ///< the startup samples
} EntropyWork;
EMBED_STATIC_ASSERT(sizeof(EntropyWork) <= IDEMIP_ENTROPY_SOURCE_WORK_BYTES,
                    "IDEMIP_ENTROPY_SOURCE_WORK_BYTES must span the source, the two tests and the startup samples");

#define ENTROPY_WORK(w) ((EntropyWork *)(void *)(w))

// SP 800-90B sec 4.4.2: C is 1 + CRITBINOM(512, 2^-H, 1 - 2^-40), for each H from 1 to 64 eighths of a bit. The suite
// computes each entry again from the binomial distribution.
//
// SP 800-90B sec 4.2: "run continuously on all digitized samples obtained from the noise source, and so tests must
// have a very low probability of raising a false alarm during the normal operation"
// SP 800-90B sec 4.3: "The submitter shall specify and document a false positive probability suitable for their
// application."
// SP 800-90B sec 4.4: "The developer of the entropy source shall determine a reasonable probability of type I error
// (and corresponding cutoff values), based the details of the entropy source and its consuming application."
// SP 800-90B sec 4.3 step 3.
uint32_t idemip_entropy_source_cutoff(uint32_t eighths)
{
    static const uint16_t cutoffs[ENTROPY_EIGHTHS_MAX] = {
        506u, 483u, 458u, 432u, 406u, 382u, 358u, 336u, 315u, 296u, 277u, 260u, 244u, 229u, 215u, 201u,
        189u, 178u, 167u, 157u, 148u, 139u, 131u, 123u, 116u, 109u, 103u, 97u,  92u,  87u,  82u,  78u,
        74u,  70u,  66u,  63u,  60u,  57u,  54u,  51u,  49u,  47u,  44u,  42u,  41u,  39u,  37u,  35u,
        34u,  33u,  31u,  30u,  29u,  28u,  27u,  26u,  25u,  24u,  23u,  22u,  21u,  21u,  20u,  19u,
    };
    return (eighths >= 1u && eighths <= ENTROPY_EIGHTHS_MAX) ? cutoffs[eighths - 1u] : 0u;
}

// 1 where the two samples have the same value, and 0 where they do not. A sample is a part of a seed, so no branch
// depends on it.
static uint32_t entropy_same(uint8_t sample, uint8_t value)
{
    // Explicit cast widens the difference, so the borrow of the zero goes to the top bit.
    const uint32_t differs = (uint32_t)(sample ^ value);
    return (differs - 1u) >> 31;
}

// 1 where the count is at the cutoff or past it. The two are below 2^31.
static uint32_t entropy_past(uint32_t count, uint32_t cutoff)
{
    return (cutoff - 1u - count) >> 31;
}

// SP 800-90B sec 4.4.1 steps 1 to 5, for one sample. The return is 1 where the test fails. A count of 0 gives 1 for
// each value, so the first sample needs no step of its own.
//
// SP 800-90B sec 4.4.1 steps 1, 2, 3, 4 and 5.
static uint32_t entropy_repeat(EntropyWork *set, uint8_t sample)
{
    const uint32_t keep = 0u - entropy_same(sample, set->repeat_value);
    set->repeat_value = sample;
    set->repeat_count = (set->repeat_count & keep) + 1u;
    return entropy_past(set->repeat_count, IDEMIP_ENTROPY_RCT_CUTOFF);
}

// SP 800-90B sec 4.4.2 steps 1 to 4, for one sample. The first sample of a window is the value that the test counts.
// The return is 1 where the test fails.
//
// SP 800-90B sec 4.4.2: "The window size W is selected based on the alphabet size, and shall be assigned to 1024 if
// the noise source is binary (that is, the noise"
// SP 800-90B sec 4.4.2 steps 1, 2, 3 and 4.
static uint32_t entropy_window(EntropyWork *set, uint8_t sample)
{
    if (set->window_at == 0u)
    {
        set->window_value = sample;
        set->window_count = 0u;
    }
    set->window_count += entropy_same(sample, set->window_value);
    set->window_at = (set->window_at + 1u) % IDEMIP_ENTROPY_APT_WINDOW;
    return entropy_past(set->window_count, idemip_entropy_source_cutoff(IDEMIP_NOISE_MIN_ENTROPY));
}

// @p count samples from the noise source, each through the two tests. A source that gives nothing keeps its state, and
// a test that fails stops the source. The octets are zeros then. The verdict on all of the samples is public, and the
// place of the sample that failed is not.
//
// SP 800-90B sec 4.3: "The health tests shall include both continuous and start-up tests."
// SP 800-90B sec 4.3: "The continuous tests shall include either: a."
// SP 800-90B sec 4.3: "Health tests shall be performed on the noise source samples before any conditioning is done."
// SP 800-90B sec 4.1 steps 1, 2 and 3; SP 800-90B sec 4.3 steps 1 and 6.
//
// SP 800-90C sec 3.1: "Any entropy collected by the failed entropy source during the execution of the
// Get_entropy_bitstring process in which the error is reported shall not be used."
static embed_bool entropy_samples(EntropyWork *set, uint8_t *out, size_t count)
{
    if (!set->noise(out, count))
    {
        mmgr_buf_zero(out, count);
        return EMBED_FALSE;
    }
    uint32_t failed = 0u;
    for (size_t at = 0u; at < count; at++)
    {
        failed |= entropy_repeat(set, out[at]);
        failed |= entropy_window(set, out[at]);
    }
    idemip_reveal(&failed, sizeof failed);
    if (failed != 0u)
    {
        set->state = ENTROPY_FAILED;
        mmgr_buf_zero(out, count);
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

void idemip_entropy_source_begin(uint8_t *work, EntropyNoise noise)
{
    idemip_entropy_source_wipe(work);
    ENTROPY_WORK(work)->noise = noise;
}

// SP 800-90B sec 4.3 item 4 and item 5. The samples of the test do not go to a caller.
//
// SP 800-90B sec 4.2: "tests were run.6 The samples drawn from the noise source during the startup tests shall not be
// available for normal operations until the tests are completed; these samples may"
// SP 800-90B sec 4.2: "The specific conditions in which the startup tests must be run for FIPS-validated
// cryptographic modules"
// SP 800-90B sec 4.3: "The entropy source's startup tests shall run the continuous health tests over at least 1024
// consecutive samples."
// SP 800-90B sec 4.3: "The entropy source shall support on-demand testing."
// SP 800-90B sec 4.3: "The on-demand tests shall include at least the same testing done by the start-up tests."
// SP 800-90B sec 4.2: "Samples collected from the noise source during on- demand health tests shall not be available
// for use until the tests are completed, however these samples may"
// SP 800-90B sec 4.3: "The documentation shall specify the approach used for on-demand testing."
// SP 800-90B sec 4.3: "The submitter shall provide documentation that specifies all entropy source health tests and
// their rationale."
// SP 800-90B sec 4.3: "The documentation shall include a description of the health tests, source code, the rate and
// conditions under"
// SP 800-90B sec 4.3 steps 4, 5 and 7.
embed_bool idemip_entropy_source_test(uint8_t *work)
{
    EntropyWork *const set = ENTROPY_WORK(work);
    set->state = ENTROPY_UNTESTED;
    set->repeat_count = 0u;
    set->window_at = 0u;
    for (uint32_t done = 0u; done < IDEMIP_ENTROPY_STARTUP_SAMPLES; done += ENTROPY_PART)
    {
        if (!entropy_samples(set, set->part, ENTROPY_PART))
        {
            return EMBED_FALSE;
        }
    }
    mmgr_buf_zero(set->part, ENTROPY_PART);
    set->state = ENTROPY_READY;
    return EMBED_TRUE;
}

// SP 800-90B sec 4.3: "When the health tests fail, the entropy source shall notify the consuming application (e.g.,
// the RBG) of the error condition."
// SP 800-90B sec 4.3: "In the case where a persistent failure is detected, the entropy source shall not produce any
// outputs."
// SP 800-90B sec 4.3 step 2.
//
// SP 800-90C sec 3.1: "the Get_entropy_bitstring process shall behave as follows"
// SP 800-90C sec 3.1: "A bitstring containing entropy should not have been provided by that entropy source when a
// failure was reported"
// SP 800-90C sec 3.1: "The Get_entropy_bitstring process shall not provide output for RBG operations unless the
// bitstring contains sufficient entropy to fulfill the entropy request."
// SP 800-90C sec 3.1 steps 4 and 5; SP 800-90C sec 2.6 steps 5, 7 and 10.
embed_bool idemip_entropy_source_get(uint8_t *work, uint8_t *out, uint32_t bits)
{
    EntropyWork *const set = ENTROPY_WORK(work);
    if (bits == 0u || bits > IDEMIP_ENTROPY_BITS_MAX)
    {
        return EMBED_FALSE;
    }
    const size_t count = IDEMIP_ENTROPY_SAMPLES(bits);
    if (set->state == ENTROPY_FAILED || (set->state == ENTROPY_UNTESTED && !idemip_entropy_source_test(work)))
    {
        mmgr_buf_zero(out, count);
        return EMBED_FALSE;
    }
    return entropy_samples(set, out, count);
}

EntropyState idemip_entropy_source_state(const uint8_t *work)
{
    // Explicit cast gives the octet its enumeration. Each write of it is an EntropyState.
    return (EntropyState)((const EntropyWork *)(const void *)work)->state;
}

void idemip_entropy_source_wipe(uint8_t *work)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = (size_t)IDEMIP_ENTROPY_SOURCE_WORK_BYTES);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_ENTROPY_SOURCE
