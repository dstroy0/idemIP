// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file entropy_source.c
 * @brief The entropy source of SP 800-90B sec 4.3 and sec 4.4, in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/random/entropy_source.h"

#if IDEMIP_ENABLE_ENTROPY_SOURCE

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

// SP 800-90B sec 4.4.1 steps 1 to 3, for one sample.
static embed_bool entropy_repeat(EntropyWork *set, uint8_t sample)
{
    if (set->repeat_count == 0u || sample != set->repeat_value)
    {
        set->repeat_value = sample;
        set->repeat_count = 1u;
        return EMBED_TRUE;
    }
    set->repeat_count++;
    return (embed_bool)(set->repeat_count < IDEMIP_ENTROPY_RCT_CUTOFF);
}

// SP 800-90B sec 4.4.2 steps 1 to 4, for one sample. The first sample of a window is the value that the test counts.
static embed_bool entropy_window(EntropyWork *set, uint8_t sample)
{
    if (set->window_at == 0u)
    {
        set->window_value = sample;
        set->window_count = 0u;
    }
    set->window_count += (sample == set->window_value) ? 1u : 0u;
    set->window_at = (set->window_at + 1u) % IDEMIP_ENTROPY_APT_WINDOW;
    return (embed_bool)(set->window_count < idemip_entropy_source_cutoff(IDEMIP_NOISE_MIN_ENTROPY));
}

// @p count samples from the noise source, each through the two tests. A source that gives nothing keeps its state, and
// a test that fails stops the source. The octets are zeros then.
static embed_bool entropy_samples(EntropyWork *set, uint8_t *out, size_t count)
{
    embed_bool good = set->noise(out, count);
    for (size_t at = 0u; good && at < count; at++)
    {
        if (!entropy_repeat(set, out[at]) || !entropy_window(set, out[at]))
        {
            set->state = ENTROPY_FAILED;
            good = EMBED_FALSE;
        }
    }
    if (!good)
    {
        mmgr_buf_zero(out, count);
    }
    return good;
}

void idemip_entropy_source_begin(uint8_t *work, EntropyNoise noise)
{
    idemip_entropy_source_wipe(work);
    ENTROPY_WORK(work)->noise = noise;
}

// SP 800-90B sec 4.3 item 4 and item 5. The samples of the test do not go to a caller.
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
