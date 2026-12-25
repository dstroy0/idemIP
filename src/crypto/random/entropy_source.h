// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file entropy_source.h
 * @brief The entropy source of SP 800-90B over the noise source of the caller, with its two health tests.
 *
 * The caller gives a function that writes raw samples of one octet each. IDEMIP_NOISE_MIN_ENTROPY is the min-entropy H
 * of one sample, in eighths of a bit, from the assessment of the noise source. Each sample goes through two tests:
 * - The Repetition Count Test, SP 800-90B sec 4.4.1, fails where one value comes IDEMIP_ENTROPY_RCT_CUTOFF times in a
 * row.
 * - The Adaptive Proportion Test, SP 800-90B sec 4.4.2, fails where the first value of a window of 512 samples comes as
 *   often as the cutoff entry tells.
 *
 * The false positive probability of each test is 2^-40 for one sample.
 *
 * A test that fails stops the source: it gives nothing until the test entry passes. One noise source has one working
 * set, because the tests must see each sample in its order.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_CRYPTO_RANDOM_ENTROPY_SOURCE_H
#define IDEMIP_CRYPTO_RANDOM_ENTROPY_SOURCE_H

#include "src/common.h"

#if IDEMIP_ENABLE_ENTROPY_SOURCE

EMBED_BEGIN_DECLS

/** @brief SP 800-90B sec 4.4.2, the window of the Adaptive Proportion Test for a source with more than two values. */
#define IDEMIP_ENTROPY_APT_WINDOW 512u

/** @brief SP 800-90B sec 4.3 item 4, the samples of the startup test. */
#define IDEMIP_ENTROPY_STARTUP_SAMPLES 1024u

/** @brief SP 800-90B sec 4.4.1, the cutoff of the Repetition Count Test: 1 plus 40 / H, with the quotient rounded up.
 */
#define IDEMIP_ENTROPY_RCT_CUTOFF (1u + ((320u + IDEMIP_NOISE_MIN_ENTROPY - 1u) / IDEMIP_NOISE_MIN_ENTROPY))

/** @brief The most bits of min-entropy of one call. */
#define IDEMIP_ENTROPY_BITS_MAX 4096u

/** @brief The samples that have @p bits_ of min-entropy. A sample is one octet. */
#define IDEMIP_ENTROPY_SAMPLES(bits_) (((8u * (bits_)) + IDEMIP_NOISE_MIN_ENTROPY - 1u) / IDEMIP_NOISE_MIN_ENTROPY)

/** @brief Octets of the working set: the noise source, the two tests and a part of the startup samples. It must start
 * on IDEMIP_ALIGN, because it has a pointer. */
#define IDEMIP_ENTROPY_SOURCE_WORK_BYTES 96u

/** @brief The noise source of the caller: write @p count raw samples at @p samples, or return EMBED_FALSE. */
typedef embed_bool (*EntropyNoise)(uint8_t *samples, size_t count);

/** @brief The states of a source. */
typedef enum
{
    ENTROPY_UNTESTED = 0, ///< the startup test did not pass yet
    ENTROPY_READY = 1,    ///< the startup test passed, and each sample since then
    ENTROPY_FAILED = 2,   ///< a health test failed, SP 800-90B sec 4.3 item 2
} EntropyState;

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * @var EntropySourceNs::begin  start a source over @p noise
 * @var EntropySourceNs::get    write IDEMIP_ENTROPY_SAMPLES(@p bits) octets with @p bits of min-entropy at @p out. The
 * first call runs the startup test. Where the source gives nothing, the return is EMBED_FALSE and the octets at @p out
 * are zeros. The return is EMBED_FALSE for no bits and for more than IDEMIP_ENTROPY_BITS_MAX too, and @p out stays as
 * it was.
 * @var EntropySourceNs::test   the test on demand, SP 800-90B sec 4.3 item 5: start the two tests again and run the
 * startup test. A source that failed works again where it passes.
 * @var EntropySourceNs::state  the state of the source
 * @var EntropySourceNs::cutoff the cutoff of the Adaptive Proportion Test for a min-entropy of @p eighths of a bit, or
 * 0 where it is not 1 to 64
 * @var EntropySourceNs::wipe   zero the working set. The source then needs its begin entry again.
 */
typedef struct
{
    void (*begin)(uint8_t *work, EntropyNoise noise);
    embed_bool (*get)(uint8_t *work, uint8_t *out, uint32_t bits);
    embed_bool (*test)(uint8_t *work);
    EntropyState (*state)(const uint8_t *work);
    uint32_t (*cutoff)(uint32_t eighths);
    void (*wipe)(uint8_t *work);
} EntropySourceNs;
EMBED_TABLE_LAYOUT(EntropySourceNs, begin, get, test, state, cutoff, wipe);

/** @name The entries the table points at.
 *  @{ */
void idemip_entropy_source_begin(uint8_t *work, EntropyNoise noise);
embed_bool idemip_entropy_source_get(uint8_t *work, uint8_t *out, uint32_t bits);
embed_bool idemip_entropy_source_test(uint8_t *work);
EntropyState idemip_entropy_source_state(const uint8_t *work);
uint32_t idemip_entropy_source_cutoff(uint32_t eighths);
void idemip_entropy_source_wipe(uint8_t *work);
/** @} */

EMBED_TABLE_STORAGE EntropySourceNs entropy_source EMBED_UNUSED = {
    .begin = idemip_entropy_source_begin,
    .get = idemip_entropy_source_get,
    .test = idemip_entropy_source_test,
    .state = idemip_entropy_source_state,
    .cutoff = idemip_entropy_source_cutoff,
    .wipe = idemip_entropy_source_wipe,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_ENTROPY_SOURCE

#endif // IDEMIP_CRYPTO_RANDOM_ENTROPY_SOURCE_H
