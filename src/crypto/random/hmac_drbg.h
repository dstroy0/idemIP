// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file hmac_drbg.h
 * @brief HMAC_DRBG of SP 800-90A sec 10.1.2 with SHA-512, at a security strength of 256 bits.
 *
 * The instantiate, reseed and generate entries take their inputs from the caller. The draw entry is the RBG2(P)
 * construction of SP 800-90C sec 5 over the entropy source of entropy_source.h. It tests itself, takes its seed and
 * takes a new one, so a caller asks for octets alone.
 *
 * The working set is the generator, and two working sets are two generators. The begin entry comes first.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_CRYPTO_RANDOM_HMAC_DRBG_H
#define IDEMIP_CRYPTO_RANDOM_HMAC_DRBG_H

#include "src/common.h"

#if IDEMIP_ENABLE_HMAC_DRBG

#include "src/crypto/hash/sha512.h"           // the size of the working set of the HMAC
#include "src/crypto/random/entropy_source.h" // the source of a draw

EMBED_BEGIN_DECLS

/** @brief SP 800-90A sec 10.1 Table 2, the octets of an entropy input: the security strength at least. */
#define IDEMIP_HMAC_DRBG_ENTROPY_MIN 32u

/** @brief SP 800-90A sec 8.6.7, the octets of a nonce: half of the security strength at least. */
#define IDEMIP_HMAC_DRBG_NONCE_MIN 16u

/** @brief SP 800-90A sec 10.1 Table 2, the most octets of one request: 2^19 bits. */
#define IDEMIP_HMAC_DRBG_REQUEST_MAX 65536u

/** @brief SP 800-90A sec 10.1 Table 2, the most octets of each input: 2^35 bits. */
#define IDEMIP_HMAC_DRBG_INPUT_MAX 0x100000000u

/** @brief Octets for the samples of a seed, SP 800-90C sec 5.2.1. The known-answer test needs 256 of them. */
#if IDEMIP_NOISE_MIN_ENTROPY < 12u
#define IDEMIP_HMAC_DRBG_SEED_BYTES ((IDEMIP_ENTROPY_SAMPLES(384u) + 7u) & ~7u)
#else
#define IDEMIP_HMAC_DRBG_SEED_BYTES 256u
#endif

/** @brief Octets of the working set: the counters, the state, K, V, the samples of a seed and the HMAC. It must start
 * on IDEMIP_ALIGN, because it has words. */
#define IDEMIP_HMAC_DRBG_WORK_BYTES                                                                                    \
    (24u + (2u * IDEMIP_SHA512_LEN) + IDEMIP_HMAC_DRBG_SEED_BYTES + IDEMIP_SHA512_WORK_BYTES)

/** @brief The states of a generator. */
typedef enum
{
    HMAC_DRBG_EMPTY = 0,  ///< no seed yet
    HMAC_DRBG_SEEDED = 1, ///< it has a seed
    HMAC_DRBG_ERROR = 2,  ///< the known-answer test failed, SP 800-90A sec 11.3.6. The begin entry alone ends it.
} HmacDrbgState;

/**
 * @brief The inputs of one call.
 *
 * @var HmacDrbgInput::entropy     the entropy input, IDEMIP_HMAC_DRBG_ENTROPY_MIN octets or more. A generate has none.
 * @var HmacDrbgInput::entropy_len its octets
 * @var HmacDrbgInput::nonce       the nonce of an instantiate, IDEMIP_HMAC_DRBG_NONCE_MIN octets or more. The others
 * have none.
 * @var HmacDrbgInput::nonce_len   its octets
 * @var HmacDrbgInput::more        the personalization string of an instantiate, or the additional input of the others
 * @var HmacDrbgInput::more_len    its octets, and 0 for none
 */
typedef struct
{
    const uint8_t *entropy;
    size_t entropy_len;
    const uint8_t *nonce;
    size_t nonce_len;
    const uint8_t *more;
    size_t more_len;
} HmacDrbgInput;

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * @var HmacDrbgNs::begin       start a generator with no seed
 * @var HmacDrbgNs::instantiate SP 800-90A sec 10.1.2.3: give it a seed from the three inputs
 * @var HmacDrbgNs::reseed      SP 800-90A sec 10.1.2.4: a new seed from the entropy input and the additional input
 * @var HmacDrbgNs::generate    SP 800-90A sec 10.1.2.5: write @p len octets at @p out, 1 to
 * IDEMIP_HMAC_DRBG_REQUEST_MAX.
 *                              @p more is an additional input, or none with a length of 0. It returns EMBED_FALSE where
 * the generator needs a new seed.
 * @var HmacDrbgNs::draw        write @p len octets at @p out, 1 to IDEMIP_HMAC_DRBG_REQUEST_MAX, with the seeds from
 *                              @p source, the working set of an entropy source
 * @var HmacDrbgNs::self_test   SP 800-90A sec 11.3: the known-answer test on demand. The generator has no seed after
 * it.
 * @var HmacDrbgNs::state       the state of the generator
 * @var HmacDrbgNs::wipe        SP 800-90A sec 9.4: zero the working set. An error stays.
 *
 * An entry that returns EMBED_FALSE writes nothing at @p out, and the state of the generator stays as it was. A
 * known-answer test that fails is the exception: the generator then has the error.
 */
typedef struct
{
    void (*begin)(uint8_t *work);
    embed_bool (*instantiate)(uint8_t *work, const HmacDrbgInput *input);
    embed_bool (*reseed)(uint8_t *work, const HmacDrbgInput *input);
    embed_bool (*generate)(uint8_t *work, const uint8_t *more, size_t more_len, uint8_t *out, size_t len);
    embed_bool (*draw)(uint8_t *work, uint8_t *source, uint8_t *out, size_t len);
    embed_bool (*self_test)(uint8_t *work);
    HmacDrbgState (*state)(const uint8_t *work);
    void (*wipe)(uint8_t *work);
} HmacDrbgNs;
EMBED_TABLE_LAYOUT(HmacDrbgNs, begin, instantiate, reseed, generate, draw, self_test, state, wipe);

/** @name The entries the table points at.
 *  @{ */
void idemip_hmac_drbg_begin(uint8_t *work);
embed_bool idemip_hmac_drbg_instantiate(uint8_t *work, const HmacDrbgInput *input);
embed_bool idemip_hmac_drbg_reseed(uint8_t *work, const HmacDrbgInput *input);
embed_bool idemip_hmac_drbg_generate(uint8_t *work, const uint8_t *more, size_t more_len, uint8_t *out, size_t len);
embed_bool idemip_hmac_drbg_draw(uint8_t *work, uint8_t *source, uint8_t *out, size_t len);
embed_bool idemip_hmac_drbg_self_test(uint8_t *work);
HmacDrbgState idemip_hmac_drbg_state(const uint8_t *work);
void idemip_hmac_drbg_wipe(uint8_t *work);
/** @} */

EMBED_TABLE_STORAGE HmacDrbgNs hmac_drbg EMBED_UNUSED = {
    .begin = idemip_hmac_drbg_begin,
    .instantiate = idemip_hmac_drbg_instantiate,
    .reseed = idemip_hmac_drbg_reseed,
    .generate = idemip_hmac_drbg_generate,
    .draw = idemip_hmac_drbg_draw,
    .self_test = idemip_hmac_drbg_self_test,
    .state = idemip_hmac_drbg_state,
    .wipe = idemip_hmac_drbg_wipe,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_HMAC_DRBG

#endif // IDEMIP_CRYPTO_RANDOM_HMAC_DRBG_H
