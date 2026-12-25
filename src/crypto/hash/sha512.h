// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sha512.h
 * @brief FIPS 180-4 SHA-512, SHA-384, SHA-512/224 and SHA-512/256.
 *
 * The four hashes have the same rounds, the same padding and the same block. Each one has its own first hash words
 * and its own length of the digest. Thus each one has a begin entry, and the other entries serve all four.
 *
 * The caller hands a working set of IDEMIP_SHA512_WORK_BYTES. A begin entry starts a digest, the take entry adds
 * octets to it, and the finish entry gives the digest of the octets so far. The finish entry does not change the
 * running hash. Thus the caller can add more octets and call finish again.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_CRYPTO_HASH_SHA512_H
#define IDEMIP_CRYPTO_HASH_SHA512_H

#include "src/common.h"

#if IDEMIP_ENABLE_SHA512

EMBED_BEGIN_DECLS

/** @brief FIPS 180-4 sec 1, Figure 1: the 512-bit message digest of SHA-512, in octets. */
#define IDEMIP_SHA512_LEN 64u

/** @brief FIPS 180-4 sec 1, Figure 1: the 384-bit message digest of SHA-384, in octets. */
#define IDEMIP_SHA384_LEN 48u

/** @brief FIPS 180-4 sec 1, Figure 1: the 224-bit message digest of SHA-512/224, in octets. */
#define IDEMIP_SHA512_224_LEN 28u

/** @brief FIPS 180-4 sec 1, Figure 1: the 256-bit message digest of SHA-512/256, in octets. */
#define IDEMIP_SHA512_256_LEN 32u

/** @brief The 1024-bit block of FIPS 180-4 sec 5.1.2, in octets. */
#define IDEMIP_SHA512_BLOCK 128u

/**
 * @brief Octets of the working set. It has two counts, the running hash words, those behind the outer key of an HMAC,
 *        those that finish closes, the block in progress and the padded last block.
 *
 * The working set must start on IDEMIP_ALIGN, because it has words.
 */
#define IDEMIP_SHA512_WORK_BYTES (16u + (3u * IDEMIP_SHA512_LEN) + (2u * IDEMIP_SHA512_BLOCK))

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * @var Sha512Ns::begin        start a SHA-512 digest in @p work
 * @var Sha512Ns::begin384     start a SHA-384 digest there
 * @var Sha512Ns::begin512_224 start a SHA-512/224 digest there
 * @var Sha512Ns::begin512_256 start a SHA-512/256 digest there
 * @var Sha512Ns::take         add @p len octets at @p msg to the digest
 * @var Sha512Ns::finish       the digest of the octets so far, in the order of the wire. The return is
 *                             IDEMIP_SHA512_LEN octets in @p work, until the next call. The digest of a shorter hash
 *                             is the first octets of them. The running hash stays as it is.
 * @var Sha512Ns::hmac_begin   start an RFC 2104 HMAC-SHA-512 under @p key, of any length. The take entry adds the text
 * @var Sha512Ns::hmac_begin384 start an HMAC-SHA-384 there
 * @var Sha512Ns::hmac_finish  the HMAC of the octets so far, with the return of finish
 * @var Sha512Ns::wipe         zero the working set, so nothing of a key is left in it
 */
typedef struct
{
    void (*begin)(uint8_t *work);
    void (*begin384)(uint8_t *work);
    void (*begin512_224)(uint8_t *work);
    void (*begin512_256)(uint8_t *work);
    void (*take)(uint8_t *work, const uint8_t *msg, size_t len);
    const uint8_t *(*finish)(uint8_t *work);
    void (*hmac_begin)(uint8_t *work, const uint8_t *key, size_t len);
    void (*hmac_begin384)(uint8_t *work, const uint8_t *key, size_t len);
    const uint8_t *(*hmac_finish)(uint8_t *work);
    void (*wipe)(uint8_t *work);
} Sha512Ns;
EMBED_TABLE_LAYOUT(Sha512Ns, begin, begin384, begin512_224, begin512_256, take, finish, hmac_begin, hmac_begin384,
                   hmac_finish, wipe);

/** @name The entries the table points at.
 *  @brief Nameable so a static const table can name them, and for no other reason. The table is the surface.
 *  @{ */
void idemip_sha512_begin(uint8_t *work);
void idemip_sha512_begin384(uint8_t *work);
void idemip_sha512_begin512_224(uint8_t *work);
void idemip_sha512_begin512_256(uint8_t *work);
void idemip_sha512_take(uint8_t *work, const uint8_t *msg, size_t len);
const uint8_t *idemip_sha512_finish(uint8_t *work);
void idemip_sha512_hmac_begin(uint8_t *work, const uint8_t *key, size_t len);
void idemip_sha512_hmac_begin384(uint8_t *work, const uint8_t *key, size_t len);
const uint8_t *idemip_sha512_hmac_finish(uint8_t *work);
void idemip_sha512_wipe(uint8_t *work);
/** @} */

/**
 * @brief Module namespace.
 *
 * static const, like every other module's, so a call through it resolves to the function it names.
 */
EMBED_TABLE_STORAGE Sha512Ns sha512 EMBED_UNUSED = {
    .begin = idemip_sha512_begin,
    .begin384 = idemip_sha512_begin384,
    .begin512_224 = idemip_sha512_begin512_224,
    .begin512_256 = idemip_sha512_begin512_256,
    .take = idemip_sha512_take,
    .finish = idemip_sha512_finish,
    .hmac_begin = idemip_sha512_hmac_begin,
    .hmac_begin384 = idemip_sha512_hmac_begin384,
    .hmac_finish = idemip_sha512_hmac_finish,
    .wipe = idemip_sha512_wipe,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_SHA512

#endif // IDEMIP_CRYPTO_HASH_SHA512_H
