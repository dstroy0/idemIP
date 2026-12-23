// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sha1.h
 * @brief FIPS 180-4 SHA-1 and the RFC 2104 HMAC over it, for a protocol whose RFC names them.
 *
 * RFC 5926 sec 3.1.1.1 and sec 3.2.1 give the TCP Authentication Option the HMAC of SHA-1, for the keys and for the
 * segments. SHA-1 is not a hash for a new use: every keyed generator in the stack takes @ref sha256.h.
 *
 * The caller hands a working set of IDEMIP_SHA1_WORK_BYTES. Begin starts a digest, take adds octets to it,
 * and finish closes it. The hmac_begin entry and the hmac_finish entry replace the first and the last to
 * give the HMAC of the same octets. The message can come in parts of any length.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_SHA1_H
#define IDEMIP_SHA1_H

#include "src/common.h"

EMBED_BEGIN_DECLS

/** @brief FIPS 180-4 sec 1, Figure 1: the 160-bit message digest of SHA-1, in octets. */
#define IDEMIP_SHA1_LEN 20u

/** @brief The 512-bit block of FIPS 180-4 sec 1, in octets, which is also the B of RFC 2104 sec 2. */
#define IDEMIP_SHA1_BLOCK 64u

/**
 * @brief Octets of the working set. It has the message length, the five state words, the state behind the outer
 *        key of an HMAC and the digest. The block in progress, the schedule window and a pad follow.
 *
 * The working set must start on IDEMIP_ALIGN, because the state has words.
 */
#define IDEMIP_SHA1_WORK_BYTES (8u + (3u * IDEMIP_SHA1_LEN) + IDEMIP_SHA1_BLOCK + 64u + 4u)

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * @var Sha1Ns::begin       start a digest
 * @var Sha1Ns::take        add @p len octets at @p msg to it
 * @var Sha1Ns::finish      close it. The return is the digest, IDEMIP_SHA1_LEN octets in the order of the
 *                         wire, in @p work until the next begin or wipe
 * @var Sha1Ns::hmac_begin  start an RFC 2104 HMAC under @p key, of any length
 * @var Sha1Ns::hmac_finish close it, with the return of finish
 * @var Sha1Ns::wipe        zero the working set, so nothing of a key is left in it
 */
typedef struct
{
    void (*begin)(uint8_t *work);
    void (*take)(uint8_t *work, const uint8_t *msg, size_t len);
    const uint8_t *(*finish)(uint8_t *work);
    void (*hmac_begin)(uint8_t *work, const uint8_t *key, size_t len);
    const uint8_t *(*hmac_finish)(uint8_t *work);
    void (*wipe)(uint8_t *work);
} Sha1Ns;
EMBED_TABLE_LAYOUT(Sha1Ns, begin, take, finish, hmac_begin, hmac_finish, wipe);

/** @name The entries the table points at.
 *  @brief Nameable so a static const table can name them, and for no other reason. The table is
 *         still the whole surface: call through it.
 *  @{ */
void idemip_sha1_begin(uint8_t *work);
void idemip_sha1_take(uint8_t *work, const uint8_t *msg, size_t len);
const uint8_t *idemip_sha1_finish(uint8_t *work);
void idemip_sha1_hmac_begin(uint8_t *work, const uint8_t *key, size_t len);
const uint8_t *idemip_sha1_hmac_finish(uint8_t *work);
void idemip_sha1_wipe(uint8_t *work);
/** @} */

/**
 * @brief Module namespace.
 *
 * static const, like every other module's, so a call through it resolves to the function it names.
 */
EMBED_TABLE_STORAGE Sha1Ns sha1 EMBED_UNUSED = {
    .begin = idemip_sha1_begin,
    .take = idemip_sha1_take,
    .finish = idemip_sha1_finish,
    .hmac_begin = idemip_sha1_hmac_begin,
    .hmac_finish = idemip_sha1_hmac_finish,
    .wipe = idemip_sha1_wipe,
};

EMBED_END_DECLS

#endif // IDEMIP_SHA1_H
