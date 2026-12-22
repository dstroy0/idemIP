// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file md5.h
 * @brief RFC 1321 MD5 and the RFC 2104 HMAC over it, for a protocol whose RFC names them.
 *
 * RFC 6704 sec 3.1.2 gives the Forcerenew Nonce Authentication protocol one algorithm, HMAC-MD5. MD5 is
 * not a PRF for a new use: every keyed generator in the stack takes @ref sha256.h.
 *
 * The caller hands a working set of IDEMIP_MD5_WORK_BYTES. Begin starts a digest, take adds octets to it,
 * and finish closes it. The hmac_begin entry and the hmac_finish entry replace the first and the last to
 * give the HMAC of the same octets. The message can come in parts of any length.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_MD5_H
#define IDEMIP_MD5_H

#include "src/common.h"

EMBED_BEGIN_DECLS

/** @brief RFC 1321 sec 3: "The algorithm takes as input a message of arbitrary length and produces as output a
 *         128-bit "fingerprint" or "message digest" of the input", in octets. */
#define IDEMIP_MD5_LEN 16u

/** @brief The 16-word block of RFC 1321 sec 3.4, in octets, which is also the B of RFC 2104 sec 2. */
#define IDEMIP_MD5_BLOCK 64u

/**
 * @brief Octets of the working set: the message length, the four state words, the state behind the outer
 *        key of an HMAC, the digest and the block in progress.
 *
 * The working set must start on IDEMIP_ALIGN, because the state is read as words.
 */
#define IDEMIP_MD5_WORK_BYTES (8u + (3u * IDEMIP_MD5_LEN) + IDEMIP_MD5_BLOCK)

/**
 * @brief Dispatch table. Addressed by offset, so the layout is asserted below.
 *
 * @var Md5Ns::begin       start a digest
 * @var Md5Ns::take        add @p len octets at @p msg to it
 * @var Md5Ns::finish      close it. The return is the digest, IDEMIP_MD5_LEN octets in the order of the
 *                         wire, in @p work until the next begin or wipe
 * @var Md5Ns::hmac_begin  start an RFC 2104 HMAC under @p key, of any length
 * @var Md5Ns::hmac_finish close it, with the return of finish
 * @var Md5Ns::wipe        zero the working set, so nothing of a key is left in it
 */
typedef struct
{
    void (*begin)(uint8_t *work);
    void (*take)(uint8_t *work, const uint8_t *msg, size_t len);
    const uint8_t *(*finish)(uint8_t *work);
    void (*hmac_begin)(uint8_t *work, const uint8_t *key, size_t len);
    const uint8_t *(*hmac_finish)(uint8_t *work);
    void (*wipe)(uint8_t *work);
} Md5Ns;
EMBED_TABLE_LAYOUT(Md5Ns, begin, take, finish, hmac_begin, hmac_finish, wipe);

/** @name The entries the table points at.
 *  @brief Nameable so a static const table can name them, and for no other reason. The table is
 *         still the whole surface: call through it.
 *  @{ */
void idemip_md5_begin(uint8_t *work);
void idemip_md5_take(uint8_t *work, const uint8_t *msg, size_t len);
const uint8_t *idemip_md5_finish(uint8_t *work);
void idemip_md5_hmac_begin(uint8_t *work, const uint8_t *key, size_t len);
const uint8_t *idemip_md5_hmac_finish(uint8_t *work);
void idemip_md5_wipe(uint8_t *work);
/** @} */

/**
 * @brief Module namespace.
 *
 * static const, like every other module's, so a call through it resolves to the function it names.
 */
EMBED_TABLE_STORAGE Md5Ns md5 EMBED_UNUSED = {
    .begin = idemip_md5_begin,
    .take = idemip_md5_take,
    .finish = idemip_md5_finish,
    .hmac_begin = idemip_md5_hmac_begin,
    .hmac_finish = idemip_md5_hmac_finish,
    .wipe = idemip_md5_wipe,
};

EMBED_END_DECLS

#endif // IDEMIP_MD5_H
