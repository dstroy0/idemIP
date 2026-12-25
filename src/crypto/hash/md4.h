// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file md4.h
 * @brief RFC 1320 MD4, for the NT hash of the NTLM protocol.
 *
 * MD4 is broken, and it is not a hash for a new use. NTLM takes the MD4 digest of a password as its key, and no
 * other hash serves there.
 *
 * The caller hands a working set of IDEMIP_MD4_WORK_BYTES. Begin starts a digest, take adds octets to it, and finish
 * closes it. The message can come in parts of any length.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_CRYPTO_HASH_MD4_H
#define IDEMIP_CRYPTO_HASH_MD4_H

#include "src/common.h"

#if IDEMIP_ENABLE_MD4

EMBED_BEGIN_DECLS

/** @brief The 128-bit message digest of RFC 1320 sec 1, in octets. */
#define IDEMIP_MD4_LEN 16u

/** @brief The 16-word block of RFC 1320 sec 3.4, in octets. */
#define IDEMIP_MD4_BLOCK 64u

/**
 * @brief Octets of the working set: the message length, the four state words, the digest and the block in progress.
 *
 * The working set must start on IDEMIP_ALIGN, because it has words.
 */
#define IDEMIP_MD4_WORK_BYTES (8u + (2u * IDEMIP_MD4_LEN) + IDEMIP_MD4_BLOCK)

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * @var Md4Ns::begin  start a digest
 * @var Md4Ns::take   add @p len octets at @p msg to it
 * @var Md4Ns::finish close it. The return is the digest, IDEMIP_MD4_LEN octets in the order of the wire, in @p work
 *                    until the next begin or wipe
 * @var Md4Ns::wipe   zero the working set, so nothing of a password is left in it
 */
typedef struct
{
    void (*begin)(uint8_t *work);
    void (*take)(uint8_t *work, const uint8_t *msg, size_t len);
    const uint8_t *(*finish)(uint8_t *work);
    void (*wipe)(uint8_t *work);
} Md4Ns;
EMBED_TABLE_LAYOUT(Md4Ns, begin, take, finish, wipe);

/** @name The entries the table points at.
 *  @brief Nameable so a static const table can name them, and for no other reason. The table is the surface.
 *  @{ */
void idemip_md4_begin(uint8_t *work);
void idemip_md4_take(uint8_t *work, const uint8_t *msg, size_t len);
const uint8_t *idemip_md4_finish(uint8_t *work);
void idemip_md4_wipe(uint8_t *work);
/** @} */

/**
 * @brief Module namespace.
 *
 * static const, like every other module's, so a call through it resolves to the function it names.
 */
EMBED_TABLE_STORAGE Md4Ns md4 EMBED_UNUSED = {
    .begin = idemip_md4_begin,
    .take = idemip_md4_take,
    .finish = idemip_md4_finish,
    .wipe = idemip_md4_wipe,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_MD4

#endif // IDEMIP_CRYPTO_HASH_MD4_H
