// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file poly1305.h
 * @brief The Poly1305 authenticator of RFC 8439 sec 2.5.
 *
 * A key is for one message. The begin entry takes the key, the take entry adds octets of the message in parts of any
 * length, and the finish entry closes it.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_CRYPTO_MAC_POLY1305_H
#define IDEMIP_CRYPTO_MAC_POLY1305_H

#include "src/common.h"

#if IDEMIP_ENABLE_CHACHA20_POLY1305

EMBED_BEGIN_DECLS

/** @brief RFC 8439 sec 2.5, the key of 256 bits, in octets. */
#define IDEMIP_POLY1305_KEY_LEN 32u

/** @brief RFC 8439 sec 2.5, the tag of 128 bits, in octets. */
#define IDEMIP_POLY1305_LEN 16u

/** @brief Octets of the working set: the three numbers in five parts, the number s, the block in progress and its
 * count. It must start on IDEMIP_ALIGN, because it has words. */
#define IDEMIP_POLY1305_WORK_BYTES 96u

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * @var Poly1305Ns::begin  start a tag under @p key, IDEMIP_POLY1305_KEY_LEN octets
 * @var Poly1305Ns::take   add @p len octets at @p msg to it
 * @var Poly1305Ns::finish close it. The return is the tag, IDEMIP_POLY1305_LEN octets, in @p work until the next begin
 * or wipe
 * @var Poly1305Ns::wipe   zero the working set, so nothing of the key stays in it
 */
typedef struct
{
    void (*begin)(uint8_t *work, const uint8_t *key);
    void (*take)(uint8_t *work, const uint8_t *msg, size_t len);
    const uint8_t *(*finish)(uint8_t *work);
    void (*wipe)(uint8_t *work);
} Poly1305Ns;
EMBED_TABLE_LAYOUT(Poly1305Ns, begin, take, finish, wipe);

/** @name The entries the table points at.
 *  @{ */
void idemip_poly1305_begin(uint8_t *work, const uint8_t *key);
void idemip_poly1305_take(uint8_t *work, const uint8_t *msg, size_t len);
const uint8_t *idemip_poly1305_finish(uint8_t *work);
void idemip_poly1305_wipe(uint8_t *work);
/** @} */

EMBED_TABLE_STORAGE Poly1305Ns poly1305 EMBED_UNUSED = {
    .begin = idemip_poly1305_begin,
    .take = idemip_poly1305_take,
    .finish = idemip_poly1305_finish,
    .wipe = idemip_poly1305_wipe,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_CHACHA20_POLY1305

#endif // IDEMIP_CRYPTO_MAC_POLY1305_H
