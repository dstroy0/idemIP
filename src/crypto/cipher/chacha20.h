// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file chacha20.h
 * @brief The ChaCha20 cipher of RFC 8439 sec 2.4, and its first form with a nonce of 64 bits.
 *
 * RFC 8439 has a counter of 32 bits and a nonce of 96 bits. The first form has 64 bits for each of the two, and OpenSSH
 * uses it. The length of the nonce tells which one a caller has.
 *
 * No table and no branch depends on the key or on the data.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_CRYPTO_CIPHER_CHACHA20_H
#define IDEMIP_CRYPTO_CIPHER_CHACHA20_H

#include "src/common.h"

#if IDEMIP_ENABLE_CHACHA20_POLY1305

EMBED_BEGIN_DECLS

/** @brief RFC 8439 sec 2.4, the key of 256 bits, in octets. */
#define IDEMIP_CHACHA20_KEY_LEN 32u

/** @brief RFC 8439 sec 2.4, the nonce of 96 bits, in octets. */
#define IDEMIP_CHACHA20_NONCE_LEN 12u

/** @brief The nonce of the first form, 64 bits, in octets. */
#define IDEMIP_CHACHA20_NONCE64_LEN 8u

/** @brief RFC 8439 sec 2.3, the block of the key stream, in octets. */
#define IDEMIP_CHACHA20_BLOCK 64u

/** @brief Octets of the working set: the state, the state of the rounds, the key stream, the length of the nonce and a
 * pad. It must start on IDEMIP_ALIGN, because it has words. */
#define IDEMIP_CHACHA20_WORK_BYTES ((3u * IDEMIP_CHACHA20_BLOCK) + 8u)

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * @var Chacha20Ns::key   take the key, IDEMIP_CHACHA20_KEY_LEN octets, and the nonce of @p nonce_len octets, 12 or 8.
 * It returns EMBED_FALSE for another length.
 * @var Chacha20Ns::crypt add the key stream from the block @p counter to @p len octets at @p in, and write them at @p
 * out. The two can be the same address. It returns EMBED_FALSE, and writes nothing, where a counter of 32 bits does not
 * have so many blocks.
 * @var Chacha20Ns::wipe  zero the working set, so nothing of the key stays in it
 */
typedef struct
{
    embed_bool (*key)(uint8_t *work, const uint8_t *key, const uint8_t *nonce, size_t nonce_len);
    embed_bool (*crypt)(uint8_t *work, uint64_t counter, const uint8_t *in, uint8_t *out, size_t len);
    void (*wipe)(uint8_t *work);
} Chacha20Ns;
EMBED_TABLE_LAYOUT(Chacha20Ns, key, crypt, wipe);

/** @name The entries the table points at.
 *  @{ */
embed_bool idemip_chacha20_key(uint8_t *work, const uint8_t *key, const uint8_t *nonce, size_t nonce_len);
embed_bool idemip_chacha20_crypt(uint8_t *work, uint64_t counter, const uint8_t *in, uint8_t *out, size_t len);
void idemip_chacha20_wipe(uint8_t *work);
/** @} */

EMBED_TABLE_STORAGE Chacha20Ns chacha20 EMBED_UNUSED = {
    .key = idemip_chacha20_key,
    .crypt = idemip_chacha20_crypt,
    .wipe = idemip_chacha20_wipe,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_CHACHA20_POLY1305

#endif // IDEMIP_CRYPTO_CIPHER_CHACHA20_H
