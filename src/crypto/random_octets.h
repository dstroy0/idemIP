// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file random_octets.h
 * @brief The function of the program that gives random octets to a key generation and to a signature.
 */

#ifndef IDEMIP_CRYPTO_RANDOM_OCTETS_H
#define IDEMIP_CRYPTO_RANDOM_OCTETS_H

#include "src/common.h"

EMBED_BEGIN_DECLS

/**
 * @brief Write @p len random octets at @p out. The return is EMBED_FALSE where the source has none.
 *
 * The octets must come from a generator of SP 800-90A with 128 bits of security strength or more, as hmac_drbg.h has.
 */
typedef embed_bool (*RandomOctets)(embed_u8 *out, embed_word len);

EMBED_END_DECLS

#endif // IDEMIP_CRYPTO_RANDOM_OCTETS_H
