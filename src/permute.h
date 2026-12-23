// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file permute.h
 * @brief A keyed permutation of the numbers of 2 to 32 bits, which turns a counter into an unpredictable identifier.
 *
 * RFC 9416 sec 4 names a common flaw of numeric identifiers: "employing trivial algorithms (e.g., global counters)
 * that result in predictable identifiers". A counter under a permutation keeps the one good property of a counter: no
 * value comes back before the count does.
 *
 * The permutation is the Feistel structure of FF1, NIST SP 800-38G sec 5.1: ten rounds, two halves that differ by one
 * bit for an odd width, and a tweak. The round function is SHA-256 (FIPS 180-4) in place of its AES. SP 800-38G
 * Appendix A requires 100 values or more, and asks for one million. Appendix C has the tweak make up for a small
 * width: the same key with another tweak is another permutation.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_PERMUTE_H
#define IDEMIP_PERMUTE_H

#include "src/common.h"
#include "src/sha256.h"

EMBED_BEGIN_DECLS

/** @brief Octets of the key, 128 bits. */
#define IDEMIP_PERMUTE_KEY_BYTES 16u

/** @brief Octets of the input of one round: its number, the width, a half, the tweak and the key, on IDEMIP_ALIGN. */
#define IDEMIP_PERMUTE_BLOCK_BYTES 24u

/** @brief Octets of the work region: the input of a round, then the hash. It must start on IDEMIP_ALIGN. */
#define IDEMIP_PERMUTE_WORK_BYTES (IDEMIP_PERMUTE_BLOCK_BYTES + IDEMIP_SHA256_WORK_BYTES)

/**
 * @brief What the permutation takes.
 *
 * @var IdemIpPermuteArgs::work  the work region, IDEMIP_PERMUTE_WORK_BYTES octets. The call leaves it at zero.
 * @var IdemIpPermuteArgs::key   the key, IDEMIP_PERMUTE_KEY_BYTES unpredictable octets (RFC 4086)
 * @var IdemIpPermuteArgs::tweak the tweak, which need not be secret
 * @var IdemIpPermuteArgs::value the value, below 2^width
 * @var IdemIpPermuteArgs::width the bits of the value, 2 to 32
 */
typedef struct
{
    uint8_t *work;
    const uint8_t *key;
    uint32_t tweak;
    uint32_t value;
    uint8_t width;
} IdemIpPermuteArgs;

/**
 * @brief Dispatch table. Addressed by offset, so the layout is asserted below.
 *
 * @var IdemIpPermuteNs::forward the place of the value in the permutation, below 2^width
 */
typedef struct
{
    uint32_t (*forward)(const IdemIpPermuteArgs *args);
} IdemIpPermuteNs;
EMBED_TABLE_LAYOUT(IdemIpPermuteNs, forward);

/** @name The entry the table points at.
 *  @brief Nameable so a static const table can name it, and for no other reason. The table is the surface.
 *  @{ */
uint32_t idemip_permute_forward(const IdemIpPermuteArgs *args);
/** @} */

EMBED_TABLE_STORAGE IdemIpPermuteNs permute EMBED_UNUSED = {.forward = idemip_permute_forward};

EMBED_END_DECLS

#endif // IDEMIP_PERMUTE_H
