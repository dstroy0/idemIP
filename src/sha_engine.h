// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sha_engine.h
 * @brief The table of a hash accelerator, which the program defines where IDEMIP_SHA_ENGINE is 1.
 *
 * An accelerator does one step: it compresses blocks of the message into the hash words. A call has a cost of its
 * own, such as a lock. Thus the hash modules give the whole blocks of a message in one call. The padding, the
 * partial block and the digest stay in the hash modules. Thus the accelerator and the software rounds give the
 * same digest.
 *
 * Where IDEMIP_SHA_ENGINE is 0, the software rounds do that step and this file declares nothing. Where it is 1,
 * the library has no software rounds, and the link fails in a program that does not define the table.
 */

#ifndef IDEMIP_SHA_ENGINE_H
#define IDEMIP_SHA_ENGINE_H

#include "src/common.h"

#if IDEMIP_SHA_ENGINE

EMBED_BEGIN_DECLS

/**
 * @brief The compression of each hash, by the accelerator.
 *
 * Each entry takes @p blocks blocks, one behind the other, and it gets at least one. The blocks have the byte order of
 * the message, and they start at any address.
 *
 * @var ShaEngine::block1   compress the blocks of 64 octets at @p block into the five words at @p state, FIPS 180-4
 *                          sec 6.1.2. SHA-1 uses it.
 * @var ShaEngine::block256 compress the blocks of 64 octets at @p block into the eight words at @p state, FIPS 180-4
 *                          sec 6.2.2. SHA-256 and SHA-224 use it. Each word is a number in the byte order of the
 *                          processor.
 * @var ShaEngine::block512 compress the blocks of 128 octets at @p block into the eight 64-bit words at @p state,
 *                          FIPS 180-4 sec 6.4.2. SHA-512, SHA-384, SHA-512/224 and SHA-512/256 use it. A 64-bit word
 * has its stored form, which starts on the alignment of a 32-bit word.
 */
typedef struct
{
    void (*block1)(embed_u32 *state, const embed_u8 *block, embed_word blocks);
    void (*block256)(embed_u32 *state, const embed_u8 *block, embed_word blocks);
    void (*block512)(embed_stored_u64 *state, const embed_u8 *block, embed_word blocks);
} ShaEngine;
EMBED_TABLE_LAYOUT(ShaEngine, block1, block256, block512);

/** @brief The accelerator of the program. The program defines this table, and each entry of it is a function. */
extern const ShaEngine idemip_sha_engine;

EMBED_END_DECLS

#endif // IDEMIP_SHA_ENGINE

#endif // IDEMIP_SHA_ENGINE_H
