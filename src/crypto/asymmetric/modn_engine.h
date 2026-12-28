// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file modn_engine.h
 * @brief The table of a big-number accelerator, which the program defines where IDEMIP_MODN_ENGINE is 1.
 *
 * An accelerator does one step: the product of two numbers modulo a third one, in the form of Montgomery. The powers,
 * the points and the signatures stay in their modules. Thus the accelerator and the software product give the same
 * result.
 *
 * Where IDEMIP_MODN_ENGINE is 0, the software product does that step and this file declares nothing. Where it is 1, the
 * library has no software product, and the link fails in a program that does not define the table.
 */

#ifndef IDEMIP_CRYPTO_ASYMMETRIC_MODN_ENGINE_H
#define IDEMIP_CRYPTO_ASYMMETRIC_MODN_ENGINE_H

#include "src/common.h"

#if IDEMIP_MODN_ENGINE

#include "src/crypto/asymmetric/modn.h" // the modulus

EMBED_BEGIN_DECLS

/**
 * @brief The product of two numbers modulo a third one, by the accelerator.
 *
 * @var ModnEngine::begin start a number of products. The module calls it one time in front of them, and end behind
 * them.
 * @var ModnEngine::mul   write left * right / 2^(32 * words) modulo the modulus at @p out, less than the modulus. Each
 *                        number has the words of the modulus, with the low one first. @p out can be an input. The time
 *                        must not depend on the numbers.
 * @var ModnEngine::end   the products are at their end, so another user can have the accelerator
 */
typedef struct
{
    void (*begin)(void);
    void (*mul)(embed_u32 *out, const embed_u32 *left, const embed_u32 *right, const ModnModulus *modulus);
    void (*end)(void);
} ModnEngine;
EMBED_TABLE_LAYOUT(ModnEngine, begin, mul, end);

/** @brief The accelerator of the program. The program defines this table, and each entry is a function. */
extern const ModnEngine idemip_modn_engine;

EMBED_END_DECLS

#endif // IDEMIP_MODN_ENGINE

#endif // IDEMIP_CRYPTO_ASYMMETRIC_MODN_ENGINE_H
