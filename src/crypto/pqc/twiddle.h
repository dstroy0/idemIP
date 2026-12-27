// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file twiddle.h
 * @brief The load of a twiddle constant, for the transforms of ML-KEM and ML-DSA.
 *
 * A fault that changes a twiddle constant leaves a transform with an answer of the usual shape, and that answer can
 * give a secret key or a forged signature (Ravi and others, IACR ePrint 2022/824). With IDEMIP_ENABLE_TWIDDLE_CHECK,
 * each entry of the two modules makes this proof again at the time of use:
 *
 *   - The modulus is prime. One exponentiation of a witness gives -1, which is the theorem of Proth.
 *   - Each twiddle is the right one. The root of the standard is at one place, the squares of it go down to -1, which
 * is the double exponentiation that gives its order, and each other place has a product of two places. One table obeys
 *     each equation, and each twiddle costs one product.
 *
 * The check reads the same variable that the butterflies read. Thus it sees a fault of the load, and not only a fault
 * of the table. An entry that finds a fault clears its output and returns EMBED_FALSE.
 *
 * theory/twiddle_constants has the proof of the two theorems and of the two tables, in Lean.
 */

#ifndef IDEMIP_CRYPTO_PQC_TWIDDLE_H
#define IDEMIP_CRYPTO_PQC_TWIDDLE_H

#include "src/common.h"

/**
 * @brief The number at @p at_, a pointer to a const volatile number.
 *
 * A suite defines this before it includes a module, and gives a wrong number for one load.
 */
#ifndef IDEMIP_TWIDDLE_LOAD
#define IDEMIP_TWIDDLE_LOAD(at_) (*(at_))
#endif

/**
 * @brief The twiddle at @p at_ of the type @p type_.
 *
 * The compiler knows the table, and without volatile it can take the check out as a thing that is always true.
 */
#if IDEMIP_ENABLE_TWIDDLE_CHECK
#define IDEMIP_TWIDDLE(type_, at_) IDEMIP_TWIDDLE_LOAD((const volatile type_ *)(at_))
#else
#define IDEMIP_TWIDDLE(type_, at_) (*(at_))
#endif

#endif // IDEMIP_CRYPTO_PQC_TWIDDLE_H
