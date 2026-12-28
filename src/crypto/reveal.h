// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file reveal.h
 * @brief Tells MemorySanitizer that a value which came from a secret is public, or that it is still a secret.
 *
 * The build option IDEMIP_CONSTANT_TIME marks each key and each message as secret, and a branch on a marked value stops
 * the program. The verdict of a tag comes from a secret, and the caller gets it. Thus a branch on it shows nothing that
 * the caller does not know. A module names such a value here, in front of its branch. In each other build the call does
 * nothing.
 */

#ifndef IDEMIP_CRYPTO_REVEAL_H
#define IDEMIP_CRYPTO_REVEAL_H

#include "src/common.h"

#if defined(__has_feature)
#if __has_feature(memory_sanitizer)
#define IDEMIP_REVEAL_FOLLOWED 1
#endif
#endif
#ifndef IDEMIP_REVEAL_FOLLOWED
#define IDEMIP_REVEAL_FOLLOWED 0
#endif

#if IDEMIP_REVEAL_FOLLOWED
// The interface of the sanitizer, which the compiler links.
void __msan_poison(const volatile void *at, embed_word size);
void __msan_unpoison(const volatile void *at, embed_word size);
__INTPTR_TYPE__ __msan_test_shadow(const volatile void *at, embed_word size);
#endif

EMBED_BEGIN_DECLS

/** @brief The @p size octets at @p at are public. */
EMBED_INLINE void idemip_reveal(const volatile void *at, embed_word size)
{
#if IDEMIP_REVEAL_FOLLOWED
    __msan_unpoison(at, size);
#else
    (void)at;
    (void)size;
#endif
}

/**
 * @brief The @p size octets at @p to are a secret where one of the @p from_size octets at @p from is.
 *
 * MemorySanitizer does not carry a mark into the high part of a product. A modular product has that part alone, and
 * it gives its mark on here.
 */
EMBED_INLINE void idemip_follow(const volatile void *to, embed_word size, const volatile void *from,
                                embed_word from_size)
{
#if IDEMIP_REVEAL_FOLLOWED
    if (__msan_test_shadow(from, from_size) >= 0)
    {
        __msan_poison(to, size);
    }
#else
    (void)to;
    (void)size;
    (void)from;
    (void)from_size;
#endif
}

EMBED_END_DECLS

#endif // IDEMIP_CRYPTO_REVEAL_H
