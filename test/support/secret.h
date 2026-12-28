// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
/**
 * @file secret.h
 * @brief Marks octets as secret, so that MemorySanitizer reports each branch and each address that depends on them.
 *
 * MemorySanitizer follows each bit that has no value yet. It stops the program where such a bit decides a branch or an
 * address. A key that has this mark is the same to it: the arithmetic carries the mark, and a branch on it is a report.
 * The build option IDEMIP_CONSTANT_TIME turns it on. In each other build a mark does nothing.
 */

#ifndef IDEMIP_TEST_SECRET_H
#define IDEMIP_TEST_SECRET_H

#include "src/common.h"

#if defined(__has_feature)
#if __has_feature(memory_sanitizer)
#define SECRET_FOLLOWED 1
#endif
#endif
#ifndef SECRET_FOLLOWED
#define SECRET_FOLLOWED 0
#endif

#if SECRET_FOLLOWED
// The interface of the sanitizer, which the compiler links.
void __msan_poison(const volatile void *at, embed_word size);
void __msan_unpoison(const volatile void *at, embed_word size);
__INTPTR_TYPE__ __msan_test_shadow(const volatile void *at, embed_word size);
#endif

/** @brief Marks @p size octets as secret. */
EMBED_INLINE void secret_mark(const volatile void *at, embed_word size)
{
#if SECRET_FOLLOWED
    __msan_poison(at, size);
#else
    (void)at;
    (void)size;
#endif
}

/** @brief Takes the mark off, for a value that the caller gives out, such as a MAC. */
EMBED_INLINE void secret_reveal(const volatile void *at, embed_word size)
{
#if SECRET_FOLLOWED
    __msan_unpoison(at, size);
#else
    (void)at;
    (void)size;
#endif
}

/**
 * @brief Whether an octet of the span has the mark.
 *
 * A result with no mark did not come from the secret, or something on its way lost the mark. A case with such a result
 * proves nothing. A build that does not follow the marks says true.
 */
EMBED_INLINE embed_bool secret_reached(const volatile void *at, embed_word size)
{
#if SECRET_FOLLOWED
    return (__msan_test_shadow(at, size) >= 0) ? EMBED_TRUE : EMBED_FALSE;
#else
    (void)at;
    (void)size;
    return EMBED_TRUE;
#endif
}

#endif // IDEMIP_TEST_SECRET_H
