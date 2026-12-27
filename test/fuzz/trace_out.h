// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file trace_out.h
 * @brief What a harness saw the library do, as lines of text.
 *
 * test/verify/verify.py compares the lines of each compiler. A line is a name and the octets in hex. No line has an
 * address, a size of a struct or an octet of padding, because those differ between two compilers with no fault.
 *
 * With a fuzzer behind the harness, a record is nothing.
 */

#ifndef IDEMIP_TEST_FUZZ_TRACE_OUT_H
#define IDEMIP_TEST_FUZZ_TRACE_OUT_H

#include "support/idemip_os.h"

#ifdef IDEMIP_FUZZ_STANDALONE

static int fuzz_traced;

static inline void fuzz_trace_octets(const char *name, embed_word name_len, const embed_u8 *octets, embed_word len)
{
    static const char digit[] = "0123456789abcdef";
    static char line[256];
    if (!fuzz_traced)
    {
        return;
    }
    embed_word at = 0u;
    for (; at < name_len; at++)
    {
        line[at] = name[at];
    }
    line[at] = ' ';
    at++;
    for (embed_word index = 0u; index < len; index++)
    {
        line[at] = digit[octets[index] >> 4];
        line[at + 1u] = digit[octets[index] & 15u];
        at += 2u;
        if (at > EMBED_SIZEOF(line) - 4u)
        {
            (void)idemip_os_write(IDEMIP_OS_OUT, line, at);
            at = 0u;
        }
    }
    line[at] = '\n';
    (void)idemip_os_write(IDEMIP_OS_OUT, line, at + 1u);
}

static inline void fuzz_trace_value(const char *name, embed_word name_len, embed_u32 value)
{
    // Explicit casts narrow each octet of the word
    const embed_u8 octets[4] = {(embed_u8)(value >> 24), (embed_u8)(value >> 16), (embed_u8)(value >> 8),
                                (embed_u8)value};
    fuzz_trace_octets(name, name_len, octets, EMBED_SIZEOF(octets));
}

#define FUZZ_TRACE(name_, octets_, len_) fuzz_trace_octets((name_), EMBED_SIZEOF(name_) - 1u, (octets_), (len_))
#define FUZZ_VALUE(name_, value_) fuzz_trace_value((name_), EMBED_SIZEOF(name_) - 1u, (embed_u32)(value_))

#else

#define FUZZ_TRACE(name_, octets_, len_) ((void)0)
#define FUZZ_VALUE(name_, value_) ((void)0)

#endif

#endif // IDEMIP_TEST_FUZZ_TRACE_OUT_H
