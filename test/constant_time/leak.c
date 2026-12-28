// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Two leaks that the build of IDEMIP_CONSTANT_TIME must report. With no word on the command line the program looks for
// a secret octet in a table, and the secret decides the address. With one word it stops at the first octet that
// differs, and the secret decides a branch. CTest fails where the sanitizer gives no report.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "support/secret.h"

static volatile embed_u8 g_sink;

int main(int count, char **words)
{
    static const embed_u8 table[4] = {3u, 1u, 0u, 2u};
    static const embed_u8 guess[4] = {1u, 2u, 3u, 0u};
    embed_u8 key[4] = {1u, 2u, 0u, 3u};
    (void)words;
    secret_mark(key, EMBED_SIZEOF(key));
    if (count == 1)
    {
        g_sink = table[key[0]];
        return 0;
    }
    for (embed_word at = 0u; at < EMBED_SIZEOF(key); at++)
    {
        if (key[at] != guess[at])
        {
            return 0;
        }
        g_sink = guess[at];
    }
    return 0;
}
