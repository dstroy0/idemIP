// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// One fault for each run, for the build whose src/ has the places of tools/dev_env/coupling.py.
//
// IDEMIP_COUPLING_FAULT has the kind of the fault and its place: "z12" makes value 12 zero, and "f12" turns its lowest
// bit over, and "i12" turns each bit over. With no such variable the program has no fault. IDEMIP_COUPLING_SEEN names a
// file, and the end of the program writes the number of each place that a value went through.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "coupling/coupling_fault.h"
#include "support/idemip_os.h"

#if defined(__linux__)
#include <sys/prctl.h>
#endif

#define PLACES_MAX 16384u
#define DIGITS_MAX 6u
#define NO_PLACE 0xFFFFFFFFu

static embed_bool g_seen[PLACES_MAX];
static embed_u32 g_place = NO_PLACE;
static char g_kind;

__attribute__((constructor)) static void coupling_begin(void)
{
    static const char variable[32] = "IDEMIP_COUPLING_FAULT";
    char text[32];
    if (idemip_os_variable(variable, text, EMBED_SIZEOF(text)) <= 1)
    {
        return;
    }
#if defined(__linux__)
    // Many faults stop the program, and nobody reads an image of its memory.
    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
    g_kind = text[0];
    g_place = 0u;
    for (embed_word i = 1u; text[i] >= '0' && text[i] <= '9' && i <= DIGITS_MAX; i++)
    {
        g_place = (g_place * 10u) + (embed_u32)(text[i] - '0');
    }
}

embed_bool coupling_here(embed_u32 place)
{
    if (place >= PLACES_MAX)
    {
        idemip_os_crash();
    }
    g_seen[place] = EMBED_TRUE;
    return (embed_bool)(place == g_place);
}

void coupling_spoil(void *value, embed_word size, embed_bool pointer)
{
    embed_u8 *const octets = (embed_u8 *)value;
    if (g_kind == 'f')
    {
        octets[0] ^= pointer ? 0u : 1u;
        return;
    }
    if (g_kind == 'i' && (pointer || size == 1u))
    {
        return;
    }
    for (embed_word i = 0u; i < size; i++)
    {
        // Explicit cast narrows the octet, which the complement makes an int.
        octets[i] = (g_kind == 'i') ? (embed_u8)~octets[i] : (embed_u8)0u;
    }
}

__attribute__((destructor)) static void coupling_end(void)
{
    static const char variable[32] = "IDEMIP_COUPLING_SEEN";
    static char text[PLACES_MAX * (DIGITS_MAX + 1u)];
    char name[512];
    if (idemip_os_variable(variable, name, EMBED_SIZEOF(name)) <= 0)
    {
        return;
    }
    embed_word len = 0u;
    for (embed_u32 i = 0u; i < PLACES_MAX; i++)
    {
        if (!g_seen[i])
        {
            continue;
        }
        char digits[DIGITS_MAX];
        embed_word count = 0u;
        for (embed_u32 left = i; count == 0u || left != 0u; left /= 10u)
        {
            digits[count] = (char)('0' + (left % 10u));
            count++;
        }
        while (count != 0u)
        {
            count--;
            text[len] = digits[count];
            len++;
        }
        text[len] = '\n';
        len++;
    }
    const IdemIpOsHandle out = idemip_os_open(name, IDEMIP_OS_WRITE);
    if (out < 0 || idemip_os_file_write(out, text, (embed_u32)len) != (embed_i32)len)
    {
        idemip_os_crash();
    }
    idemip_os_close(out);
}
