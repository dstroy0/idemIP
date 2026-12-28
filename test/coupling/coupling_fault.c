// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// One fault for each run, for the build whose src/ has the places of tools/dev_env/coupling.py.
//
// IDEMIP_COUPLING_FAULT has the kind of the fault and its place: "z12" makes value 12 zero, "f12" turns its lowest bit
// over, and "i12" turns each bit over. A null pointer gets the address of octets that nobody gave. With no such
// variable the program has no fault.
//
// IDEMIP_COUPLING_SEEN names a file. The end of the program writes how many values went through a place, and then the
// number of each such place. IDEMIP_COUPLING_LIMIT has the most values of one run. A run that goes over it ends with
// the code 97, so a loop with no end stops at the same turn on each machine.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "coupling/coupling_fault.h"
#include "support/idemip_os.h"

#if defined(__linux__)
#include <sys/prctl.h>
#endif

#define PLACES_MAX 16384u
#define DIGITS_MAX 10u
#define NO_PLACE 0xFFFFFFFFu
#define OVER_LIMIT 97

static embed_bool g_seen[PLACES_MAX];
static embed_u32 g_place = NO_PLACE;
static char g_kind;
static embed_u32 g_values;
static embed_u32 g_limit;

static embed_u32 number_of(const char *text)
{
    embed_u32 value = 0u;
    for (const char *at = text; *at >= '0' && *at <= '9'; at++)
    {
        value = (value * 10u) + (embed_u32)(*at - '0');
    }
    return value;
}

__attribute__((constructor)) static void coupling_begin(void)
{
    static const char fault[32] = "IDEMIP_COUPLING_FAULT";
    static const char limit[32] = "IDEMIP_COUPLING_LIMIT";
    char text[32];
    if (idemip_os_variable(limit, text, EMBED_SIZEOF(text)) > 0)
    {
        g_limit = number_of(text);
    }
    if (idemip_os_variable(fault, text, EMBED_SIZEOF(text)) <= 1)
    {
        return;
    }
#if defined(__linux__)
    // Many faults stop the program, and nobody reads an image of its memory.
    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
    g_kind = text[0];
    g_place = number_of(text + 1);
}

embed_bool coupling_here(embed_u32 place)
{
    if (place >= PLACES_MAX)
    {
        idemip_os_crash();
    }
    g_seen[place] = EMBED_TRUE;
    g_values++;
    if (g_limit != 0u && g_values > g_limit)
    {
        idemip_os_end(OVER_LIMIT);
    }
    return (embed_bool)(place == g_place);
}

void coupling_spoil(void *value, embed_word size, embed_bool pointer)
{
    static embed_u8 nobody[256];
    embed_u8 *const octets = (embed_u8 *)value;
    if (g_kind == 'f' && pointer)
    {
        void **const at = (void **)value;
        *at = (*at == EMBED_NULL) ? nobody : *at;
        return;
    }
    if (g_kind == 'f')
    {
        octets[0] ^= 1u;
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

// One number and the end of its line. The return is its octets.
static embed_word put_number(char *out, embed_u32 value)
{
    char digits[DIGITS_MAX];
    embed_word count = 0u;
    for (embed_u32 left = value; count == 0u || left != 0u; left /= 10u)
    {
        digits[count] = (char)('0' + (left % 10u));
        count++;
    }
    for (embed_word i = 0u; i < count; i++)
    {
        out[i] = digits[count - 1u - i];
    }
    out[count] = '\n';
    return count + 1u;
}

__attribute__((destructor)) static void coupling_end(void)
{
    static const char variable[32] = "IDEMIP_COUPLING_SEEN";
    static char text[(PLACES_MAX + 1u) * (DIGITS_MAX + 1u)];
    char name[512];
    if (idemip_os_variable(variable, name, EMBED_SIZEOF(name)) <= 0)
    {
        return;
    }
    embed_word len = put_number(text, g_values);
    for (embed_u32 i = 0u; i < PLACES_MAX; i++)
    {
        if (g_seen[i])
        {
            len += put_number(text + len, i);
        }
    }
    const IdemIpOsHandle out = idemip_os_open(name, IDEMIP_OS_WRITE);
    if (out < 0 || idemip_os_file_write(out, text, (embed_u32)len) != (embed_i32)len)
    {
        idemip_os_crash();
    }
    idemip_os_close(out);
}
