// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The most turns of each loop, for the build whose src/ has the counters of tools/dev_env/wcet_count.py.
//
// The end of the program writes one line for each loop that ran: its number, its most turns, and its ceiling. A turn
// over the ceiling stays, with the ceiling of that moment.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "wcet/wcet_turns.h"
#include "support/idemip_os.h"

#define LOOPS_MAX 4096u
#define TEXT_BYTES (LOOPS_MAX * 64u)

static embed_u64 g_turns[LOOPS_MAX];
static embed_u64 g_top[LOOPS_MAX];
static embed_bool g_over[LOOPS_MAX];

extern unsigned long long g_wcet_mmgr; // the turns of each loop of MMgr since the program began, which MMgr counts
static embed_u64 g_total;              // the same for the loops of the library

static void note(embed_u32 loop, embed_u64 turns, embed_u64 top)
{
    if (loop >= LOOPS_MAX)
    {
        idemip_os_crash();
    }
    const embed_bool over = (embed_bool)(turns > top);
    // A turn over its ceiling goes ahead of each one that is not.
    if ((over && !g_over[loop]) || (over == g_over[loop] && turns >= g_turns[loop]))
    {
        g_turns[loop] = turns;
        g_top[loop] = top;
        g_over[loop] = over;
    }
}

void wcet_turn(embed_u32 loop, embed_u64 turns, embed_u64 top)
{
    g_total++;
    note(loop, turns, top);
}

static embed_u64 g_longer; // the lengths of more than one message since the program began

embed_word wcet_size(embed_u32 loop, embed_u64 top, embed_word size)
{
    g_longer += (size > IDEMIP_MESSAGE_BYTES) ? 1u : 0u;
    // A size of 0 is a call too, so the row counts from 1.
    note(loop, (embed_u64)size + 1u, top + 1u);
    return size;
}

embed_word wcet_part(embed_u32 loop, embed_u64 top, embed_word size, embed_u64 *sum)
{
    *sum += size;
    g_longer += (*sum > IDEMIP_MESSAGE_BYTES) ? 1u : 0u;
    note(loop, *sum + 1u, top + 1u);
    return size;
}

static embed_u64 g_shared[LOOPS_MAX];
static embed_bool g_shares[LOOPS_MAX];

embed_u32 wcet_share(embed_u32 loop)
{
    if (loop >= LOOPS_MAX)
    {
        idemip_os_crash();
    }
    // No function calls itself, so one call of it is open at a time.
    g_shares[loop] = EMBED_TRUE;
    g_shared[loop] = 0u;
    return loop;
}

void wcet_share_end(const embed_u32 *loop)
{
    g_shares[*loop] = EMBED_FALSE;
}

void wcet_shared(embed_u32 loop, embed_u64 top)
{
    if (g_shares[loop])
    {
        g_shared[loop]++;
        note(loop, g_shared[loop], top);
    }
}

static embed_u64 g_most[LOOPS_MAX];

embed_u32 wcet_most_begin(embed_u32 loop, embed_u64 top)
{
    g_most[wcet_share(loop)] = top;
    return loop;
}

void wcet_most(embed_u32 loop)
{
    wcet_shared(loop, g_most[loop]);
}

embed_word wcet_octets(embed_u32 loop, embed_word size)
{
    if (g_shares[loop])
    {
        g_shared[loop] += size;
        // A longer message is the matter of the caller that gives it, as in wcet_entry_end.
        g_longer += (g_shared[loop] > IDEMIP_MESSAGE_BYTES) ? 1u : 0u;
        note(loop, g_shared[loop] + 1u, g_most[loop] + 1u);
    }
    return size;
}

WcetEntry wcet_entry_begin(embed_u32 loop, embed_u64 top, embed_bool any)
{
    return (WcetEntry){.loop = loop, .begin = g_total + g_wcet_mmgr, .top = top, .longer = g_longer, .any = any};
}

void wcet_entry_end(const WcetEntry *entry)
{
    if (!entry->any && g_longer != entry->longer)
    {
        return;
    }
    // A call with no turn is a call too, so the row counts from 1.
    note(entry->loop, ((g_total + g_wcet_mmgr) - entry->begin) + 1u, entry->top + 1u);
}

embed_u64 wcet_stream(embed_u64 fixed, embed_u64 each, embed_u64 chunk, embed_u64 octets)
{
    return fixed + (((octets + chunk - 1u) / chunk) * each);
}

static embed_word put_number(char *out, embed_u64 value, char end)
{
    char digits[20];
    embed_word count = 0u;
    do
    {
        digits[count] = (char)('0' + (value % 10u));
        count++;
        value /= 10u;
    } while (value != 0u);
    for (embed_word i = 0u; i < count; i++)
    {
        out[i] = digits[count - 1u - i];
    }
    out[count] = end;
    return count + 1u;
}

__attribute__((destructor)) static void wcet_turns_end(void)
{
    static const char variable[32] = "IDEMIP_WCET_TURNS";
    static char text[TEXT_BYTES];
    char name[512];
    if (idemip_os_variable(variable, name, EMBED_SIZEOF(name)) <= 0)
    {
        return;
    }
    embed_word len = 0u;
    for (embed_u32 i = 0u; i < LOOPS_MAX; i++)
    {
        if (g_turns[i] != 0u)
        {
            len += put_number(text + len, i, ' ');
            len += put_number(text + len, g_turns[i], ' ');
            len += put_number(text + len, g_top[i], '\n');
        }
    }
    const IdemIpOsHandle out = idemip_os_open(name, IDEMIP_OS_WRITE);
    if (out < 0 || idemip_os_file_write(out, text, (embed_u32)len) != (embed_i32)len)
    {
        idemip_os_crash();
    }
    idemip_os_close(out);
}
