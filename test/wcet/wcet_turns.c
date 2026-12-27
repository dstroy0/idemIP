// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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

static uint64_t g_turns[LOOPS_MAX];
static uint64_t g_top[LOOPS_MAX];
static embed_bool g_over[LOOPS_MAX];

void wcet_turn(uint32_t loop, uint64_t turns, uint64_t top)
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

size_t wcet_size(uint32_t loop, uint64_t top, size_t size)
{
    // A size of 0 is a call too, so the row counts from 1.
    wcet_turn(loop, (uint64_t)size + 1u, top + 1u);
    return size;
}

static size_t put_number(char *out, uint64_t value, char end)
{
    char digits[20];
    size_t count = 0u;
    do
    {
        digits[count] = (char)('0' + (value % 10u));
        count++;
        value /= 10u;
    } while (value != 0u);
    for (size_t i = 0u; i < count; i++)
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
    if (idemip_os_variable(variable, name, sizeof name) <= 0)
    {
        return;
    }
    size_t len = 0u;
    for (uint32_t i = 0u; i < LOOPS_MAX; i++)
    {
        if (g_turns[i] != 0u)
        {
            len += put_number(text + len, i, ' ');
            len += put_number(text + len, g_turns[i], ' ');
            len += put_number(text + len, g_top[i], '\n');
        }
    }
    const intptr_t out = idemip_os_open(name, IDEMIP_OS_WRITE);
    if (out < 0 || idemip_os_file_write(out, text, (uint32_t)len) != (int32_t)len)
    {
        idemip_os_crash();
    }
    idemip_os_close(out);
}
