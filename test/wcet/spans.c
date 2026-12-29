// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
/**
 * @file spans.c
 * @brief The turns of each span function of MMgr against its ceiling, for the build that counts the turns.
 *
 * docs/wcet.md has the turns of MMgr in the bound of each entry, by the ceilings of tools/dev_env/wcet_spans.py. That
 * tool puts a counter into each loop of MMgr, and it writes the ceilings to wcet_spans.h. This program calls each
 * function for each size up to WCET_SPAN_SWEEP, with each of the two spans at each place of a lane. A search and a
 * compare also have their answer at the start, in the middle and at the end.
 *
 * test/ is exempt from the src/ style rules, so this reads as plain host C.
 */
#include "src/idemip.h"
#include "support/idemip_os.h"
#include "wcet_spans.h"

#define LANE 16u

extern unsigned long long g_wcet_mmgr;

static embed_u8 g_one[WCET_SPAN_SWEEP + (4u * LANE)];
static embed_u8 g_two[WCET_SPAN_SWEEP + (4u * LANE)];
static volatile embed_word g_answer;
static unsigned g_bad;
static unsigned g_calls;

static void say(const char *text)
{
    (void)idemip_os_write(1u, text, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = 128u));
}

static void check(const char *name, unsigned long long before, embed_u64 most)
{
    g_calls++;
    if (g_wcet_mmgr - before > most && g_bad < 20u)
    {
        g_bad++;
        say(name);
        say(" makes more turns than its ceiling\n");
    }
}

#define SPAN(name_, call_, n_)                                                                                         \
    do                                                                                                                 \
    {                                                                                                                  \
        const unsigned long long before_ = g_wcet_mmgr;                                                                \
        call_;                                                                                                         \
        check(#name_, before_, WCET_SPAN_##name_(n_));                                                                 \
    } while (0)

static void spans_of(embed_u8 *to, embed_u8 *from, embed_word n)
{
    SPAN(memor_cpy, EMBED_CALL(memor.cpy, MemoriaCfg, .dst = to, .src = from, .bytes = n), n);
    SPAN(proxim_read, EMBED_CALL(proxim.read, ProximusCfg, .dst = to, .at = from, .size = n), n);
    SPAN(memor_move_up, EMBED_CALL(memor.move_up, MemoriaCfg, .dst = to, .src = to + (from - g_two), .bytes = n), n);
    SPAN(memor_move_down, EMBED_CALL(memor.move_down, MemoriaCfg, .dst = to + (from - g_two), .src = to, .bytes = n),
         n);
    SPAN(memor_set, EMBED_CALL(memor.set, MemoriaCfg, .dst = to, .val = 1, .bytes = n), n);
    SPAN(buf_zero, mmgr_buf_zero(to, n), n);
    // The place of the first octet that differs, or that the search finds: none, the first one, the middle one, the
    // last one.
    const embed_word places[4] = {n, 0u, n / 2u, (n != 0u) ? n - 1u : 0u};
    for (unsigned i = 0u; i < 4u; i++)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = to, .val = 7, .bytes = n);
        EMBED_CALL(memor.set, MemoriaCfg, .dst = from, .val = 7, .bytes = n);
        if (places[i] < n)
        {
            to[places[i]] = 0u;
        }
        SPAN(memor_cmp, g_answer = (embed_word)EMBED_CALL(memor.cmp, MemoriaCfg, .src = to, .other = from, .bytes = n),
             n);
        SPAN(memor_chr,
             g_answer = (embed_word)(EMBED_CALL(memor.chr, MemoriaCfg, .src = to, .val = 0, .bytes = n) != EMBED_NULL),
             n);
        SPAN(cellul_len, g_answer = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (const char *)to, .cap = n), n);
    }
}

int main(void)
{
    for (embed_word n = 0u; n <= WCET_SPAN_SWEEP; n++)
    {
        // Each place of the two spans for the short ones, and for the long ones each place of one of them.
        for (unsigned at = 0u; at < LANE; at++)
        {
            for (unsigned other = 0u; other < ((n < 80u) ? LANE : 3u); other++)
            {
                spans_of(g_one + at, g_two + ((n < 80u) ? other : (other * 5u)), n);
            }
        }
    }
    say((g_bad == 0u && g_calls != 0u && g_wcet_mmgr != 0u) ? "each span function is below its ceiling\n" : "FAIL\n");
    return (g_bad == 0u && g_wcet_mmgr != 0u) ? 0 : 1;
}
