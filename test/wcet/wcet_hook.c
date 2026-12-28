// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The time of each call of a public entry, for the build of IDEMIP_WCET.
//
// The linker sends each call of an entry to its stub, which wrap.py writes. The stub calls wcet_enter, the entry, and
// wcet_leave. A run has a time for each call from the test, and a call from one unit to another is a part of that time.
//
// With IDEMIP_WCET_NESTED, a run has a time for each call from one unit to an entry of another, and for no call from
// the test. The clock of a call inside is then in the time of the call around it, so these times are a little too long.
//
// A suite does the same calls in each run, so call n of one run is call n of the next one. The file of IDEMIP_WCET_OUT
// has the least time of each call over the runs. The operating system can only add time, so the least one has the least
// of it. The worst case of an entry is the most of these least times.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "support/idemip_os.h"

#ifdef IDEMIP_WCET_UNITY
#include "unity.h"
#endif

#define CALLS_MAX (1u << 26)
#define ENTRIES_MAX 4096u
#define CASES_MAX 4096u
#define NESTED_MAX 64u
#define CASE_BYTES 116u
// How many calls of one entry have a time in one case. A case that goes over seeds makes the same calls many times.
#define EACH_MAX 20000u

typedef struct
{
    embed_u32 ns;
    embed_u16 entry;
    embed_u16 in_case;
} Call;

// One row of the summary, which wcet.py reads.
typedef struct
{
    embed_u32 entry;
    embed_u32 calls;
    embed_u32 ns;
    char in_case[CASE_BYTES];
} Row;

static Call g_calls[CALLS_MAX];
static Call g_before[CALLS_MAX];
static Row g_rows[ENTRIES_MAX];
static const char *g_cases[CASES_MAX];
static void *g_return[NESTED_MAX];
static embed_u32 g_count;
static embed_u32 g_case;
static embed_u32 g_depth;
static embed_u32 g_each[ENTRIES_MAX]; // the calls of an entry in the case that g_each_in has
static embed_u32 g_each_in[ENTRIES_MAX];
static embed_bool g_nested;
static embed_bool g_timed[NESTED_MAX];
static embed_u32 g_entry[NESTED_MAX];
static double g_begin[NESTED_MAX];

// One octet for each entry, which wrap.py writes: 1 for an entry of a unit, whose one operand is the borrow.
extern const embed_u8 wcet_is_unit[];

// A stub reads one of these, and it goes to its entry with no call of the hook where the value is not 0. The first one
// is for the entries of the units, and the second one for each other function.
extern embed_u32 wcet_skip_unit;
extern embed_u32 wcet_skip_other;
embed_u32 wcet_skip_unit;
embed_u32 wcet_skip_other;

static void wcet_depth(embed_u32 depth)
{
    g_depth = depth;
    wcet_skip_other = depth;
    wcet_skip_unit = g_nested ? 0u : depth;
}

void wcet_enter(embed_u32 entry, void *back);
void *wcet_leave(void);

// Whether a call has a time: it is of the kind of this run, and its entry has not had the most of them in this case.
static embed_bool wcet_counts(embed_u32 entry)
{
    if (g_nested ? (g_depth == 0u || wcet_is_unit[entry] == 0u) : (g_depth != 0u))
    {
        return EMBED_FALSE;
    }
#ifdef IDEMIP_WCET_UNITY
    if (g_cases[g_case] != Unity.CurrentTestName && g_case + 1u < CASES_MAX)
    {
        g_case++;
        g_cases[g_case] = Unity.CurrentTestName;
    }
#endif
    if (g_each_in[entry] != g_case)
    {
        g_each_in[entry] = g_case;
        g_each[entry] = 0u;
    }
    g_each[entry]++;
    return (embed_bool)(g_each[entry] <= EACH_MAX);
}

void wcet_enter(embed_u32 entry, void *back)
{
    if (g_depth >= NESTED_MAX || g_count >= CALLS_MAX || entry >= ENTRIES_MAX)
    {
        idemip_os_crash();
    }
    const embed_u32 at = g_depth;
    g_return[at] = back;
    g_timed[at] = wcet_counts(entry);
    wcet_depth(at + 1u);
    if (g_timed[at])
    {
        g_entry[at] = entry;
        g_begin[at] = idemip_os_monotonic_seconds();
    }
}

void *wcet_leave(void)
{
    const embed_u32 at = g_depth - 1u;
    if (g_timed[at])
    {
        const double ns = (idemip_os_monotonic_seconds() - g_begin[at]) * 1e9;
        g_calls[g_count].ns = (ns < 4294967295.0) ? (embed_u32)(ns + 0.5) : 0xFFFFFFFFu;
        g_calls[g_count].entry = (embed_u16)g_entry[at];
        g_calls[g_count].in_case = (embed_u16)g_case;
        g_count++;
    }
    wcet_depth(at);
    return g_return[at];
}

__attribute__((constructor)) static void wcet_begin(void)
{
    static const char variable[32] = "IDEMIP_WCET_NESTED";
    char value[8];
    g_nested = (embed_bool)(idemip_os_variable(variable, value, EMBED_SIZEOF(value)) > 0);
}

static void file_name(char *out, embed_word cap, const char *base, const char *end)
{
    const embed_word first = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = base, .cap = cap);
    const embed_word second = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = end, .cap = cap);
    if (first + second >= cap)
    {
        idemip_os_crash();
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = base, .bytes = first);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + first, .src = end, .bytes = second);
    out[first + second] = '\0';
}

static void put_file(const char *name, const void *what, embed_u32 len)
{
    const IdemIpOsHandle out = idemip_os_open(name, IDEMIP_OS_WRITE);
    if (out < 0 || idemip_os_file_write(out, what, len) != (embed_i32)len)
    {
        idemip_os_crash();
    }
    idemip_os_close(out);
}

// Writes the least time of each call, and the summary of the entries. The run before must have the same calls. Where it
// does not, the summary has one row with no entry, and wcet.py names the program.
__attribute__((destructor)) static void wcet_end(void)
{
    static const char variable[32] = "IDEMIP_WCET_OUT";
    char base[512];
    char name[528];
    if (idemip_os_variable(variable, base, EMBED_SIZEOF(base)) <= 0)
    {
        return;
    }
    file_name(name, EMBED_SIZEOF(name), base, ".calls");
    const embed_u32 len = g_count * (embed_u32)EMBED_SIZEOF(Call);
    const IdemIpOsHandle in = idemip_os_open(name, IDEMIP_OS_READ);
    embed_u32 same = 1u;
    if (in >= 0)
    {
        same = (idemip_os_size(in) == (embed_i64)len && idemip_os_read(in, g_before, len) == (embed_i32)len) ? 1u : 0u;
        idemip_os_close(in);
        for (embed_u32 i = 0u; same != 0u && i < g_count; i++)
        {
            same = (g_before[i].entry == g_calls[i].entry) ? 1u : 0u;
            g_calls[i].ns = (g_before[i].ns < g_calls[i].ns) ? g_before[i].ns : g_calls[i].ns;
        }
    }
    embed_u32 rows = 0u;
    for (embed_u32 i = 0u; same != 0u && i < g_count; i++)
    {
        Row *const row = &g_rows[g_calls[i].entry];
        row->calls++;
        if (g_calls[i].ns >= row->ns)
        {
            row->ns = g_calls[i].ns;
            const char *const from = g_cases[g_calls[i].in_case];
            file_name(row->in_case, EMBED_SIZEOF(row->in_case), (from != EMBED_NULL) ? from : "", "");
        }
    }
    for (embed_u32 i = 0u; i < ENTRIES_MAX; i++)
    {
        if (g_rows[i].calls != 0u)
        {
            g_rows[rows] = g_rows[i];
            g_rows[rows].entry = i;
            rows++;
        }
    }
    if (same == 0u)
    {
        g_rows[0] = (Row){.entry = 0xFFFFFFFFu, .calls = g_count};
        rows = 1u;
    }
    put_file(name, g_calls, len);
    file_name(name, EMBED_SIZEOF(name), base, ".rows");
    put_file(name, g_rows, rows * (embed_u32)EMBED_SIZEOF(Row));
}
