/* MMgr - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception OR LicenseRef-Commercial OR LicenseRef-Educational
 *
 * Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
 * negotiated commercial licensing contract or an educator's license issued to you personally.
 */
/**
 * @file praet_procurator.c
 * @brief The counters behind the examination arm, and the table it prints.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-09-01
 *
 * @note Compiled only where PRAET_PROCURATOR is 1. The header turns every entry into a macro that expands
 *       to nothing otherwise. A build that did not ask for this carries none of it.
 * @note Stays in the suite. The library calls these from the one function that writes a flag word,
 *       and a build that turns them on links this in beside it.
 * @warning Included by test_praet_correctness.c instead of compiled on its own, the same way the
 *          engine is.
 */
#include "memoriam_praetereo/memoriam_praetereo.h"

#if PRAET_PROCURATOR

#include <stdio.h>

/**
 * @brief How many core states there are, the side of the square transition table.
 */
#define PRAET_PROCURATOR_CORES (PRAET_CORE_MASK + 1u)

/**
 * @brief Times each core transition ran, indexed by the state before and the state after.
 *
 * @note The diagonal stays zero. The one writer skips a word that did not change. A transition to
 *       the state a channel was already in never reaches this.
 */
static unsigned long s_core_moves[PRAET_PROCURATOR_CORES][PRAET_PROCURATOR_CORES];

/**
 * @brief Times each status came on, indexed by its token id.
 */
static unsigned long s_status_set[PRAET_STATUS_COUNT];

/**
 * @brief Times each status went off, indexed by its token id.
 */
static unsigned long s_status_cleared[PRAET_STATUS_COUNT];

/**
 * @brief Flag words written, whatever changed in them.
 *
 * @note Every counter here starts at zero because it has static storage, and one run of the suite is
 *       one program. There is nothing to clear and no entry that clears it.
 */
static unsigned long s_writes;

/**
 * @brief The name the report uses for each core state.
 *
 * @note Indexed by the state's own value, and that leaves the table read in the order of the state
 *       numbers, whatever order somebody listed them in.
 */
static const char *const s_core_names[PRAET_PROCURATOR_CORES] = {"detached", "attached", "busy", "ok"};

/**
 * @brief The name the report uses for each status, indexed by token id.
 *
 * @note One name per id, in id order. A status added to the map without a name here reads as a blank
 *       column, and so the assertion below counts them.
 */
static const char *const s_status_names[PRAET_STATUS_COUNT] = {
    "claimed", "settling", "detaching", "error", "stalled", "abandoned", "scrubbed", "measured",
};

EMBED_STATIC_ASSERT((sizeof s_status_names / sizeof s_status_names[0]) == PRAET_STATUS_COUNT,
                    "the examination arm has a name for every status or for none of them");

#if PRAET_OPTIMIZE

/**
 * @brief Times each piece of work ran, indexed by its PraetOpus id.
 */
static unsigned long s_work[PRAET_OPUS_KINDS];

/**
 * @brief The name the report uses for each piece of work, indexed by its id.
 */
static const char *const s_work_names[PRAET_OPUS_KINDS] = {
    "attach",
    "detach",
    "submit",
    "kick",
    "completed",
    "resolve",
    "poll",
    "  poll short circuited",
    "  poll walked",
    "  channel visited",
    "  port asked progress",
};

EMBED_STATIC_ASSERT((sizeof s_work_names / sizeof s_work_names[0]) == PRAET_OPUS_KINDS,
                    "the optimization arm has a name for every type of work or for none of them");

void praet_procurator_opus(unsigned type)
{
    if (type < (unsigned)PRAET_OPUS_KINDS)
    {
        s_work[type]++;
    }
}

/**
 * @brief Prints one figure derived from two counts, where the divisor is not zero.
 *
 * @param[in] label   The name of the figure [BORROWS].
 * @param[in] top     The count to spread.
 * @param[in] bottom  The count it is spread over.
 * @note Printed as a whole number and a remainder in hundredths. This file reaches no floating
 *       point, and a ratio is easier to read than the two counts it came from.
 */
static void praet_procurator_ratio(const char *label, unsigned long top, unsigned long bottom)
{
    if (bottom == 0uL)
    {
        printf("%-30s %10s\n", label, "no runs");
        return;
    }
    printf("%-30s %7lu.%02lu\n", label, top / bottom, ((top % bottom) * 100uL) / bottom);
}

/**
 * @brief Prints the work the run did, and what a context costs in state.
 *
 * @note No times here. A count of work is the same on every run of one build and is a fact this host
 *       can state. What that work costs is a property of a part. A number taken on this machine
 *       would be a number about this machine under the library's name.
 */
static void praet_procurator_opus_report(void)
{
    printf("work done, by type\n");
    for (unsigned type = 0u; type < (unsigned)PRAET_OPUS_KINDS; type++)
    {
        printf("%-24s%10lu\n", s_work_names[type], s_work[type]);
    }

    printf("\nwork per transfer, and per poll\n");
    praet_procurator_ratio("polls per submit", s_work[PRAET_OPUS_POLL], s_work[PRAET_OPUS_RELATIO]);
    praet_procurator_ratio("channels walked per poll", s_work[PRAET_OPUS_ALVEUS], s_work[PRAET_OPUS_POLL]);
    praet_procurator_ratio("port asked per poll", s_work[PRAET_OPUS_PROGRESS], s_work[PRAET_OPUS_POLL]);
    praet_procurator_ratio("flag writes per submit", s_writes, s_work[PRAET_OPUS_RELATIO]);

    // What the short circuit is worth on this run, as a count out of a hundred. A suite drives the
    // machine and then looks at it, and so nearly every poll here has something in wait. A program that
    // polls an idle channel is the other case entirely, and this number is where that shows
    praet_procurator_ratio("polls short circuited in 100", s_work[PRAET_OPUS_POLL_SHORT] * 100uL,
                           s_work[PRAET_OPUS_POLL]);

    printf("\nstate one context costs\n");
    printf("%-30s %10u\n", "channels", (unsigned)PRAET_CHANNELS);
    printf("%-30s %10u\n", "bytes in a context", (unsigned)sizeof(PraetOrdo));

    // Spread over the channels, and the context wide members are in the number. The name says context
    // wide because it is no per channel cost. The settle deadline, the two
    // volatiles and the elapsed count travel once however many channels there are
    printf("%-30s %10u\n", "bytes per channel, all in", (unsigned)(sizeof(PraetOrdo) / PRAET_CHANNELS));

    printf("\nno times are reported here. what this work costs is a property of a part\n");
}

#endif

void praet_procurator_transitus(embed_word channel, uint32_t was, uint32_t now)
{
    (void)channel;

    s_writes++;

    const uint32_t before = was & PRAET_CORE_MASK;
    const uint32_t after = now & PRAET_CORE_MASK;

    if (before != after)
    {
        s_core_moves[before][after]++;
    }

    // Only the bits that changed, and each counted on the side it moved to. A status that was already
    // on and stayed on says nothing about a walk of a path
    const uint32_t turned = (was ^ now) & PRAET_STATUS_MASK;

    for (unsigned id = 0u; id < PRAET_STATUS_COUNT; id++)
    {
        const uint32_t bit = PRAET_STATUS_BIT(id);

        if ((turned & bit) == 0u)
        {
            continue;
        }
        if ((now & bit) != 0u)
        {
            s_status_set[id]++;
        }
        else
        {
            s_status_cleared[id]++;
        }
    }
}

void praet_procurator_report(void)
{
    unsigned reached = 0u;
    unsigned possible = 0u;

    printf("\n--- praet examination: what this run reached ---\n");
    printf("flag words written: %lu\n\n", s_writes);

    printf("core transitions, from the row to the column\n");
    printf("%-10s", "");
    for (unsigned after = 0u; after < PRAET_PROCURATOR_CORES; after++)
    {
        printf("%10s", s_core_names[after]);
    }
    printf("\n");

    for (unsigned before = 0u; before < PRAET_PROCURATOR_CORES; before++)
    {
        printf("%-10s", s_core_names[before]);
        for (unsigned after = 0u; after < PRAET_PROCURATOR_CORES; after++)
        {
            if (before == after)
            {
                // The one writer never records a word that did not change, and so this cell cannot fill
                printf("%10s", "-");
                continue;
            }
            possible++;
            if (s_core_moves[before][after] != 0uL)
            {
                reached++;
                printf("%10lu", s_core_moves[before][after]);
            }
            else
            {
                printf("%10s", "never");
            }
        }
        printf("\n");
    }

    printf("\nstatuses, times each came on and went off\n");
    printf("%-12s%10s%10s\n", "", "on", "off");
    for (unsigned id = 0u; id < PRAET_STATUS_COUNT; id++)
    {
        printf("%-12s", s_status_names[id]);
        if (s_status_set[id] != 0uL)
        {
            printf("%10lu", s_status_set[id]);
        }
        else
        {
            printf("%10s", "never");
        }
        if (s_status_cleared[id] != 0uL)
        {
            printf("%10lu\n", s_status_cleared[id]);
        }
        else
        {
            printf("%10s\n", "never");
        }
    }

    printf("\n%u of %u core transitions reached\n", reached, possible);

#if PRAET_OPTIMIZE
    printf("\n");
    praet_procurator_opus_report();
#endif

    printf("--- end of examination ---\n\n");
}

#endif
