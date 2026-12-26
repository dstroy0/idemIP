/* embedded_types - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception OR LicenseRef-Commercial OR LicenseRef-Educational
 *
 * Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
 * negotiated commercial licensing contract or an educator's license issued to you personally.
 */
/**
 * @file ticket_ring_threads.c
 * @brief The life of one slot under contention, in each execution that the memory model allows. Two workers pop one
 *        stamp inside passes, as a worker with a flipped ticket and the owner collide. One pop lands and reads the
 *        job that the push stored. A writer drains and releases the slot. At the end the word has every flag of
 *        the life, the lane of the pop that landed, and no pass holds a lane.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-11-11
 *
 * @note A client for GenMC, run by harness.py prove. The waits are those of thread_host.h.
 */
// Two lanes: the start lane and the lane the second worker grows the set to
#define EMBED_TURNSTILE_LANES 2u

#include "thread_host.h"

#include "embed_ticket_ring.h"

#include <assert.h>
#include <pthread.h>

/** @brief The set, zeros at rest: one lane open. */
static EmbedTurnstiles s_set;
/** @brief One slot, and the ring over it. */
static EmbedTicketRingSlot s_slots[1];
static EmbedTicketRing s_ring;
/** @brief The job of the push. */
static int s_job;
/** @brief The count of the pops that landed. */
static embed_atomic_u32 s_landed_pops;
/** @brief 1 after the release lands. */
static embed_atomic_u32 s_release_mark;
/** @brief The count of the wakes of each lane word. */
static embed_atomic_word s_wake_counts[EMBED_TURNSTILE_LANES];

/** @brief The count of the wakes of word: a lane word of the set, the only word that a thread sleeps on. */
static embed_atomic_word *thread_host_wake_count(const embed_atomic_word *word)
{
    assert((word == &s_set.lanes[0].word) || (word == &s_set.lanes[1].word));
    return &s_wake_counts[word == &s_set.lanes[1].word];
}

/** @brief One worker: a pop of the stamp inside a pass at its own address, and the count of the pop in the pass. */
static void *worker(void *unused)
{
    embed_word found_stamp = 0u;
    void *job = NULL;
    (void)unused;
    // Explicit casts carry the address of a local of this worker as the integer that the entry takes
    const unsigned int place = EMBED_CALL(embed_turnstile_table.enter, EmbedTurnstileEnterCfg, .set = &s_set,
                                          .address = (embed_atomic_uptr_value)(uintptr_t)&found_stamp);

    if (EMBED_CALL(embed_ticket_ring_table.pop, EmbedTicketRingPopCfg, .ring = &s_ring,
                   .stamp =
                       EMBED_CALL(embed_ticket_ring_table.ticket_stamp, EmbedTicketStampCfg, .epoch = 1u, .ticket = 0u),
                   .lane_place = place, .job = &job, .found_stamp = &found_stamp))
    {
        // The pop that succeeds reads the job of the push, and its count completes before the pass ends
        assert(job == &s_job);
        (void)EMBED_CALL(embed_atomic_u32_table.fetch_add, EmbedAtomicU32FetchAddCfg, .word = &s_landed_pops,
                         .value = 1u);
    }
    else
    {
        // The pop that fails finds the pushed bit in the found stamp
        assert(job == NULL);
        assert((found_stamp & EMBED_TICKET_PUSHED_BIT) != 0u);
    }
    EMBED_CALL(embed_turnstile_table.leave, EmbedTurnstileLeaveCfg, .set = &s_set, .place = place);
    return NULL;
}

/** @brief The writer: where it observes the popped bit, the drain and then the release of the stamp. */
static void *writer(void *unused)
{
    embed_word found_stamp = 0u;
    (void)unused;
    const embed_word slot_stamp =
        EMBED_CALL(embed_atomic_word_table.load, EmbedAtomicWordLoadCfg, .word = &s_slots[0].stamp);

    if ((slot_stamp & EMBED_TICKET_POPPED_BIT) != 0u)
    {
        // The pass of the observed pop started before the drain, so the drain waits for it, and its count is complete
        // when the release runs
        assert(EMBED_CALL(
            embed_ticket_ring_table.drain_release, EmbedTicketRingDrainReleaseCfg, .set = &s_set, .ring = &s_ring,
            .stamp = EMBED_CALL(embed_ticket_ring_table.ticket_stamp, EmbedTicketStampCfg, .epoch = 1u, .ticket = 0u),
            .found_stamp = &found_stamp));
        assert(EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &s_landed_pops) == 1u);
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &s_release_mark, .value = 1u);
    }
    return NULL;
}

int main(void)
{
    pthread_t threads[3];
    embed_word found_stamp = 0u;
    const embed_word stamp =
        EMBED_CALL(embed_ticket_ring_table.ticket_stamp, EmbedTicketStampCfg, .epoch = 1u, .ticket = 0u);
    const embed_word life_bits = EMBED_TICKET_GRANTED_BIT | EMBED_TICKET_PUSHED_BIT | EMBED_TICKET_POPPED_BIT;

    EMBED_CALL(embed_ticket_ring_table.begin, EmbedTicketRingBeginCfg, .ring = &s_ring, .slots = s_slots, .shift = 0u);
    assert(EMBED_CALL(embed_ticket_ring_table.grant, EmbedTicketRingGrantCfg, .ring = &s_ring, .stamp = stamp,
                      .found_stamp = &found_stamp));
    assert(!EMBED_CALL(embed_ticket_ring_table.grant, EmbedTicketRingGrantCfg, .ring = &s_ring, .stamp = stamp,
                       .found_stamp = &found_stamp));
    assert(EMBED_CALL(embed_ticket_ring_table.push, EmbedTicketRingPushCfg, .ring = &s_ring, .stamp = stamp,
                      .job = &s_job, .found_stamp = &found_stamp));
    assert(!EMBED_CALL(embed_ticket_ring_table.push, EmbedTicketRingPushCfg, .ring = &s_ring, .stamp = stamp,
                       .job = &s_job, .found_stamp = &found_stamp));

    (void)pthread_create(&threads[0], NULL, worker, NULL);
    (void)pthread_create(&threads[1], NULL, worker, NULL);
    (void)pthread_create(&threads[2], NULL, writer, NULL);
    for (unsigned int thread_index = 0u; thread_index < 3u; thread_index += 1u)
    {
        (void)pthread_join(threads[thread_index], NULL);
    }
    // One pop of the two landed, and the other failed
    assert(EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &s_landed_pops) == 1u);
    // The release landed where the drain ran after the pop, and the slot stamp then carries every flag of the life
    const embed_word slot_stamp =
        EMBED_CALL(embed_atomic_word_table.load, EmbedAtomicWordLoadCfg, .word = &s_slots[0].stamp);

    assert((slot_stamp & life_bits) == life_bits);
    assert(((slot_stamp & EMBED_TICKET_RELEASED_BIT) != 0u) ==
           (EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &s_release_mark) == 1u));
    assert(EMBED_CALL(embed_ticket_ring_table.ticket_fields_of_stamp, EmbedTicketFieldsOfStampCfg,
                      .stamp = slot_stamp) == stamp);
    assert(EMBED_CALL(embed_ticket_ring_table.ticket_lane_of_stamp, EmbedTicketLaneOfStampCfg, .stamp = slot_stamp) <
           EMBED_TURNSTILE_LANES);
    // Each pass ended: each lane is free, or closed above the open count, and the queue is empty
    const unsigned int open_lane_count =
        EMBED_CALL(embed_turnstile_table.open_lane_count, EmbedTurnstileOpenLaneCountCfg, .set = &s_set);

    for (unsigned int place = 0u; place < 2u; place += 1u)
    {
        const embed_atomic_word_value lane_word =
            EMBED_CALL(embed_atomic_word_table.load, EmbedAtomicWordLoadCfg, .word = &s_set.lanes[place].word);
        const embed_atomic_word_value state = lane_word & (EMBED_TURNSTILE_BUSY_BIT | EMBED_TURNSTILE_CLOSED_BIT);

        assert((state == 0u) ||
               ((state == (EMBED_TURNSTILE_BUSY_BIT | EMBED_TURNSTILE_CLOSED_BIT)) && (place >= open_lane_count)));
    }
    assert(EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &s_set.queue_length) == 0u);
    return 0;
}
