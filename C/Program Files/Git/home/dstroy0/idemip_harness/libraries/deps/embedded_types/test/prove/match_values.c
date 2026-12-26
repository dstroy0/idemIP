/* embedded_types - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception OR LicenseRef-Commercial OR LicenseRef-Educational
 *
 * Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
 * negotiated commercial licensing contract or an educator's license issued to you personally.
 */
/**
 * @file match_values.c
 * @brief The values of the C on one row, one per line, for the compare with MatchValues.lean.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-12-12
 *
 * @note harness.py prove --arm match compiles this file on each row of prove.py. The program writes the inputs of
 *       the row first: the pointer width, the vector width and the word width that the build sets. MatchValues.lean
 *       takes those inputs and writes the same lines from the Lean definitions. A line that differs fails the run.
 *
 * @note Each line is a name, an index and a value in hex. The constants come first. Then come the results of the C
 *       functions on the values of splitmix64. The Lean side runs the same generator.
 *
 * @note A word of 16 bits has no ticket ring, so the lines of the ring come only where the word is wider.
 */
#include "embed_dispatch_layout.h"
#include "embed_lane.h"
#include "embed_turnstile.h"
#include "embed_types.h"
#if EMBED_WORD_BITS != 16
#include "embed_ticket_ring.h"
#endif

#include <stdint.h>
#include <stdio.h>

/** @brief The word width that the build sets, 0 where the header derives it. */
#if !defined(MATCH_WORD_BITS_SET)
#define MATCH_WORD_BITS_SET 0u
#endif

/** @brief The rounds of the functions on the values of the generator. */
#define MATCH_ROUNDS 2000u

int embed_word_wait(const EmbedWordWaitCfg *args)
{
    (void)args;
    return 0;
}

void embed_word_wake(const EmbedWordWakeCfg *args)
{
    (void)args;
}

embed_word embed_clock_ns(void)
{
    return 0u;
}

embed_u32 embed_thread_place(void)
{
    return 0u;
}

/** @brief The state of the generator. */
static embed_u64 s_generator = 0x0123456789abcdefULL;

/** @brief The next value of splitmix64. */
static embed_u64 next_value(void)
{
    s_generator += 0x9e3779b97f4a7c15ULL;
    embed_u64 mixed = s_generator;

    mixed = (mixed ^ (mixed >> 30u)) * 0xbf58476d1ce4e5b9ULL;
    mixed = (mixed ^ (mixed >> 27u)) * 0x94d049bb133111ebULL;
    return mixed ^ (mixed >> 31u);
}

/** @brief One line: the name, the index and the value in hex. */
static void print_value(const char *name, unsigned int index, embed_u64 value)
{
    // Explicit cast widens the value to the type of the format
    (void)printf("%s %u %llx\n", name, index, (unsigned long long)value);
}

/** @brief The constants of the derivation chains of each header. */
static void print_constants(void)
{
    print_value("pointer", 0u, 8u * sizeof(uintptr_t));
    print_value("vector", 0u, EMBED_VECTOR_REGISTER_BITS);
    print_value("word_set", 0u, MATCH_WORD_BITS_SET);
    print_value("word", 0u, EMBED_WORD_BITS);
    print_value("index", 0u, EMBED_INDEX_BITS);
    print_value("target", 0u, EMBED_TARGET);
    print_value("lane_bits", 0u, EMBED_LANE_BITS);
    print_value("lane_u32s", 0u, EMBED_LANE_U32S);
    print_value("mask_bits", 0u, 8u * sizeof(embed_lane_mask));
    print_value("turnstile_lanes", 0u, EMBED_TURNSTILE_LANES);
    print_value("unit_shift", 0u, EMBED_TURNSTILE_UNIT_SHIFT);
    print_value("exponent_max", 0u, EMBED_TURNSTILE_EXPONENT_MAX);
    print_value("wait_infinite", 0u, EMBED_WAIT_INFINITE);
    print_value("atomic_bits", 0u, 8u * sizeof(embed_atomic_word));
    print_value("generation_bits", 0u, (8u * sizeof(embed_atomic_word)) - EMBED_TURNSTILE_GENERATION_SHIFT);
    print_value("busy", 0u, EMBED_TURNSTILE_BUSY_BIT);
    print_value("closed", 0u, EMBED_TURNSTILE_CLOSED_BIT);
    print_value("sleeper", 0u, EMBED_TURNSTILE_SLEEPER_BIT);
    print_value("unit", 0u, EMBED_TURNSTILE_GENERATION_UNIT);
    print_value("narg", 1u, EMBED_NARG(a));
    print_value("narg", 2u, EMBED_NARG(a, a));
    print_value("narg", 3u, EMBED_NARG(a, a, a));
    print_value("narg", 8u, EMBED_NARG(a, a, a, a, a, a, a, a));
    print_value("narg", 16u, EMBED_NARG(a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a));
    print_value("narg", 24u, EMBED_NARG(a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a));
}

/** @brief The byte mask of two lanes and the first byte of a mask, on values of the generator. */
static void print_lane(unsigned int index)
{
    embed_u32 one[EMBED_LANE_U32S];
    embed_u32 other[EMBED_LANE_U32S];

    for (unsigned int place = 0u; place < EMBED_LANE_U32S; place += 1u)
    {
        // Explicit casts keep the low 32 bits of each value of the generator
        one[place] = (embed_u32)next_value();
        other[place] = one[place] ^ ((embed_u32)next_value() & 0x0101ff00u);
    }
    const embed_lane one_lane = EMBED_CALL(embed_lane_table.load, EmbedLaneLoadCfg, .at = one);
    const embed_lane other_lane = EMBED_CALL(embed_lane_table.load, EmbedLaneLoadCfg, .at = other);

    print_value("bytes_equal", index,
                EMBED_CALL(embed_lane_table.bytes_equal, EmbedLaneBytesEqualCfg, .one = one_lane, .other = other_lane));
    // Explicit cast keeps the bits of the mask that the width of the mask holds, and the or keeps one bit set
    const embed_lane_mask mask = (embed_lane_mask)next_value() | (embed_lane_mask)((embed_u64)1u << (index % 32u));

    print_value("mask_first", index, EMBED_CALL(embed_lane_table.mask_first, EmbedLaneMaskFirstCfg, .mask = mask));
}

/** @brief The compare-and-swap and the raise of each width, on the values of the generator. */
static void print_atomic(unsigned int index)
{
    embed_atomic_u32 word32;
    embed_atomic_u64 word64;
    // Explicit casts keep the low 32 bits, and the low bit picks an expected word equal to the word or not
    const embed_u32 start32 = (embed_u32)next_value();
    embed_u32 expected32 = ((index & 1u) != 0u) ? start32 : (embed_u32)next_value();
    const embed_u32 value32 = (embed_u32)next_value();
    const embed_u64 start64 = next_value();
    embed_u64 expected64 = ((index & 1u) != 0u) ? start64 : next_value();
    const embed_u64 value64 = next_value();

    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &word32, .value = start32);
    const embed_bool swapped32 = EMBED_CALL(embed_atomic_u32_table.swap_if, EmbedAtomicU32SwapIfCfg, .word = &word32,
                                            .expected = &expected32, .value = value32);
    print_value("cas32_word", index, EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &word32));
    print_value("cas32_found", index, expected32);
    print_value("cas32_swapped", index, swapped32 ? 1u : 0u);
    EMBED_CALL(embed_atomic_u64_table.store, EmbedAtomicU64StoreCfg, .word = &word64, .value = start64);
    const embed_bool swapped64 = EMBED_CALL(embed_atomic_u64_table.swap_if, EmbedAtomicU64SwapIfCfg, .word = &word64,
                                            .expected = &expected64, .value = value64);
    print_value("cas64_word", index, EMBED_CALL(embed_atomic_u64_table.load, EmbedAtomicU64LoadCfg, .word = &word64));
    print_value("cas64_found", index, expected64);
    print_value("cas64_swapped", index, swapped64 ? 1u : 0u);
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &word32, .value = start32);
    (void)EMBED_CALL(embed_atomic_u32_table.raise, EmbedAtomicU32RaiseCfg, .word = &word32, .value = value32);
    print_value("raise32", index, EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &word32));
    EMBED_CALL(embed_atomic_u64_table.store, EmbedAtomicU64StoreCfg, .word = &word64, .value = start64);
    (void)EMBED_CALL(embed_atomic_u64_table.raise, EmbedAtomicU64RaiseCfg, .word = &word64, .value = value64);
    print_value("raise64", index, EMBED_CALL(embed_atomic_u64_table.load, EmbedAtomicU64LoadCfg, .word = &word64));
}

/** @brief A get after two sets of the stored form of a 64-bit count, on values of the generator. */
static void print_stored(unsigned int index)
{
    embed_stored_u64 stored = {0};
    // The low bit picks a count whose upper word is the upper word of the first set, or another count
    const embed_u64 first = next_value();
    const embed_u64 second =
        ((index & 1u) != 0u) ? ((first & 0xffffffff00000000ULL) | (next_value() >> 32u)) : next_value();

    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &stored, .count = first);
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &stored, .count = second);
    print_value("stored", index, EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &stored));
}

#if EMBED_WORD_BITS != 16
/** @brief The stamp, the check and one life of one slot, on the values of the generator. */
static void print_ring(unsigned int index)
{
    // Explicit casts keep the bits of each value that the word holds
    const embed_word epoch = (embed_word)next_value();
    const embed_word ticket = (embed_word)next_value();
    const embed_word flags = (embed_word)next_value();
    const embed_word current = (embed_word)next_value();
    const uintptr_t job_bits = (uintptr_t)next_value();
    const unsigned int lane = (unsigned int)(next_value() % EMBED_TURNSTILE_LANES);
    const embed_word stamp =
        EMBED_CALL(embed_ticket_ring_table.ticket_stamp, EmbedTicketStampCfg, .epoch = epoch, .ticket = ticket);

    print_value("stamp", index, stamp);
    print_value("ticket_of", index,
                EMBED_CALL(embed_ticket_ring_table.ticket_of_stamp, EmbedTicketOfStampCfg, .stamp = stamp));
    print_value("epoch_of", index,
                EMBED_CALL(embed_ticket_ring_table.epoch_of_stamp, EmbedEpochOfStampCfg, .stamp = stamp));
    print_value(
        "fields_of", index,
        EMBED_CALL(embed_ticket_ring_table.ticket_fields_of_stamp, EmbedTicketFieldsOfStampCfg, .stamp = current));
    print_value("expected", index,
                EMBED_CALL(embed_ticket_ring_expected_stamp, EmbedTicketRingExpectedStampCfg, .stamp = current,
                           .flags = flags));
    print_value("guarded_pass", index,
                EMBED_CALL(embed_ticket_ring_guarded_stamp, EmbedTicketRingGuardedStampCfg, .current_stamp = current,
                           .valid_mask = (embed_word) ~(embed_word)0u));
    print_value("guarded_fail", index,
                EMBED_CALL(embed_ticket_ring_guarded_stamp, EmbedTicketRingGuardedStampCfg, .current_stamp = current,
                           .valid_mask = 0u));
    print_value(
        "check", index,
        EMBED_CALL(embed_ticket_ring_table.ticket_job_check, EmbedTicketJobCheckCfg, .job = (const void *)job_bits));

    EmbedTicketRingSlot slots[1] = {{EMBED_ATOMIC_INIT(0u), NULL}};
    EmbedTicketRing ring;
    embed_word found = 0u;
    void *job = NULL;

    EMBED_CALL(embed_ticket_ring_table.begin, EmbedTicketRingBeginCfg, .ring = &ring, .slots = slots, .shift = 0u);
    const embed_bool granted = EMBED_CALL(embed_ticket_ring_table.grant, EmbedTicketRingGrantCfg, .ring = &ring,
                                          .stamp = stamp, .found_stamp = &found);
    print_value("state_granted", index,
                EMBED_CALL(embed_atomic_word_table.load, EmbedAtomicWordLoadCfg, .word = &slots[0].stamp) |
                    ((embed_u64)!granted << 63u));
    const embed_bool pushed = EMBED_CALL(embed_ticket_ring_table.push, EmbedTicketRingPushCfg, .ring = &ring,
                                         .stamp = stamp, .job = (void *)job_bits, .found_stamp = &found);
    print_value("state_pushed", index,
                EMBED_CALL(embed_atomic_word_table.load, EmbedAtomicWordLoadCfg, .word = &slots[0].stamp) |
                    ((embed_u64)!pushed << 63u));
    const embed_bool popped = EMBED_CALL(embed_ticket_ring_table.pop, EmbedTicketRingPopCfg, .ring = &ring,
                                         .stamp = stamp, .lane_place = lane, .job = &job, .found_stamp = &found);
    print_value("state_popped", index,
                EMBED_CALL(embed_atomic_word_table.load, EmbedAtomicWordLoadCfg, .word = &slots[0].stamp) |
                    ((embed_u64)!popped << 63u));
    const embed_bool replayed = EMBED_CALL(embed_ticket_ring_table.replay, EmbedTicketRingReplayCfg, .ring = &ring,
                                           .stamp = stamp, .job = &job, .found_stamp = &found);
    print_value("state_replayed", index,
                EMBED_CALL(embed_atomic_word_table.load, EmbedAtomicWordLoadCfg, .word = &slots[0].stamp) |
                    ((embed_u64)!replayed << 63u));
    const embed_bool released = EMBED_CALL(embed_ticket_ring_table.release, EmbedTicketRingReleaseCfg, .ring = &ring,
                                           .stamp = stamp, .found_stamp = &found);
    const embed_word released_word =
        EMBED_CALL(embed_atomic_word_table.load, EmbedAtomicWordLoadCfg, .word = &slots[0].stamp);
    print_value("state_released", index, released_word | ((embed_u64)!released << 63u));
    print_value(
        "pop_lane", index,
        EMBED_CALL(embed_ticket_ring_table.ticket_lane_of_stamp, EmbedTicketLaneOfStampCfg, .stamp = released_word));
}
#endif

int main(void)
{
    static EmbedTurnstiles s_set;

    print_constants();
    for (unsigned int index = 0u; index < MATCH_ROUNDS; index += 1u)
    {
        print_lane(index);
        print_atomic(index);
        print_stored(index);
#if EMBED_WORD_BITS != 16
        print_ring(index);
#endif
    }
    // One pass through the turnstile: the lane word after the entry, then after the leave
    const unsigned int place =
        EMBED_CALL(embed_turnstile_table.enter, EmbedTurnstileEnterCfg, .set = &s_set, .address = 0u);

    print_value("lane_entered", 0u,
                EMBED_CALL(embed_atomic_word_table.load, EmbedAtomicWordLoadCfg, .word = &s_set.lanes[place].word));
    EMBED_CALL(embed_turnstile_table.leave, EmbedTurnstileLeaveCfg, .set = &s_set, .place = place);
    print_value("lane_left", 0u,
                EMBED_CALL(embed_atomic_word_table.load, EmbedAtomicWordLoadCfg, .word = &s_set.lanes[place].word));
    return 0;
}
