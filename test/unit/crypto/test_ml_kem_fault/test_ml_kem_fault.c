// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Faults of the twiddle constants of ML-KEM. The suite has the module itself, so each fault goes into the butterflies
// that the library runs. The entries below come in the place of those of the library.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "support/twiddle_fault.h"

#include "src/crypto/pqc/ml_kem.c"

#include <unity.h>

static embed_u64 g_words[(IDEMIP_ML_KEM_WORK_BYTES + 7u) / 8u];
#define WORK ((embed_u8 *)(void *)g_words)

static embed_u8 g_key[2][IDEMIP_ML_KEM_PUBLIC_LEN];
static embed_u8 g_secret[2][IDEMIP_ML_KEM_SECRET_LEN];
static embed_u8 g_cipher[2][IDEMIP_ML_KEM_CIPHER_LEN];
static embed_u8 g_shared[2][IDEMIP_ML_KEM_SHARED_LEN];

// The same octets each time, so a pair of runs differs by the fault alone.
static embed_bool draw(embed_u8 *out, embed_word len)
{
    for (embed_word at = 0u; at < len; at++)
    {
        out[at] = (embed_u8)((at * 7u) + 3u);
    }
    return EMBED_TRUE;
}

static embed_bool run_generate(void)
{
    return ml_kem.generate(WORK, draw, g_key[1], g_secret[1]);
}
static embed_bool run_encaps(void)
{
    return ml_kem.encaps(WORK, draw, g_key[0], IDEMIP_ML_KEM_PUBLIC_LEN, g_cipher[1], g_shared[1]);
}
static embed_bool run_decaps(void)
{
    return ml_kem.decaps(WORK, g_secret[0], IDEMIP_ML_KEM_SECRET_LEN, g_cipher[0], IDEMIP_ML_KEM_CIPHER_LEN,
                         g_shared[1]);
}

typedef struct
{
    embed_bool (*run)(void);
    embed_u8 *out[2];
    embed_word len[2];
    const char *name;
} Entry;
static const Entry ENTRIES[3] = {
    {run_generate, {g_key[1], g_secret[1]}, {IDEMIP_ML_KEM_PUBLIC_LEN, IDEMIP_ML_KEM_SECRET_LEN}, "generate"},
    {run_encaps, {g_cipher[1], g_shared[1]}, {IDEMIP_ML_KEM_CIPHER_LEN, IDEMIP_ML_KEM_SHARED_LEN}, "encaps"},
    {run_decaps, {g_shared[1], g_shared[1]}, {IDEMIP_ML_KEM_SHARED_LEN, IDEMIP_ML_KEM_SHARED_LEN}, "decaps"},
};

void setUp(void)
{
    g_fault.table = KEM_ROOTS;
    g_fault.octets = EMBED_SIZEOF(KEM_ROOTS[0]);
    g_fault.places = 128u;
    g_fault.q = KEM_Q;
    fault_none();
    TEST_ASSERT_TRUE(ml_kem.generate(WORK, draw, g_key[0], g_secret[0]));
    TEST_ASSERT_TRUE(ml_kem.encaps(WORK, draw, g_key[0], IDEMIP_ML_KEM_PUBLIC_LEN, g_cipher[0], g_shared[0]));
}
void tearDown(void)
{
    // Nothing to release: this suite holds no allocation, only file-scope storage.
}

// The entry fails, and no octet of its output stays.
static void refused(const Entry *entry)
{
    for (embed_u32 i = 0u; i < 2u; i++)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = entry->out[i], .val = 0xA5, .bytes = entry->len[i]);
    }
    TEST_ASSERT_FALSE_MESSAGE(entry->run(), entry->name);
    for (embed_u32 i = 0u; i < 2u; i++)
    {
        TEST_ASSERT_TRUE_MESSAGE(fault_cleared(entry->out[i], entry->len[i]), entry->name);
    }
}
// The entry fails and has no output, or the output is the one of a run with no fault. The check itself loads twiddles,
// and the square of a wrong sign there is the right square: no butterfly had that number.
static embed_u32 refused_or_right(const Entry *entry, const embed_u8 *const right[2])
{
    if (!entry->run())
    {
        for (embed_u32 i = 0u; i < 2u; i++)
        {
            TEST_ASSERT_TRUE_MESSAGE(fault_cleared(entry->out[i], entry->len[i]), entry->name);
        }
        return 1u;
    }
    for (embed_u32 i = 0u; i < 2u; i++)
    {
        TEST_ASSERT_TRUE_MESSAGE(span.eq(right[i], entry->out[i], entry->len[i]), entry->name);
    }
    return 0u;
}
static void each_refused(void)
{
    for (embed_u32 i = 0u; i < 3u; i++)
    {
        refused(&ENTRIES[i]);
    }
}

void test_an_exchange_with_no_fault(void)
{
    TEST_ASSERT_TRUE(run_decaps());
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_shared[0], g_shared[1], IDEMIP_ML_KEM_SHARED_LEN);
}

// A glitch at one load. The first load of an entry is the witness, which has a case of its own.
void test_a_fault_of_one_load(void)
{
    static const embed_u8 *const RIGHT[][2] = {
        {g_key[0], g_secret[0]}, {g_cipher[0], g_shared[0]}, {g_shared[0], g_shared[0]}};
    static const embed_u32 strides[3] = {11u, 1u, 13u};
    for (embed_u32 i = 0u; i < 3u; i++)
    {
        fault_none();
        TEST_ASSERT_TRUE(ENTRIES[i].run());
        const embed_u32 loads = g_fault.loads;
        TEST_ASSERT_GREATER_THAN_UINT32(2000u, loads);
        embed_u32 runs = 0u;
        embed_u32 caught = 0u;
        for (embed_u32 at = 2u; at <= loads; at += strides[i])
        {
            fault_once(at, at % FAULT_CHANGES);
            caught += refused_or_right(&ENTRIES[i], RIGHT[i]);
            runs++;
        }
        // Seven or eight loads of a transform go into a square, and one change of three hides there.
        TEST_ASSERT_GREATER_THAN_UINT32((runs * 9u) / 10u, caught);
    }
}

// Gupta, arXiv 2610.30383 sec 2.3: one wrong number at each use of a twiddle. Zero, a number near it and its negative.
void test_a_fault_of_one_place(void)
{
    for (embed_u32 place = 1u; place < 128u; place++)
    {
        for (embed_u32 change = 0u; change < FAULT_CHANGES; change++)
        {
            fault_none();
            fault_place(place, fault_changed(KEM_ROOTS[place], change));
            each_refused();
        }
    }
}

// The same paper, sec 4: one fault in each layer leaves 2 of the 256 coefficients of a secret polynomial unknown.
void test_a_fault_in_each_layer(void)
{
    for (embed_u32 change = 0u; change < FAULT_CHANGES; change++)
    {
        for (embed_u32 group = 0u; group < 3u; group++)
        {
            fault_none();
            for (embed_u32 layer = 0u; layer < KEM_LAYERS; layer++)
            {
                const embed_u32 place = (1u << layer) + ((group * 29u) % (1u << layer));
                fault_place(place, fault_changed(KEM_ROOTS[place], change));
            }
            each_refused();
        }
    }
}

// Ravi and others, IACR ePrint 2022/824: one fault of the address gives zero for each twiddle.
void test_each_twiddle_at_zero(void)
{
    for (embed_u32 place = 0u; place < 128u; place++)
    {
        fault_place(place, 0u);
    }
    each_refused();
}

// Two faults of the last layer that keep the order of each root, and the square of each one.
void test_the_negatives_of_a_pair(void)
{
    for (embed_u32 place = 64u; place < 128u; place += 2u)
    {
        fault_none();
        fault_place(place, KEM_Q - KEM_ROOTS[place]);
        fault_place(place + 1u, KEM_Q - KEM_ROOTS[place + 1u]);
        each_refused();
    }
}

// The full table of a different root of the same order. It obeys the law of the table at each place.
void test_the_table_of_a_different_root(void)
{
    for (embed_u32 power = 3u; power < 12u; power += 2u)
    {
        fault_none();
        for (embed_u32 place = 1u; place < 128u; place++)
        {
            embed_u32 value = KEM_ONE;
            for (embed_u32 i = 0u; i < power; i++)
            {
                value = kem_mul(value, KEM_ROOTS[place]);
            }
            fault_place(place, value);
        }
        each_refused();
    }
}

// Two faults that agree: the first root is the square of a wrong number, and the check loads the same wrong number. The
// square of the first root is then not -1, and nothing else of the check shows it.
void test_two_faults_that_agree(void)
{
    KemWork *const set = KEM_WORK(WORK);
    for (embed_u32 change = 0u; change < 2u; change++)
    {
        fault_once(1u, change);
        const embed_u32 wrong = fault_changed(KEM_ROOTS[2], change);
        set->fault = 0u;
        kem_hold(set, 1u, kem_mul(wrong, wrong));
        TEST_ASSERT_EQUAL_UINT32(1u, g_fault.loads);
        TEST_ASSERT_FALSE(kem_sound(set));
    }
}

// A witness that gives 1 and not -1 proves nothing of the modulus, so no entry goes on. The number 1 is such a witness.
void test_a_witness_that_proves_nothing(void)
{
    fault_once(1u, 0u);
    refused(&ENTRIES[0]);
    embed_u32 power = 1u;
    for (embed_u32 i = 0u; i < KEM_HALF_ORDER; i++)
    {
        power = (power * 3u) % KEM_Q;
    }
    TEST_ASSERT_EQUAL_UINT32(KEM_Q - 1u, power);
}

// What the check keeps back: a fault of the first twiddle gives a public key that is not the one of the seed. The two
// keys together are the equations of the attack, and the flag is up before the key can go out.
void test_the_key_that_does_not_go_out(void)
{
    KemWork *const set = KEM_WORK(WORK);
    fault_place(1u, 0u);
    (void)draw(set->seed, KEM_SEED_LEN);
    kem_certify(set);
    kem_make(set, g_key[1], g_secret[1]);
    TEST_ASSERT_FALSE(kem_sound(set));
    TEST_ASSERT_TRUE(
        EMBED_CALL(memor.cmp, MemoriaCfg, .src = g_key[0], .other = g_key[1], .bytes = IDEMIP_ML_KEM_PUBLIC_LEN) != 0);
    TEST_ASSERT_FALSE(fault_cleared(g_key[1], IDEMIP_ML_KEM_PUBLIC_LEN));
}
