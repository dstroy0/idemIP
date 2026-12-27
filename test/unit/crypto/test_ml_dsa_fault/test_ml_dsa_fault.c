// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Faults of the twiddle constants of ML-DSA. The suite has the module itself, so each fault goes into the butterflies
// that the library runs. The entries below come in the place of those of the library.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "support/twiddle_fault.h"

#include "src/crypto/pqc/ml_dsa.c"

#include <unity.h>

#define KEY_LEN IDEMIP_ML_DSA_44_PUBLIC_LEN
#define SECRET_LEN IDEMIP_ML_DSA_44_SECRET_LEN
#define SIGNATURE_LEN IDEMIP_ML_DSA_44_SIGNATURE_LEN

static embed_u64 g_words[(IDEMIP_ML_DSA_WORK_BYTES + 7u) / 8u];
#define WORK ((embed_u8 *)(void *)g_words)

static embed_u8 g_key[2][KEY_LEN];
static embed_u8 g_secret[2][SECRET_LEN];
static embed_u8 g_signature[2][SIGNATURE_LEN];
static embed_u8 g_seed[DSA_SEED_LEN];
static const embed_u8 TEXT[4] = {1u, 2u, 3u, 4u};
static const MlDsaMessage MESSAGE = {.octets = TEXT, .len = 4u};

// The same octets each time, so a pair of runs differs by the fault alone.
static embed_bool draw(embed_u8 *out, embed_word len)
{
    for (embed_word at = 0u; at < len; at++)
    {
        out[at] = (embed_u8)((at * 5u) + 1u);
    }
    return EMBED_TRUE;
}

static embed_bool run_generate(void)
{
    return ml_dsa.generate(WORK, IDEMIP_ML_DSA_44, draw, g_key[1], g_secret[1], g_seed);
}
static embed_bool run_expand(void)
{
    embed_u8 seed[DSA_SEED_LEN];
    (void)draw(seed, EMBED_SIZEOF(seed));
    return ml_dsa.expand(WORK, IDEMIP_ML_DSA_44, seed, g_key[1], g_secret[1]);
}
static embed_bool run_check(void)
{
    return ml_dsa.check(WORK, IDEMIP_ML_DSA_44, g_secret[0], SECRET_LEN, g_key[1]);
}
static embed_bool run_sign(void)
{
    return ml_dsa.sign(WORK, IDEMIP_ML_DSA_44, draw, g_secret[0], SECRET_LEN, &MESSAGE, g_signature[1]);
}
static embed_bool run_verify(void)
{
    return ml_dsa.verify(WORK, IDEMIP_ML_DSA_44, g_key[0], KEY_LEN, &MESSAGE, g_signature[0], SIGNATURE_LEN);
}

typedef struct
{
    embed_bool (*run)(void);
    embed_u8 *out[2];
    embed_word len[2];
    embed_u32 stride; ///< the loads from one fault to the next one
    const char *name;
} Entry;
#define ENTRIES_COUNT 5u
static const Entry ENTRIES[ENTRIES_COUNT] = {
    {run_generate, {g_key[1], g_secret[1]}, {KEY_LEN, SECRET_LEN}, 17u, "generate"},
    {run_expand, {g_key[1], g_secret[1]}, {KEY_LEN, SECRET_LEN}, 19u, "expand"},
    {run_check, {g_key[1], g_key[1]}, {KEY_LEN, KEY_LEN}, 23u, "check"},
    {run_sign, {g_signature[1], g_signature[1]}, {SIGNATURE_LEN, SIGNATURE_LEN}, 101u, "sign"},
    {run_verify, {g_signature[1], g_signature[1]}, {0u, 0u}, 7u, "verify"},
};

void setUp(void)
{
    g_fault.table = DSA_ROOTS;
    g_fault.octets = EMBED_SIZEOF(DSA_ROOTS[0]);
    g_fault.places = DSA_N;
    g_fault.q = DSA_Q;
    fault_none();
    TEST_ASSERT_TRUE(ml_dsa.generate(WORK, IDEMIP_ML_DSA_44, draw, g_key[0], g_secret[0], EMBED_NULL));
    TEST_ASSERT_TRUE(ml_dsa.sign(WORK, IDEMIP_ML_DSA_44, draw, g_secret[0], SECRET_LEN, &MESSAGE, g_signature[0]));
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
        EMBED_CALL(memor.set, MemoriaCfg, .dst = entry->out[i], .val = 0, .bytes = entry->len[i]);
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
    for (embed_u32 i = 0u; i < ENTRIES_COUNT; i++)
    {
        refused(&ENTRIES[i]);
    }
}

void test_a_signature_with_no_fault(void)
{
    for (embed_u32 i = 0u; i < ENTRIES_COUNT; i++)
    {
        TEST_ASSERT_TRUE_MESSAGE(ENTRIES[i].run(), ENTRIES[i].name);
    }
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_signature[0], g_signature[1], SIGNATURE_LEN);
}

// A glitch at one load. The first load of an entry is the witness, which has a case of its own.
void test_a_fault_of_one_load(void)
{
    static const embed_u8 *const RIGHT[][2] = {{g_key[0], g_secret[0]},
                                               {g_key[0], g_secret[0]},
                                               {g_key[0], g_key[0]},
                                               {g_signature[0], g_signature[0]},
                                               {g_signature[0], g_signature[0]}};
    for (embed_u32 i = 0u; i < ENTRIES_COUNT; i++)
    {
        fault_none();
        TEST_ASSERT_TRUE(ENTRIES[i].run());
        const embed_u32 loads = g_fault.loads;
        TEST_ASSERT_GREATER_THAN_UINT32(2000u, loads);
        embed_u32 runs = 0u;
        embed_u32 caught = 0u;
        for (embed_u32 at = 2u; at <= loads; at += ENTRIES[i].stride)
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
    for (embed_u32 place = 1u; place < DSA_N; place++)
    {
        for (embed_u32 change = 0u; change < FAULT_CHANGES; change++)
        {
            fault_none();
            fault_place(place, fault_changed(DSA_ROOTS[place], change));
            refused(&ENTRIES[(place + change) % ENTRIES_COUNT]);
            refused(&ENTRIES[ENTRIES_COUNT - 1u]);
        }
    }
}

// The same paper, sec 4: one fault in each layer leaves 1 of the 256 coefficients of a secret polynomial unknown.
void test_a_fault_in_each_layer(void)
{
    for (embed_u32 change = 0u; change < FAULT_CHANGES; change++)
    {
        for (embed_u32 group = 0u; group < 3u; group++)
        {
            fault_none();
            for (embed_u32 layer = 0u; layer < DSA_LAYERS; layer++)
            {
                const embed_u32 place = (1u << layer) + ((group * 29u) % (1u << layer));
                fault_place(place, fault_changed(DSA_ROOTS[place], change));
            }
            each_refused();
        }
    }
}

// Ravi and others, IACR ePrint 2022/824: one fault of the address gives zero for each twiddle, and a verification that
// has it can take a forged signature.
void test_each_twiddle_at_zero(void)
{
    for (embed_u32 place = 0u; place < DSA_N; place++)
    {
        fault_place(place, 0u);
    }
    each_refused();
}

// Two faults of the last layer that keep the order of each root, and the square of each one.
void test_the_negatives_of_a_pair(void)
{
    for (embed_u32 place = 128u; place < DSA_N; place += 2u)
    {
        fault_none();
        fault_place(place, DSA_Q - DSA_ROOTS[place]);
        fault_place(place + 1u, DSA_Q - DSA_ROOTS[place + 1u]);
        refused(&ENTRIES[(place >> 1) % ENTRIES_COUNT]);
    }
}

// The full table of a different root of the same order. It obeys the law of the table at each place.
void test_the_table_of_a_different_root(void)
{
    for (embed_u32 power = 3u; power < 8u; power += 2u)
    {
        fault_none();
        for (embed_u32 place = 1u; place < DSA_N; place++)
        {
            embed_u32 value = DSA_ONE;
            for (embed_u32 i = 0u; i < power; i++)
            {
                value = dsa_mul(value, DSA_ROOTS[place]);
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
    DsaWork *const set = DSA_WORK(WORK);
    for (embed_u32 change = 0u; change < 2u; change++)
    {
        fault_once(1u, change);
        const embed_u32 wrong = fault_changed(DSA_ROOTS[2], change);
        set->fault = 0u;
        dsa_hold(set, 1u, dsa_mul(wrong, wrong));
        TEST_ASSERT_EQUAL_UINT32(1u, g_fault.loads);
        TEST_ASSERT_FALSE(dsa_sound(set));
    }
}

// A witness that gives no -1 proves nothing of the modulus, so no entry goes on.
void test_a_witness_that_proves_nothing(void)
{
    fault_once(1u, 0u);
    refused(&ENTRIES[0]);
}

// What the check keeps back: a fault of the first twiddle gives a public key that is not the one of the seed. The two
// keys together are the equations of the attack, and the flag is up before the key can go out.
void test_the_key_that_does_not_go_out(void)
{
    DsaWork *const set = DSA_WORK(WORK);
    fault_place(1u, 0u);
    (void)draw(set->commit, DSA_SEED_LEN);
    dsa_certify(set);
    dsa_make(set, &DSA_SETS[IDEMIP_ML_DSA_44], set->commit, g_key[1], g_secret[1]);
    TEST_ASSERT_FALSE(dsa_sound(set));
    TEST_ASSERT_TRUE(EMBED_CALL(memor.cmp, MemoriaCfg, .src = g_key[0], .other = g_key[1], .bytes = KEY_LEN) != 0);
    TEST_ASSERT_FALSE(fault_cleared(g_key[1], KEY_LEN));
}
