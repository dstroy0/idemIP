/* embedded_types - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception OR LicenseRef-Commercial OR LicenseRef-Educational
 *
 * Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
 * negotiated commercial licensing contract or an educator's license issued to you personally.
 */
/**
 * @file atomic_order_threads.c
 * @brief One writer and one reader for each operation of the atomics that writes a word. GenMC runs each execution
 *        that the memory model allows. The writer writes a plain word, then signals with the operation on a flag. The
 *        reader does the same operation on the flag, and where it finds the signal, it reads the plain word. The
 *        store pairs with the load. The reader reads the plain word as its writer wrote it.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-12-12
 *
 * @note A client for GenMC, run by harness.py prove. Each operation of the table states its order to each caller. The
 *       turnstile reaches some of them only with a fence after them, or on one word alone, and calls no store and no
 *       exchange. So this client holds the order of each operation by itself.
 * @note A plain word that a reader reads with no order after the write of its writer is a data race. GenMC reports
 *       it, and it reports a failed assertion.
 */
#include "embed_atomic.h"

#include <assert.h>
#include <pthread.h>

/** @brief The operations that the client holds, one writer and one reader for each. */
typedef enum
{
    ATOMIC_ORDER_STORE,
    ATOMIC_ORDER_EXCHANGE,
    ATOMIC_ORDER_SWAP_IF,
    ATOMIC_ORDER_FETCH_ADD,
    ATOMIC_ORDER_FETCH_OR,
    ATOMIC_ORDER_FETCH_AND,
    ATOMIC_ORDER_COUNT
} AtomicOrderOperation;

/** @brief The value that each writer writes into its plain word. */
#define ATOMIC_ORDER_DATA 7u
/** @brief The flag of the fetch-and at rest: bit 0 set. The writer clears bit 0 as its signal. */
#define ATOMIC_ORDER_AND_REST 3u

/** @brief The plain word of each operation. */
static embed_u32 s_data[ATOMIC_ORDER_COUNT];
/** @brief The flag of each operation. */
static embed_atomic_u32 s_flags[ATOMIC_ORDER_COUNT];
/** @brief The operation of each pair of threads, the argument of its writer and of its reader. */
static const AtomicOrderOperation s_operations[ATOMIC_ORDER_COUNT] = {
    ATOMIC_ORDER_STORE,     ATOMIC_ORDER_EXCHANGE, ATOMIC_ORDER_SWAP_IF,
    ATOMIC_ORDER_FETCH_ADD, ATOMIC_ORDER_FETCH_OR, ATOMIC_ORDER_FETCH_AND,
};

/** @brief Writes the plain word of the operation, then signals with the operation on its flag. */
static void *writer(void *operation_pointer)
{
    const AtomicOrderOperation operation = *(const AtomicOrderOperation *)operation_pointer;
    embed_atomic_u32 *const flag = &s_flags[operation];
    embed_u32 expected = 0u;

    s_data[operation] = ATOMIC_ORDER_DATA;
    switch (operation)
    {
    case ATOMIC_ORDER_STORE:
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = flag, .value = 1u);
        break;
    case ATOMIC_ORDER_EXCHANGE:
        (void)EMBED_CALL(embed_atomic_u32_table.exchange, EmbedAtomicU32ExchangeCfg, .word = flag, .value = 1u);
        break;
    case ATOMIC_ORDER_SWAP_IF:
        (void)EMBED_CALL(embed_atomic_u32_table.swap_if, EmbedAtomicU32SwapIfCfg, .word = flag, .expected = &expected,
                         .value = 1u);
        break;
    case ATOMIC_ORDER_FETCH_ADD:
        (void)EMBED_CALL(embed_atomic_u32_table.fetch_add, EmbedAtomicU32FetchAddCfg, .word = flag, .value = 1u);
        break;
    case ATOMIC_ORDER_FETCH_OR:
        (void)EMBED_CALL(embed_atomic_u32_table.fetch_or, EmbedAtomicU32FetchOrCfg, .word = flag, .value = 1u);
        break;
    default:
        (void)EMBED_CALL(embed_atomic_u32_table.fetch_and, EmbedAtomicU32FetchAndCfg, .word = flag, .value = 2u);
        break;
    }
    return NULL;
}

/** @brief Does the operation on its flag, and where it finds the signal of the writer, reads the plain word. */
static void *reader(void *operation_pointer)
{
    const AtomicOrderOperation operation = *(const AtomicOrderOperation *)operation_pointer;
    embed_atomic_u32 *const flag = &s_flags[operation];
    embed_u32 expected = 1u;
    embed_bool signalled = EMBED_FALSE;

    switch (operation)
    {
    case ATOMIC_ORDER_STORE:
        signalled = (embed_bool)(EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = flag) == 1u);
        break;
    case ATOMIC_ORDER_EXCHANGE:
        signalled = (embed_bool)(EMBED_CALL(embed_atomic_u32_table.exchange, EmbedAtomicU32ExchangeCfg, .word = flag,
                                            .value = 2u) == 1u);
        break;
    case ATOMIC_ORDER_SWAP_IF:
        signalled = EMBED_CALL(embed_atomic_u32_table.swap_if, EmbedAtomicU32SwapIfCfg, .word = flag,
                               .expected = &expected, .value = 2u);
        break;
    case ATOMIC_ORDER_FETCH_ADD:
        signalled = (embed_bool)(EMBED_CALL(embed_atomic_u32_table.fetch_add, EmbedAtomicU32FetchAddCfg, .word = flag,
                                            .value = 2u) == 1u);
        break;
    case ATOMIC_ORDER_FETCH_OR:
        signalled = (embed_bool)((EMBED_CALL(embed_atomic_u32_table.fetch_or, EmbedAtomicU32FetchOrCfg, .word = flag,
                                             .value = 2u) &
                                  1u) != 0u);
        break;
    default:
        signalled = (embed_bool)((EMBED_CALL(embed_atomic_u32_table.fetch_and, EmbedAtomicU32FetchAndCfg, .word = flag,
                                             .value = ATOMIC_ORDER_AND_REST) &
                                  1u) == 0u);
        break;
    }
    if (signalled)
    {
        assert(s_data[operation] == ATOMIC_ORDER_DATA);
    }
    return NULL;
}

int main(void)
{
    pthread_t threads[2u * ATOMIC_ORDER_COUNT];

    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &s_flags[ATOMIC_ORDER_FETCH_AND],
               .value = ATOMIC_ORDER_AND_REST);
    for (unsigned int operation = 0u; operation < ATOMIC_ORDER_COUNT; operation += 1u)
    {
        // Explicit casts drop the const of the operation, and each thread only reads it
        (void)pthread_create(&threads[2u * operation], NULL, writer, (void *)&s_operations[operation]);
        (void)pthread_create(&threads[(2u * operation) + 1u], NULL, reader, (void *)&s_operations[operation]);
    }
    for (unsigned int thread_index = 0u; thread_index < (2u * ATOMIC_ORDER_COUNT); thread_index += 1u)
    {
        (void)pthread_join(threads[thread_index], NULL);
    }
    return 0;
}
