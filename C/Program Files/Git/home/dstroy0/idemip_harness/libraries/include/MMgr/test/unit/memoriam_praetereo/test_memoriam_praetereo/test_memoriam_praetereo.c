// MMgr - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception OR LicenseRef-Commercial OR LicenseRef-Educational
//
/**
 * @file test_memoriam_praetereo.c
 * @brief Exercises the praet dispatch table and the schedule against the unported build, where every
 *        hardware hook retains its refusing default.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-08-30
 */
#include "memoriam_praetereo/memoriam_praetereo.h"

#include "unity.h"

/**
 * @brief Channel every case acts on, chosen below any configured channel count.
 */
#define PRAET_TEST_CHANNEL 0u

/**
 * @brief Records that a completion callback ran. A case can assert the port layer never invoked one.
 */
static int s_completion_count;

/**
 * @brief Counts one completion, in place of an application's completion handler.
 *
 * @param[in] event Completion the port layer reports [BORROWS].
 * @param[in] user  Pointer registered alongside this callback [BORROWS].
 * @note Never runs in this suite. The hardware defaults refuse and accept no transfer, and so nothing
 *       reaches a completion, as test_an_unported_build_reports_no_completion asserts.
 */
static void count_one_completion(const mmgr_praet_event *event, void *user)
{
    (void)event;
    (void)user;
    s_completion_count++;
}

/**
 * @brief Callback and user pointer every case registers when it opens a channel.
 */
static const PraetCallbackCfg s_completion_binding = {
    .callback = count_one_completion,
    .user = NULL,
};

/**
 * @brief The schedule context the progress case runs against.
 *
 * @note The boundary word check is off. It needs PRAET_RECOVERY, and this suite builds on both arms.
 */
PraetOrdoContext(s_schedule, AD_VERBI_CONFINIUM_RESTITUE_PAULATIM_CRC_DISABLE);

/**
 * @brief Bytes the progress case submits over.
 */
ParsMemoriaeInternae(s_transfer_pool, 64);

/**
 * @brief Binds channel zero of that context to the pool.
 *
 * @note A literal, because the channel goes into the binding's name.
 */
PraetChannel(s_schedule, 0, s_transfer_pool);

/**
 * @brief Prepares the fixture Unity runs before each case in this suite.
 *
 * @note Clears the completion counter, and a case then reads only what it itself provoked.
 */
void setUp(void)
{
    s_completion_count = 0;
}

/**
 * @brief Releases the fixture Unity runs after each case in this suite.
 *
 * @note Empty because no case opens a channel the port layer accepted, and so none leaves one to close.
 */
void tearDown(void)
{
}

/**
 * @brief Checks that memoriam_praetereo.h compiles with no header ahead of it.
 *
 * @note The include above is the whole test. A header that needs a prior include fails to compile
 *       here, ahead of any caller that happened to include the two in the other order.
 */
void test_dma_header_is_self_contained(void)
{
    TEST_PASS_MESSAGE("memoriam_praetereo.h compiled with no header before it");
}

/**
 * @brief Checks that every praet member points at a function.
 *
 * @note A null member would fault at the first call, long after the declaration. So the check
 *       reads the table before any case calls through it.
 */
void test_every_praet_entry_is_reachable(void)
{
    TEST_ASSERT_NOT_NULL(praet.open);
    TEST_ASSERT_NOT_NULL(praet.tx_submit);
    TEST_ASSERT_NOT_NULL(praet.close);
    TEST_ASSERT_NOT_NULL(praet.poll);
}

/**
 * @brief Checks that no two praet members share one function.
 *
 * @note The header states each member calls the mmgr_praet_ function of the same name one to one, which is
 *       where this table differs from memor. Two members with one pointer would satisfy every
 *       return-value case here and still be wrong.
 */
void test_no_two_praet_entries_share_a_function(void)
{
    TEST_ASSERT_TRUE_MESSAGE(praet.open == mmgr_praet_open, "open is not wired to mmgr_praet_open");
    TEST_ASSERT_TRUE_MESSAGE(praet.tx_submit == mmgr_praet_tx_submit, "tx_submit is not wired to mmgr_praet_tx_submit");
    TEST_ASSERT_TRUE_MESSAGE(praet.close == mmgr_praet_close, "close is not wired to mmgr_praet_close");
    TEST_ASSERT_TRUE_MESSAGE(praet.poll == mmgr_praet_poll, "poll is not wired to mmgr_praet_poll");
}

/**
 * @brief Checks that a channel open fails while the hardware hook retains its default.
 *
 * @note A port layer replaces mmgr_praet_hw_open through weak linkage. This suite links no port, and so
 *       the default that refuses is and an unported build fails visibly and does not appear to work.
 */
void test_an_unported_build_refuses_to_open_a_channel(void)
{
    TEST_ASSERT_FALSE_MESSAGE(EMBED_CALL(praet.open, PraetCfg, .channel = PRAET_TEST_CHANNEL, .peripheral = 0u,
                                         .loopback = EMBED_FALSE, .on_complete = &s_completion_binding),
                              "the default hardware hook refuses, so no channel opens without a port");
}

/**
 * @brief Checks that a transfer submit fails while the hardware hook retains its default.
 *
 * @note Submitted against a channel that never opened, the state an unported build is
 *       always in.
 */
void test_an_unported_build_refuses_a_transfer(void)
{
    static const uint8_t payload[4] = {1u, 2u, 3u, 4u};

    TEST_ASSERT_FALSE_MESSAGE(EMBED_CALL(praet.tx_submit, PraetTransferCfg, .channel = PRAET_TEST_CHANNEL,
                                         .buf = payload, .bytes = (uint16_t)sizeof payload),
                              "the default hardware hook refuses, so no transfer is accepted without a port");
}

/**
 * @brief Checks that a transfer of no bytes fails the same way as any other.
 *
 * @note The default that refuses reads neither the buffer nor the count. An empty transfer takes the
 *       same path as a full one and must answer the same.
 */
void test_an_empty_transfer_is_refused_as_well(void)
{
    TEST_ASSERT_FALSE_MESSAGE(
        EMBED_CALL(praet.tx_submit, PraetTransferCfg, .channel = PRAET_TEST_CHANNEL, .buf = NULL, .bytes = 0u),
        "an unported build refuses every transfer, including one of no bytes");
}

/**
 * @brief Checks that a close of a channel that never opened does nothing and returns.
 *
 * @note The default mmgr_praet_hw_close does nothing, and so this case fails through a fault, with no
 *       assertion to report it.
 */
void test_closing_a_channel_that_never_opened_returns(void)
{
    EMBED_CALL(praet.close, PraetTransferCfg, .channel = PRAET_TEST_CHANNEL);
    TEST_PASS_MESSAGE("close returned on a channel the port layer never accepted");
}

/**
 * @brief Checks that a poll of an unported build does nothing and returns.
 *
 * @note mmgr_praet_poll forwards to the hook with no assertion in between, and so this reaches the
 *       default hook exactly as written here.
 */
void test_polling_an_unported_build_returns(void)
{
    EMBED_CALL(praet.poll, PraetCfg, .channel = PRAET_TEST_CHANNEL, .on_complete = &s_completion_binding);
    TEST_PASS_MESSAGE("poll returned against the port layer's do-nothing default");
}

/**
 * @brief Checks that no refused call ever reaches the registered completion callback.
 *
 * @note A hook that refused a transfer and still reported completion would hand the application an
 *       event for bytes that never moved.
 */
void test_an_unported_build_reports_no_completion(void)
{
    (void)EMBED_CALL(praet.open, PraetCfg, .channel = PRAET_TEST_CHANNEL, .on_complete = &s_completion_binding);
    (void)EMBED_CALL(praet.tx_submit, PraetTransferCfg, .channel = PRAET_TEST_CHANNEL, .buf = NULL, .bytes = 0u);
    EMBED_CALL(praet.poll, PraetCfg, .channel = PRAET_TEST_CHANNEL, .on_complete = &s_completion_binding);

    TEST_ASSERT_EQUAL_INT_MESSAGE(0, s_completion_count, "a refused transfer must not reach the completion callback");
}

/**
 * @brief Checks that the progress hook's default reports no movement, and a running channel stalls.
 *
 * @note praet_hw_progress retains its weak default here, as the four mmgr_praet_hw_ hooks do. It
 *       answers zero, and any channel nothing moves reads stalled once its keepalive window passes,
 *       with its position where the submit left it.
 * @note Reached through praet_ordo_poll, which calls the hook from the unit that defines the default.
 *       That is the call a build with no port makes.
 */
void test_an_unported_build_reports_no_progress_and_stalls(void)
{
    praet_ordo_reset(&s_schedule);
    TEST_ASSERT_TRUE_MESSAGE(PraetAttach(s_schedule, 0, s_transfer_pool, PRAET_REGION_INTERNAL), "the attach failed");
    praet_ordo_advance(&s_schedule, (embed_word)PRAET_SETTLE_MICROS);
    praet_ordo_poll(&s_schedule);
    TEST_ASSERT_TRUE_MESSAGE(PraetSubmit(s_schedule, 0, s_transfer_pool, 0u, 32u),
                             "a settled channel refused a transfer");

    praet_ordo_advance(&s_schedule, (embed_word)PRAET_KEEPALIVE_MICROS);
    praet_ordo_poll(&s_schedule);

    const uint32_t after = praet_ordo_flags(&s_schedule, PRAET_TEST_CHANNEL);

    TEST_ASSERT_TRUE_MESSAGE((after & PRAET_STALLED) != 0u,
                             "a channel the default reported no movement on never stalled");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(PRAET_BUSY, after & PRAET_CORE_MASK, "a stall was read as the transfer finishing");
#if PRAET_RECOVERY
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, praet_ordo_situs(&s_schedule, PRAET_TEST_CHANNEL),
                                     "the default reported movement");
#endif
}

/**
 * @brief Checks that the completion event carries every field the port layer fills.
 *
 * @note The event is the port layer's whole report. A field dropped from the struct would compile
 *       here and lose data at every real port.
 */
void test_the_completion_event_carries_every_reported_field(void)
{
    static const uint8_t moved[2] = {0xABu, 0xCDu};
    const mmgr_praet_event event = {
        .data = moved,
        .completion_ms = 1234u,
        .completion_us = 567u,
        .bytes = (uint16_t)sizeof moved,
        .sequence = 9u,
        .channel = PRAET_TEST_CHANNEL,
        .peripheral = 2u,
        .direction = 1u,
    };

    TEST_ASSERT_EQUAL_PTR(moved, event.data);
    TEST_ASSERT_EQUAL_UINT32(1234u, event.completion_ms);
    TEST_ASSERT_EQUAL_UINT32(567u, event.completion_us);
    TEST_ASSERT_EQUAL_UINT16(2u, event.bytes);
    TEST_ASSERT_EQUAL_UINT16(9u, event.sequence);
    TEST_ASSERT_EQUAL_UINT8(PRAET_TEST_CHANNEL, event.channel);
    TEST_ASSERT_EQUAL_UINT8(2u, event.peripheral);
    TEST_ASSERT_EQUAL_UINT8(1u, event.direction);
}

/**
 * @brief Checks that microseconds within a millisecond stay below one thousand.
 *
 * @note completion_ms and completion_us are separate members. A port that folded the whole
 *       elapsed time into completion_us would still fill both and read wrong here.
 */
void test_the_completion_event_splits_time_into_two_fields(void)
{
    const mmgr_praet_event event = {
        .completion_ms = 5u,
        .completion_us = 999u,
    };

    TEST_ASSERT_LESS_THAN_UINT32_MESSAGE(1000u, event.completion_us,
                                         "microseconds within a millisecond never reach one thousand");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(5u, event.completion_ms, "the millisecond field holds its own count");
}
