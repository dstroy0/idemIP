// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for pd_preferred: the borrow, and the list of prefixes with the P flag that RFC 9762 sec 7.1 has a client
// keep for each interface.

#include "src/idemip_config.h"

#include "endian/endian.h"

#include "src/core/timeouts.h"
#include "src/nd/pd_preferred.h"

#include "support/borrows.h"
#include <unity.h>

#define CANARY 0x5Au
#define WORK_BYTES ((embed_word)(IDEMIP_PD_PREFERRED_BORROW + 16))
#define IO(w) IDEMIP_PD_PREFERRED_IO(w)
#define OPT_BYTES 32u
#define P_FLAG IDEMIP_ICMP6_ND_PREFIX_FLAG_P
#define L_AND_A (IDEMIP_ICMP6_ND_PREFIX_FLAG_L | IDEMIP_ICMP6_ND_PREFIX_FLAG_A)
#define VALID_S 7200u

static embed_u8 *work_a;
static embed_u8 g_opt[OPT_BYTES];

static const embed_u8 g_one[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 1};
static const embed_u8 g_two[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 2};

void setUp(void)
{
    idemip_test_borrow(&work_a, WORK_BYTES, idemip_owner_pd_preferred);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0, .bytes = IDEMIP_PD_PREFERRED_BORROW);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a + IDEMIP_PD_PREFERRED_BORROW, .val = CANARY, .bytes = 16u);
    PdPreferred.clear(work_a);
}

void tearDown(void)
{
    for (embed_word i = IDEMIP_PD_PREFERRED_BORROW; i < WORK_BYTES; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, work_a[i], "a write landed past IDEMIP_PD_PREFERRED_BORROW");
    }
}

// One option of RFC 9762 sec 5 Figure 1.
static void option_put(const embed_u8 *prefix, embed_u8 len, embed_u8 flags, embed_u32 preferred_s)
{
    mmgr_buf_zero(g_opt, EMBED_SIZEOF(g_opt));
    g_opt[0] = IDEMIP_ICMP6_ND_OPT_PREFIX;
    g_opt[1] = IDEMIP_ICMP6_ND_OPT_PREFIX_LEN;
    g_opt[IDEMIP_ICMP6_ND_OPT_OFF_PREFIX_LEN] = len;
    g_opt[IDEMIP_ICMP6_ND_OPT_OFF_PREFIX_FLAGS] = flags;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_opt + IDEMIP_ICMP6_ND_OPT_OFF_VALID, .val = VALID_S,
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_opt + IDEMIP_ICMP6_ND_OPT_OFF_PREFERRED, .val = preferred_s,
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = g_opt + IDEMIP_ICMP6_ND_OPT_OFF_PREFIX, .at = prefix,
               .size = IDEMIP_IP6_ADDR_LEN);
}

static void give(embed_word len, embed_u32 now_ms)
{
    IO(work_a)->option_args = (PdPreferredOptionArgs){.option = g_opt, .len = len, .now_ms = now_ms};
    PdPreferred.option_in(work_a);
}

static void option_in(const embed_u8 *prefix, embed_u8 len, embed_u8 flags, embed_u32 preferred_s, embed_u32 now_ms)
{
    option_put(prefix, len, flags, preferred_s);
    give(EMBED_SIZEOF(g_opt), now_ms);
}

static IdemIpStatus tick(embed_u32 now_ms)
{
    IO(work_a)->tick_args.now_ms = now_ms;
    PdPreferred.tick(work_a);
    return IO(work_a)->status;
}

static void expect(IdemIpStatus status, embed_u8 prefixes, int changed, int started, int stopped)
{
    TEST_ASSERT_EQUAL_INT(status, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(prefixes, IO(work_a)->prefixes);
    TEST_ASSERT_EQUAL_INT_MESSAGE(changed, IO(work_a)->changed, "changed");
    TEST_ASSERT_EQUAL_INT_MESSAGE(started, IO(work_a)->started, "started");
    TEST_ASSERT_EQUAL_INT_MESSAGE(stopped, IO(work_a)->stopped, "stopped");
}

// RFC 9762 sec 7.1: "When the length of the list increases to one, the client SHOULD start requesting prefixes", and
// "When the length of the list decreases to zero, the client SHOULD stop requesting or renewing prefixes". A second
// prefix, and the loss of one of two, only change the list. An option that comes again changes nothing.
void test_the_list_starts_and_stops_the_client(void)
{
    option_in(g_one, 64u, P_FLAG | L_AND_A, 600u, 0u);
    expect(IDEMIP_OK, 1u, 1, 1, 0);
    TEST_ASSERT_FALSE(IO(work_a)->ignored);
    option_in(g_one, 64u, P_FLAG, 600u, 1000u);
    expect(IDEMIP_OK, 1u, 0, 0, 0);
    TEST_ASSERT_FALSE(IO(work_a)->ignored);
    option_in(g_two, 64u, P_FLAG, 600u, 1000u);
    expect(IDEMIP_OK, 2u, 1, 0, 0);
    option_in(g_one, 64u, P_FLAG, 0u, 2000u);
    expect(IDEMIP_OK, 1u, 1, 0, 0);
    option_in(g_two, 64u, P_FLAG, 0u, 2000u);
    expect(IDEMIP_OK, 0u, 1, 0, 1);
    option_in(g_two, 64u, P_FLAG, 0u, 2000u);
    expect(IDEMIP_OK, 0u, 0, 0, 0);
}

// RFC 9762 sec 7.1: the list has the prefixes "received from a PIO with the P flag set". An option with no P flag adds
// none and refreshes none. "the client receives a PIO for the prefix with a zero preferred lifetime" names no flag, so
// such an option removes the prefix.
void test_an_option_without_the_flag_adds_nothing(void)
{
    option_in(g_one, 64u, L_AND_A, 600u, 0u);
    expect(IDEMIP_OK, 0u, 0, 0, 0);
    TEST_ASSERT_TRUE(IO(work_a)->ignored);

    option_in(g_one, 64u, P_FLAG, 600u, 0u);
    option_in(g_one, 64u, L_AND_A, 6000u, 1000u);
    expect(IDEMIP_OK, 1u, 0, 0, 0);
    TEST_ASSERT_TRUE(IO(work_a)->ignored);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, tick(600000u), "an option with no P flag refreshed the prefix");

    option_in(g_one, 64u, P_FLAG, 600u, 700000u);
    option_in(g_one, 64u, L_AND_A, 0u, 700000u);
    expect(IDEMIP_OK, 0u, 1, 0, 1);
}

// RFC 9762 sec 7.1 has a rule for a client where "all PIOs processed by the client have the P bit set". A prefix with
// no P flag is in use until the longest preferred lifetime of one ends. The link-local prefix has no word on it.
void test_a_prefix_without_the_flag_is_in_use_until_its_end(void)
{
    static const embed_u8 local[IDEMIP_IP6_ADDR_LEN] = {0xFEu, 0x80u};
    option_in(g_one, 64u, P_FLAG, 6000u, 0u);
    TEST_ASSERT_FALSE(IO(work_a)->plain);
    option_in(local, 64u, L_AND_A, 600u, 0u);
    TEST_ASSERT_FALSE(IO(work_a)->plain);
    option_in(g_two, 64u, L_AND_A, 600u, 0u);
    TEST_ASSERT_TRUE(IO(work_a)->plain);
    option_in(g_two, 64u, L_AND_A, 60u, 1000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, tick(599999u));
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->plain, "a shorter lifetime took the place of a longer one");
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, tick(600000u));
    TEST_ASSERT_FALSE(IO(work_a)->plain);
    TEST_ASSERT_EQUAL_UINT8(1u, IO(work_a)->prefixes);

    option_in(g_two, 64u, 0u, 0xFFFFFFFFu, 600000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tick(0x70000000u));
    TEST_ASSERT_TRUE(IO(work_a)->plain);
    PdPreferred.clear(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->plain);
}

// RFC 9762 sec 7.1: "When a prefix's preferred lifetime becomes zero, either because the preferred lifetime expires"
// or by an option. The prefixes that expire at one time are one change, since each change is a Rebind.
void test_a_preferred_lifetime_that_ends_removes_the_prefix(void)
{
    option_in(g_one, 64u, P_FLAG, 600u, 0u);
    option_in(g_two, 64u, P_FLAG, 600u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, tick(599999u));
    expect(IDEMIP_BUSY, 2u, 0, 0, 0);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tick(600000u));
    expect(IDEMIP_OK, 0u, 1, 0, 1);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, tick(600001u));
    expect(IDEMIP_BUSY, 0u, 0, 0, 0);

    option_in(g_one, 64u, P_FLAG, 100u, 700000u);
    option_in(g_two, 64u, P_FLAG, 200u, 700000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tick(800000u));
    expect(IDEMIP_OK, 1u, 1, 0, 0);
}

// RFC 4861 sec 4.6.2: "A value of all one bits (0xffffffff) represents infinity." The clock of the caller has 32 bits,
// and it wraps after 49 days.
void test_an_infinite_lifetime_outlasts_the_wrap_of_the_clock(void)
{
    option_in(g_one, 64u, P_FLAG, 0xFFFFFFFFu, 0u);
    option_in(g_two, 64u, P_FLAG, 5000000u, 0u); // 57.9 days
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, tick(0x70000000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, tick(0xE0000000u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, tick(705032703u), "one millisecond before the end");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tick(705032704u)); // 5000000000 less 2^32
    expect(IDEMIP_OK, 1u, 1, 0, 0);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, tick(0x70000000u));
}

// RFC 9762 sec 7.1: "any PIO containing the link-local prefix MUST be ignored". RFC 4861 sec 4.6.2 has the Prefix
// Length "from 0 to 128", and the bits past it "ignored by the receiver".
void test_the_prefix_field_is_read_at_its_length(void)
{
    static const embed_u8 link_local[IDEMIP_IP6_ADDR_LEN] = {0xFE, 0x80};
    embed_u8 noisy[IDEMIP_IP6_ADDR_LEN];
    option_in(link_local, 64u, P_FLAG, 600u, 0u);
    expect(IDEMIP_OK, 0u, 0, 0, 0);
    TEST_ASSERT_TRUE(IO(work_a)->ignored);
    option_in(g_one, 129u, P_FLAG, 600u, 0u);
    expect(IDEMIP_OK, 0u, 0, 0, 0);
    TEST_ASSERT_TRUE(IO(work_a)->ignored);

    option_in(g_one, 64u, P_FLAG, 600u, 0u);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = noisy, .at = g_one, .size = EMBED_SIZEOF(noisy));
    noisy[15] = 0xFFu;
    option_in(noisy, 64u, P_FLAG, 600u, 0u);
    expect(IDEMIP_OK, 1u, 0, 0, 0);
    option_in(g_one, 56u, P_FLAG, 600u, 0u);
    expect(IDEMIP_OK, 2u, 1, 0, 0);
}

// An option of another type, one with another Length, and one that the message cuts short say nothing.
void test_an_option_that_is_not_a_prefix_information_option_is_ignored(void)
{
    option_put(g_one, 64u, P_FLAG, 600u);
    give(OPT_BYTES - 1u, 0u);
    expect(IDEMIP_OK, 0u, 0, 0, 0);
    TEST_ASSERT_TRUE(IO(work_a)->ignored);
    g_opt[1] = 3u;
    give(EMBED_SIZEOF(g_opt), 0u);
    TEST_ASSERT_TRUE(IO(work_a)->ignored);
    option_put(g_one, 64u, P_FLAG, 600u);
    g_opt[0] = IDEMIP_ICMP6_ND_OPT_MTU;
    give(EMBED_SIZEOF(g_opt), 0u);
    TEST_ASSERT_TRUE(IO(work_a)->ignored);
    expect(IDEMIP_OK, 0u, 0, 0, 0);
}

// A full list takes no new prefix, and it still refreshes and removes its own. A prefix that takes the place of another
// makes each advertisement a change, and each change a Rebind.
void test_a_full_list_stays_as_it_is(void)
{
    embed_u8 prefix[IDEMIP_IP6_ADDR_LEN];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = prefix, .at = g_one, .size = EMBED_SIZEOF(prefix));
    for (embed_u8 i = 0u; i < IDEMIP_PD_PREFERRED_PREFIXES; i++)
    {
        prefix[7] = i;
        option_in(prefix, 64u, P_FLAG, 600u, 0u);
        TEST_ASSERT_EQUAL_UINT8(i + 1u, IO(work_a)->prefixes);
    }
    option_in(g_two, 64u, P_FLAG, 600u, 0u);
    expect(IDEMIP_BUSY, IDEMIP_PD_PREFERRED_PREFIXES, 0, 0, 0);
    option_in(prefix, 64u, P_FLAG, 700u, 0u);
    expect(IDEMIP_OK, IDEMIP_PD_PREFERRED_PREFIXES, 0, 0, 0);
    option_in(prefix, 64u, P_FLAG, 0u, 0u);
    option_in(g_two, 64u, P_FLAG, 600u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
}

void test_a_borrow_that_is_not_cleared_and_a_null_operand_are_refused(void)
{
    PdPreferred.clear(EMBED_NULL);
    PdPreferred.option_in(EMBED_NULL);
    PdPreferred.tick(EMBED_NULL);
    IO(work_a)->option_args = (PdPreferredOptionArgs){.len = OPT_BYTES};
    PdPreferred.option_in(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0, .bytes = IDEMIP_PD_PREFERRED_BORROW);
    option_in(g_one, 64u, P_FLAG, 600u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, tick(0u));
}

// --- the wait ----------------------------------------------------------------

static embed_u32 wait_at(embed_u32 now_ms)
{
    IO(work_a)->tick_args.now_ms = now_ms;
    PdPreferred.wait(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    return IO(work_a)->until_ms;
}

// The wait ends when the first preferred lifetime does, and a lifetime of infinity has no end.
void test_the_wait_ends_with_the_first_lifetime(void)
{
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, wait_at(1000u));
    option_put(g_one, 64u, P_FLAG, 0xFFFFFFFFu);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_opt + IDEMIP_ICMP6_ND_OPT_OFF_VALID, .val = 0xFFFFFFFFu,
               .width = MMGR_ENDIAN_32);
    give(EMBED_SIZEOF(g_opt), 1000u);
    TEST_ASSERT_EQUAL_UINT8(1u, IO(work_a)->prefixes);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, wait_at(1000u));
    option_in(g_two, 64u, P_FLAG, 600u, 1000u);
    TEST_ASSERT_EQUAL_UINT32(600000u, wait_at(1000u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, tick(600999u), "the tick had work before the wait ended");
    TEST_ASSERT_EQUAL_UINT32(0u, wait_at(601000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tick(601000u));
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, wait_at(601000u));
    PdPreferred.wait(EMBED_NULL);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0, .bytes = IDEMIP_PD_PREFERRED_BORROW);
    PdPreferred.wait(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, IO(work_a)->until_ms);
}
