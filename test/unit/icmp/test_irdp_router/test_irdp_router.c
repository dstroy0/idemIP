// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for irdp_router: the variables, the timers and the messages of RFC 1256 sec 4.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/idemip_config.h"

#include "endian/endian.h"

#include "src/icmp/irdp_router.h"

#include "src/checksum.h"
#include "support/borrows.h"
#include <unity.h>

#define CANARY 0x5Au
#define WORK_BYTES ((embed_word)(IDEMIP_IRDP_ROUTER_BORROW + 16u))
#define IO IDEMIP_IRDP_ROUTER_IO(work)
#define LONGEST 0xFFFFFFFFu // the draw that gives the end of a range
#define SHORTEST 0u         // and the one that gives its start

// RFC 5737 sec 3 has these addresses for documentation.
#define ADDR_A 0xC0000201u
#define ADDR_B 0xC6336401u
#define PEER 0xC0000209u
#define STRANGER 0xCB007109u
#define MASK24 0xFFFFFF00u

static embed_u8 *work;
static embed_u8 g_out[256];
static embed_u8 g_msg[16];
static IrdpRouterAddress g_addrs[4];
static IrdpRouterCfg g_cfg;

void setUp(void)
{
    idemip_test_borrow(&work, WORK_BYTES, idemip_owner_irdp_router);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0u, .bytes = IDEMIP_IRDP_ROUTER_BORROW);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_IRDP_ROUTER_BORROW, .val = CANARY, .bytes = 16u);
    mmgr_buf_zero(g_out, EMBED_SIZEOF(g_out));
    g_addrs[0] = (IrdpRouterAddress){.addr = ADDR_A, .netmask = MASK24};
    g_addrs[1] = (IrdpRouterAddress){.addr = ADDR_B, .netmask = MASK24, .preference = -5};
    g_addrs[2] = (IrdpRouterAddress){.addr = ADDR_B + 1u, .netmask = MASK24, .preference = IDEMIP_IRDP_NOT_DEFAULT};
    g_addrs[3] = (IrdpRouterAddress){.addr = ADDR_B + 2u, .netmask = MASK24, .hidden = EMBED_TRUE};
    g_cfg = (IrdpRouterCfg){.addresses = g_addrs, .count = 1u};
}

void tearDown(void)
{
    for (embed_word i = IDEMIP_IRDP_ROUTER_BORROW; i < WORK_BYTES; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, work[i], "a write landed past IDEMIP_IRDP_ROUTER_BORROW");
    }
}

// --- the helpers ---------------------------------------------------------------

static IdemIpStatus bind(void)
{
    IO->bind_args.cfg = &g_cfg;
    IrdpRouter.bind(work);
    return IO->status;
}

static IdemIpStatus at_time(void (*entry)(embed_u8 *), embed_u32 now_ms, embed_u32 rand)
{
    IO->time_args = (IrdpRouterTimeArgs){.now_ms = now_ms, .rand = rand};
    entry(work);
    return IO->status;
}

static IdemIpStatus build(embed_word cap)
{
    IO->build_args = (IrdpRouterBuildArgs){.out = g_out, .cap = cap};
    IrdpRouter.build(work);
    return IO->status;
}

// The first message goes out, and the interface is an advertising one at @p now.
static void advertise(embed_u32 now)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.start, now - 16000u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.tick, now, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build(EMBED_SIZEOF(g_out)));
    TEST_ASSERT_FALSE(IO->owed);
}

static void expect_message(embed_u8 count, embed_u16 lifetime)
{
    // Explicit cast narrows the read to its width.
    TEST_ASSERT_EQUAL_UINT(8u + (8u * count), IO->len);
    TEST_ASSERT_EQUAL_HEX8(9u, g_out[0]);
    TEST_ASSERT_EQUAL_HEX8(0u, g_out[1]);
    TEST_ASSERT_TRUE(idemip_cksum_valid(g_out, IO->len));
    TEST_ASSERT_EQUAL_UINT8(count, g_out[4]);
    TEST_ASSERT_EQUAL_UINT8(2u, g_out[5]);
    TEST_ASSERT_EQUAL_UINT16(
        lifetime, (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_out + 6u, .width = MMGR_ENDIAN_16));
}

static void expect_entry(embed_word at, embed_u32 addr, embed_u32 preference)
{
    // Explicit cast narrows the read to its width.
    TEST_ASSERT_EQUAL_HEX32(addr, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_out + 8u + (8u * at),
                                                        .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_HEX32(preference, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                              .src = g_out + 12u + (8u * at), .width = MMGR_ENDIAN_32));
}

static IdemIpStatus solicit_as(embed_u8 type, embed_u8 code, embed_word len, embed_u32 src, embed_u32 dst,
                               embed_u32 now, embed_u32 rand)
{
    mmgr_buf_zero(g_msg, EMBED_SIZEOF(g_msg));
    g_msg[0] = type;
    g_msg[1] = code;
    if (len >= 4u)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + 2u, .val = idemip_cksum(g_msg, len),
                   .width = MMGR_ENDIAN_16);
    }
    IO->solicit_args = (IrdpRouterSolicitArgs){.msg = g_msg, .len = len, .src = src, .dst = dst};
    return at_time(IrdpRouter.solicit, now, rand);
}

// --- the borrow and the variables ------------------------------------------------

void test_an_entry_needs_a_borrow_with_a_bind(void)
{
    void (*const entries[])(embed_u8 *) = {IrdpRouter.start, IrdpRouter.stop,  IrdpRouter.withdraw, IrdpRouter.solicit,
                                           IrdpRouter.tick,  IrdpRouter.build, IrdpRouter.wait};
    IrdpRouter.bind(EMBED_NULL);
    for (embed_word i = 0u; i < EMBED_SIZEOF(entries) / EMBED_SIZEOF(entries[0]); i++)
    {
        entries[i](EMBED_NULL);
        IO->status = IDEMIP_OK;
        entries[i](work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO->status);
    }
    IO->bind_args.cfg = EMBED_NULL;
    IrdpRouter.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO->status);
}

// sec 4.1 has the range of each variable, and RFC 1812 sec 4.3.3.10: "The implementation MUST include all the
// configuration variables specified for routers, with the specified defaults."
//
// RFC 1256 sec 4.1: "A router that implements the ICMP router discovery messages must allow for the following variables
// to be configured by system management;"
void test_the_ranges_of_the_variables(void)
{
    static const struct
    {
        embed_u16 max;
        embed_u16 min;
        embed_u16 lifetime;
        IdemIpStatus status;
    } cases[] = {
        {0u, 0u, 0u, IDEMIP_OK},       {3u, 0u, 0u, IDEMIP_ERR},    {4u, 3u, 4u, IDEMIP_OK},
        {4u, 0u, 0u, IDEMIP_OK},       {1800u, 0u, 0u, IDEMIP_OK},  {1801u, 0u, 0u, IDEMIP_ERR},
        {600u, 2u, 0u, IDEMIP_ERR},    {600u, 600u, 0u, IDEMIP_OK}, {600u, 601u, 0u, IDEMIP_ERR},
        {600u, 0u, 599u, IDEMIP_ERR},  {600u, 0u, 600u, IDEMIP_OK}, {600u, 0u, 9000u, IDEMIP_OK},
        {600u, 0u, 9001u, IDEMIP_ERR}, {0u, 601u, 0u, IDEMIP_ERR},  {0u, 0u, 599u, IDEMIP_ERR},
    };
    for (embed_word i = 0u; i < EMBED_SIZEOF(cases) / EMBED_SIZEOF(cases[0]); i++)
    {
        g_cfg.max_interval_s = cases[i].max;
        g_cfg.min_interval_s = cases[i].min;
        g_cfg.lifetime_s = cases[i].lifetime;
        TEST_ASSERT_EQUAL_INT(cases[i].status, bind());
    }
}

// An address of the list is one that a host can send to, and its mask selects a subnet.
void test_an_address_must_be_one_of_a_host(void)
{
    static const IrdpRouterAddress cases[] = {
        {.addr = 0u, .netmask = MASK24},          {.addr = 0xE0000001u, .netmask = MASK24},
        {.addr = 0x7F000001u, .netmask = MASK24}, {.addr = 0xFFFFFFFFu, .netmask = MASK24},
        {.addr = ADDR_A, .netmask = 0u},          {.addr = ADDR_A, .netmask = 0xFF00FF00u}};
    for (embed_word i = 0u; i < EMBED_SIZEOF(cases) / EMBED_SIZEOF(cases[0]); i++)
    {
        g_addrs[0] = cases[i];
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, bind());
    }
    g_addrs[0] = (IrdpRouterAddress){.addr = 0xA9FE0001u, .netmask = 0xFFFF0000u};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind());
    g_cfg.addresses = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, bind());
}

// sec 4.3 has an advertising interface with "at least one IP address whose configured Advertise flag is TRUE".
void test_an_interface_with_no_address_to_advertise_does_not_start(void)
{
    g_cfg.count = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind());
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, at_time(IrdpRouter.start, 0u, 0u));
    g_cfg.count = 1u;
    g_addrs[0].hidden = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, at_time(IrdpRouter.start, 0u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_IRDP_IDLE, IO->state);
    g_addrs[0].hidden = EMBED_FALSE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.start, 0u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_IRDP_ADVERTISING, IO->state);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, at_time(IrdpRouter.start, 0u, 0u), "it started already");
}

// --- the messages ------------------------------------------------------------------

// sec 3 and the defaults of sec 4.1: a lifetime of 3 * 600 seconds, a preference of 0, and the group 224.0.0.1.
void test_an_advertisement_has_each_address(void)
{
    advertise(16000u);
    expect_message(1u, 1800u);
    expect_entry(0u, ADDR_A, 0u);
    TEST_ASSERT_EQUAL_HEX32(0xE0000001u, IO->dst);

    // The address with its Advertise flag at FALSE stays out of the message.
    g_cfg.count = 4u;
    g_cfg.lifetime_s = 9000u;
    g_cfg.broadcast = EMBED_TRUE;
    advertise(16000u);
    expect_message(3u, 9000u);
    expect_entry(0u, ADDR_A, 0u);
    expect_entry(1u, ADDR_B, 0xFFFFFFFBu);
    expect_entry(2u, ADDR_B + 1u, 0x80000000u);
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFFu, IO->dst);
}

// sec 4.3: where "not all addresses fit in a single advertisement", "multiple advertisements are sent, with each except
// the last containing as many addresses as can fit."
void test_the_addresses_go_out_in_as_many_messages_as_they_need(void)
{
    g_cfg.count = 4u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.start, 0u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.tick, 16000u, LONGEST));
    TEST_ASSERT_TRUE(IO->owed);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, build(15u), "one address needs 16 octets");
    TEST_ASSERT_EQUAL_UINT(0u, IO->len);
    TEST_ASSERT_TRUE(IO->owed);
    IO->build_args.out = EMBED_NULL;
    IrdpRouter.build(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO->status);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build(31u));
    expect_message(2u, 1800u);
    expect_entry(1u, ADDR_B, 0xFFFFFFFBu);
    TEST_ASSERT_TRUE(IO->owed);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, at_time(IrdpRouter.tick, 16000u, LONGEST), "the rest still waits");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build(31u));
    expect_message(1u, 1800u);
    expect_entry(0u, ADDR_B + 1u, 0x80000000u);
    TEST_ASSERT_FALSE(IO->owed);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, build(31u));
}

// --- the timer ---------------------------------------------------------------------

// sec 4.3: a random value "between the interface's configured MinAdvertisementInterval and MaxAdvertisementInterval",
// and for the first MAX_INITIAL_ADVERTISEMENTS, 16 seconds at most.
void test_the_interval_is_short_at_first_and_random_after(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.start, 1000u, SHORTEST));
    embed_u32 now = 1000u;
    for (embed_u32 sent = 0u; sent < 3u; sent++)
    {
        TEST_ASSERT_EQUAL_UINT32(now + 16000u, IO->next_ms);
        TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, at_time(IrdpRouter.tick, now + 15999u, SHORTEST));
        now += 16000u;
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.tick, now, SHORTEST));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build(EMBED_SIZEOF(g_out)));
    }
    // The default MinAdvertisementInterval is .75 of 600 seconds.
    TEST_ASSERT_EQUAL_UINT32(now + 450000u, IO->next_ms);
    now += 450000u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.tick, now, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build(EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_UINT32(now + 600000u, IO->next_ms);
    now += 600000u;
    // "the actual randomly-chosen values should not be in units of whole seconds"
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.tick, now, 0x12345678u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build(EMBED_SIZEOF(g_out)));
    TEST_ASSERT_NOT_EQUAL(0u, (IO->next_ms - now) % 1000u);
    TEST_ASSERT_TRUE(IO->next_ms - now > 450000u && IO->next_ms - now < 600000u);
}

// An interval under 16 seconds stays as it is from the start. The clock can wrap between two messages.
void test_a_short_interval_across_the_end_of_the_clock(void)
{
    g_cfg.max_interval_s = 8u;
    g_cfg.min_interval_s = 5u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.start, 0xFFFFF000u, LONGEST));
    TEST_ASSERT_EQUAL_UINT32(0xFFFFF000u + 8000u, IO->next_ms);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, at_time(IrdpRouter.tick, 0xFFFFFFFFu, SHORTEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.tick, 3904u, SHORTEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build(EMBED_SIZEOF(g_out)));
    expect_message(1u, 24u);
    TEST_ASSERT_EQUAL_UINT32(8904u, IO->next_ms);
}

// --- the solicitations ---------------------------------------------------------------

// sec 4.2, each test of a Router Solicitation.
//
// RFC 1256 sec 4.2: "A router must silently discard any received Router Solicitation messages that do not satisfy the
// following validity checks:"
void test_a_solicitation_that_is_not_valid_is_discarded(void)
{
    static const struct
    {
        embed_u8 type;
        embed_u8 code;
        embed_word len;
        embed_u32 src;
        IdemIpStatus status;
    } cases[] = {{10u, 0u, 8u, PEER, IDEMIP_OK},      {10u, 0u, 8u, 0u, IDEMIP_OK},    {10u, 0u, 12u, PEER, IDEMIP_OK},
                 {9u, 0u, 8u, PEER, IDEMIP_ERR},      {10u, 1u, 8u, PEER, IDEMIP_ERR}, {10u, 0u, 7u, PEER, IDEMIP_ERR},
                 {10u, 0u, 8u, STRANGER, IDEMIP_ERR}, {10u, 0u, 0u, PEER, IDEMIP_ERR}};
    for (embed_word i = 0u; i < EMBED_SIZEOF(cases) / EMBED_SIZEOF(cases[0]); i++)
    {
        advertise(16000u);
        const embed_u32 before = IO->next_ms;
        TEST_ASSERT_EQUAL_INT(cases[i].status, solicit_as(cases[i].type, cases[i].code, cases[i].len, cases[i].src,
                                                          0xE0000002u, 17000u, SHORTEST));
        TEST_ASSERT_EQUAL_UINT32((cases[i].status == IDEMIP_OK) ? 17000u : before, IO->next_ms);
    }
    // A neighbor is one under the mask of any address, and the ICMP checksum is good.
    g_cfg.count = 2u;
    advertise(16000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit_as(10u, 0u, 8u, ADDR_B + 9u, 0xE0000002u, 17000u, SHORTEST));
    g_msg[5] ^= 1u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, at_time(IrdpRouter.solicit, 17000u, SHORTEST));
    IO->solicit_args.msg = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, at_time(IrdpRouter.solicit, 17000u, SHORTEST));
}

// sec 4.3: "a multicast response must be delayed, for a small random interval not greater than MAX_RESPONSE_DELAY",
// one message answers "multiple, closely-spaced solicitations", and it resets the timer.
//
// RFC 1256 sec 4.3: "a multicast response must be delayed, for a small random interval not greater than
// MAX_RESPONSE_DELAY"
void test_one_delayed_message_answers_each_solicitation(void)
{
    advertise(16000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit_as(10u, 0u, 8u, PEER, 0xE0000002u, 17000u, LONGEST));
    TEST_ASSERT_EQUAL_UINT32(19000u, IO->next_ms);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit_as(10u, 0u, 8u, PEER, 0xE0000002u, 18000u, LONGEST));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(19000u, IO->next_ms, "a later one does not move the message");
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, at_time(IrdpRouter.tick, 18999u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.tick, 19000u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build(EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_HEX32(0xE0000001u, IO->dst);
    TEST_ASSERT_EQUAL_UINT32(35000u, IO->next_ms);
    TEST_ASSERT_FALSE(IO->mismatch);
}

// sec 4.3: for a solicitation to a broadcast address, on an interface that advertises by multicast, "the router may
// send its response to the IP broadcast address instead", and the event "should be logged".
void test_a_solicitation_by_broadcast_gets_its_answer_by_broadcast(void)
{
    advertise(16000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit_as(10u, 0u, 8u, PEER, 0xFFFFFFFFu, 17000u, SHORTEST));
    TEST_ASSERT_TRUE(IO->mismatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.tick, 17000u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build(EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFFu, IO->dst);
    // The next message has the configured address again.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.tick, 33000u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build(EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_HEX32(0xE0000001u, IO->dst);

    // The broadcast of a subnet is one too, and an interface that advertises by broadcast has no mismatch.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit_as(10u, 0u, 8u, PEER, 0xC00002FFu, 34000u, SHORTEST));
    TEST_ASSERT_TRUE(IO->mismatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit_as(10u, 0u, 8u, PEER, ADDR_A, 34000u, SHORTEST));
    TEST_ASSERT_FALSE(IO->mismatch);
    g_cfg.broadcast = EMBED_TRUE;
    advertise(16000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit_as(10u, 0u, 8u, PEER, 0xFFFFFFFFu, 17000u, SHORTEST));
    TEST_ASSERT_FALSE(IO->mismatch);
}

// --- the end -------------------------------------------------------------------------

// sec 4.3: "a final multicast advertisement on the interface, identical to its previous transmission but with a
// Lifetime field of zero."
void test_a_stop_sends_one_message_with_no_lifetime(void)
{
    g_cfg.count = 2u;
    advertise(16000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.stop, 17000u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_IRDP_CEASING, IO->state);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, at_time(IrdpRouter.stop, 17000u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, solicit_as(10u, 0u, 8u, PEER, 0xE0000002u, 17000u, SHORTEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.tick, 17000u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build(16u));
    expect_message(1u, 0u);
    TEST_ASSERT_TRUE(IO->owed);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build(16u));
    expect_message(1u, 0u);
    expect_entry(0u, ADDR_B, 0xFFFFFFFBu);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IRDP_IDLE, IO->state);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, at_time(IrdpRouter.tick, 9000000u, LONGEST));

    // The interface can advertise again, with the short intervals of the start.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.start, 20000u, LONGEST));
    TEST_ASSERT_EQUAL_UINT32(36000u, IO->next_ms);
}

static embed_u32 until(embed_u32 now_ms)
{
    IO->time_args = (IrdpRouterTimeArgs){.now_ms = now_ms};
    IrdpRouter.wait(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO->status);
    return IO->until_ms;
}

// The wait is the time to the next work of tick, so a caller that sleeps for it is late for no message.
void test_the_wait_ends_when_a_tick_has_work(void)
{
    static const IrdpRouterAddress gone[] = {{.addr = ADDR_B, .netmask = MASK24}};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind());
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, until(0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.start, 0u, LONGEST));
    TEST_ASSERT_EQUAL_UINT32(16000u, until(0u));
    TEST_ASSERT_EQUAL_UINT32(1u, until(15999u));
    TEST_ASSERT_EQUAL_UINT32(0u, until(16001u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.tick, 16000u, LONGEST));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, until(16000u), "a message waits for its build");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build(EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_UINT32(16000u, until(16000u));
    IO->withdraw_args = (IrdpRouterWithdrawArgs){.addresses = gone, .count = 1u};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.withdraw, 16000u, LONGEST));
    TEST_ASSERT_EQUAL_UINT32(0u, until(16000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.tick, 16000u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build(EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.stop, 16000u, LONGEST));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, until(16000u), "the final message is due");
}

// sec 4.3 has an interface "become an advertising interface" again with its first address. The router "must commence
// transmission of periodic advertisements on the new advertising interface, limiting the first few advertisements to
// intervals no greater than MAX_INITIAL_ADVERT_INTERVAL." The time with no address can be past half of the clock.
//
// RFC 1256 sec 4.3: "the router must commence transmission of periodic advertisements on the new advertising interface"
void test_the_first_address_that_comes_back_starts_the_timer(void)
{
    const embed_u32 back = 0xC0000000u;
    advertise(16000u);
    g_addrs[0].hidden = EMBED_TRUE;
    TEST_ASSERT_EQUAL_UINT32(0u, until(17000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, at_time(IrdpRouter.tick, 17000u, LONGEST));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(IDEMIP_TIMEOUT_FOREVER, until(17000u), "there is nothing to say");
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, at_time(IrdpRouter.tick, back, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_IRDP_ADVERTISING, IO->state);
    g_addrs[0].hidden = EMBED_FALSE;
    TEST_ASSERT_EQUAL_UINT32(0u, until(back));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, at_time(IrdpRouter.tick, back, LONGEST));
    for (embed_u32 i = 0u; i < IDEMIP_IRDP_INITIAL_COUNT; i++)
    {
        const embed_u32 now = back + (i * 16000u);
        TEST_ASSERT_EQUAL_UINT32(16000u, until(now));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.tick, now + 16000u, LONGEST));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build(EMBED_SIZEOF(g_out)));
    }
    TEST_ASSERT_EQUAL_UINT32(600000u, until(back + 48000u));
}

// A stop in the middle of a message, and a stop with no address that a host knows.
void test_a_stop_ends_a_message_that_waits(void)
{
    g_cfg.count = 2u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.start, 0u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.tick, 16000u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build(16u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.stop, 16000u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.tick, 16000u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build(EMBED_SIZEOF(g_out)));
    expect_message(2u, 0u);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.start, 0u, LONGEST));
    g_addrs[0].hidden = EMBED_TRUE;
    g_addrs[1].hidden = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, at_time(IrdpRouter.tick, 16000u, LONGEST), "there is nothing to say");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.stop, 16000u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_IRDP_IDLE, IO->state);
}

// sec 4.3, for the addresses whose Advertise flags go to FALSE: "a single multicast advertisement containing only those
// address whose Advertise flags were set to FALSE, with a Lifetime field of zero."
void test_a_withdrawn_address_goes_out_alone_with_no_lifetime(void)
{
    static const IrdpRouterAddress gone[] = {
        {.addr = ADDR_B, .netmask = MASK24, .preference = -5, .hidden = EMBED_TRUE}};
    g_cfg.count = 2u;
    advertise(16000u);
    const embed_u32 next = IO->next_ms;
    g_addrs[1].hidden = EMBED_TRUE;
    IO->withdraw_args = (IrdpRouterWithdrawArgs){.addresses = gone, .count = 1u};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.withdraw, 17000u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, at_time(IrdpRouter.withdraw, 17000u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.tick, 17000u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build(EMBED_SIZEOF(g_out)));
    expect_message(1u, 0u);
    expect_entry(0u, ADDR_B, 0xFFFFFFFBu);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(next, IO->next_ms, "the message is not one of the timer");
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, at_time(IrdpRouter.tick, 17000u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.tick, next, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build(EMBED_SIZEOF(g_out)));
    expect_message(1u, 1800u);
    expect_entry(0u, ADDR_A, 0u);

    // A withdrawal waits for the message that is half out.
    g_addrs[1].hidden = EMBED_FALSE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.tick, next + 16000u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build(16u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.withdraw, next + 16000u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build(16u));
    expect_message(1u, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.tick, next + 16000u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build(16u));
    expect_message(1u, 0u);

    IO->withdraw_args.count = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, at_time(IrdpRouter.withdraw, next, LONGEST));
    IO->withdraw_args = (IrdpRouterWithdrawArgs){.addresses = EMBED_NULL, .count = 1u};
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, at_time(IrdpRouter.withdraw, next, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind());
    IO->withdraw_args = (IrdpRouterWithdrawArgs){.addresses = gone, .count = 1u};
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, at_time(IrdpRouter.withdraw, next, LONGEST), "it does not advertise");
}

// The caller can hide the last address between a tick and its build. No message goes out, and none waits.
void test_a_message_with_no_address_left_does_not_go_out(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.start, 0u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.tick, 16000u, LONGEST));
    g_addrs[0].hidden = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, build(EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_UINT(0u, IO->len);
    TEST_ASSERT_FALSE(IO->owed);
    // The same for the final message.
    g_addrs[0].hidden = EMBED_FALSE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.stop, 16000u, LONGEST));
    g_addrs[0].hidden = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, at_time(IrdpRouter.tick, 16000u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_IRDP_IDLE, IO->state);
}

// A withdrawal that waits goes out in front of the final message, also where no other address is left.
void test_a_stop_keeps_a_withdrawal_that_waits(void)
{
    static const IrdpRouterAddress gone[] = {{.addr = ADDR_A, .netmask = MASK24}};
    advertise(16000u);
    g_addrs[0].hidden = EMBED_TRUE;
    IO->withdraw_args = (IrdpRouterWithdrawArgs){.addresses = gone, .count = 1u};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.withdraw, 17000u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.stop, 17000u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_IRDP_CEASING, IO->state);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.tick, 17000u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build(EMBED_SIZEOF(g_out)));
    expect_message(1u, 0u);
    expect_entry(0u, ADDR_A, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, at_time(IrdpRouter.tick, 17000u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_IRDP_IDLE, IO->state);
}

// The caller can put an address in the list that no host can send to. It goes in no message, and no start takes it.
void test_a_change_of_the_list_to_a_bad_address(void)
{
    g_cfg.count = 2u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.start, 0u, LONGEST));
    g_addrs[0].addr = 0xE0000001u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpRouter.tick, 16000u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build(EMBED_SIZEOF(g_out)));
    expect_message(1u, 1800u);
    expect_entry(0u, ADDR_B, 0xFFFFFFFBu);

    g_addrs[0].addr = ADDR_A;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind());
    g_addrs[0].addr = 0xE0000001u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, at_time(IrdpRouter.start, 0u, LONGEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_IRDP_IDLE, IO->state);
}

// RFC 3021 sec 2.1: a subnet with a mask of 31 bits has two host addresses, and none of them is a broadcast.
void test_a_link_of_two_addresses_has_no_broadcast_of_its_subnet(void)
{
    g_addrs[0] = (IrdpRouterAddress){.addr = PEER, .netmask = 0xFFFFFFFEu};
    advertise(16000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit_as(10u, 0u, 8u, PEER - 1u, PEER, 17000u, SHORTEST));
    TEST_ASSERT_FALSE(IO->mismatch);
}
