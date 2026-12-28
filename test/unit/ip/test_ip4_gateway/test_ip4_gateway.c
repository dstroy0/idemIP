// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for the gateways of ip4_route: the dead gateway detection of RFC 1122 sec 3.3.1.4 and the choice of a new
// gateway in sec 3.3.1.5.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/ip/ip4_route.h"

#include "support/borrows.h"
#include <unity.h>

#define CANARY 0x5Au
#define WORK_BYTES ((embed_word)(IDEMIP_IP4_ROUTE_BORROW + 16u))
#define IO IDEMIP_IP4_ROUTE_IO(work)

// RFC 5737 sec 3 has these addresses for documentation.
#define GW_A 0xC0000201u
#define GW_B 0xC0000202u
#define GW_C 0xC6336401u
#define FAR 0xCB007109u
#define HOST 0xFFFFFFFFu

#define TR IDEMIP_IP4_GATEWAY_REROUTE_MS
#define TRY IDEMIP_IP4_GATEWAY_PROBE_MS
#define AGAIN IDEMIP_IP4_GATEWAY_RECHECK_MS

static embed_u8 *work;

static void add(embed_u32 dst, embed_u32 mask, embed_u32 gw, embed_u8 netif, embed_u16 metric)
{
    IO->add_args = (Ip4RouteAddArgs){.dst = dst, .netmask = mask, .gw = gw, .metric = metric, .netif = netif};
    IO->add_args.flags = (gw != 0u) ? IDEMIP_IP4_ROUTE_F_GATEWAY : 0u;
    Ip4Route.add(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO->status);
}

// Two default gateways on one interface, and A is the better one.
void setUp(void)
{
    idemip_test_borrow(&work, WORK_BYTES, idemip_owner_ip4_route);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0u, .bytes = IDEMIP_IP4_ROUTE_BORROW);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_IP4_ROUTE_BORROW, .val = CANARY, .bytes = 16u);
    Ip4Route.clear(work);
    add(0xC0000200u, 0xFFFFFF00u, 0u, 0u, 0u);
    add(0u, 0u, GW_A, 0u, 1u);
    add(0u, 0u, GW_B, 0u, 2u);
}

void tearDown(void)
{
    for (embed_word i = IDEMIP_IP4_ROUTE_BORROW; i < WORK_BYTES; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, work[i], "a write landed past IDEMIP_IP4_ROUTE_BORROW");
    }
}

// Where a datagram to @p dst goes at @p now.
static embed_u32 hop(embed_u32 dst, embed_u32 now)
{
    IO->now_ms = now;
    IO->lookup_args = (Ip4RouteLookupArgs){.dst = dst};
    Ip4Route.lookup(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO->status);
    return IO->path.next_hop;
}

static IdemIpStatus advise(embed_u32 gw, embed_u8 netif, IdemIpIp4Advice advice, embed_u32 now)
{
    IO->now_ms = now;
    IO->advise_args = (Ip4RouteAdviseArgs){.gw = gw, .netif = netif, .advice = advice};
    Ip4Route.advise(work);
    return IO->status;
}

// The gateway answers none of its probes from @p now, and each lookup is one for @p dst. The time after it is returned.
static embed_u32 kill(embed_u32 gw, embed_u32 dst, embed_u32 now)
{
    embed_u32 at = now;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, advise(gw, 0u, IDEMIP_IP4_ADVICE_BAD, at));
    for (embed_u32 sent = 0u; sent < IDEMIP_IP4_GATEWAY_PROBES; sent++)
    {
        TEST_ASSERT_EQUAL_HEX32(gw, hop(dst, at));
        TEST_ASSERT_EQUAL_HEX32(gw, IO->ask.addr);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, advise(gw, 0u, IDEMIP_IP4_ADVICE_PROBED, at));
        at += TRY;
    }
    return at;
}

// sec 3.3.1.4: pinging "MUST be used only when traffic is being sent to the gateway and when there is no other positive
// indication to suggest that the gateway is functioning."
//
// RFC 1122 sec 3.3.1.4: "hosts MUST NOT actively check the status of a first-hop gateway by simply pinging the gateway
// continuously."
void test_a_gateway_with_no_good_news_gets_a_probe(void)
{
    TEST_ASSERT_EQUAL_HEX32(GW_A, hop(FAR, TR - 1u));
    TEST_ASSERT_EQUAL_HEX32(0u, IO->ask.addr);
    TEST_ASSERT_EQUAL_HEX32(GW_A, hop(FAR, TR));
    TEST_ASSERT_EQUAL_HEX32(GW_A, IO->ask.addr);
    TEST_ASSERT_EQUAL_UINT8(0u, IO->ask.netif);

    // Good news starts the timer again, before a probe and after one.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, advise(GW_A, 0u, IDEMIP_IP4_ADVICE_GOOD, TR));
    TEST_ASSERT_EQUAL_HEX32(GW_A, hop(FAR, (2u * TR) - 1u));
    TEST_ASSERT_EQUAL_HEX32(0u, IO->ask.addr);
    TEST_ASSERT_EQUAL_HEX32(GW_A, hop(FAR, 2u * TR));
    TEST_ASSERT_EQUAL_HEX32(GW_A, IO->ask.addr);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, advise(GW_A, 0u, IDEMIP_IP4_ADVICE_PROBED, 2u * TR));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, advise(GW_A, 0u, IDEMIP_IP4_ADVICE_GOOD, (2u * TR) + 5u));
    TEST_ASSERT_EQUAL_HEX32(GW_A, hop(FAR, (2u * TR) + TRY));
    TEST_ASSERT_EQUAL_HEX32(0u, IO->ask.addr);

    // A destination on the link has no gateway.
    TEST_ASSERT_EQUAL_HEX32(0xC0000209u, hop(0xC0000209u, 10u * TR));
    TEST_ASSERT_EQUAL_HEX32(0u, IO->ask.addr);
}

// sec 3.3.1.4: "The IP layer MUST be able to detect the failure of a "next-hop" gateway", and sec 3.3.1.5: it "MUST
// select a different default gateway (assuming more than one default is known)".
//
// RFC 1122 sec 3.3.1.4: "A particular gateway SHOULD NOT be used indefinitely in the absence of positive indications
// that it is functioning."
void test_a_gateway_that_answers_no_probe_is_dead(void)
{
    embed_u32 now = kill(GW_A, FAR, 1000u);
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(GW_A, hop(FAR, now - 1u), "the last probe has its time to answer");
    TEST_ASSERT_EQUAL_HEX32(0u, IO->ask.addr);
    TEST_ASSERT_EQUAL_HEX32(GW_B, hop(FAR, now));
    TEST_ASSERT_EQUAL_HEX32(0u, IO->ask.addr);
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(GW_B, hop(FAR + 1u, now + 1u), "a new route takes it too");

    // One good word brings it back.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, advise(GW_A, 0u, IDEMIP_IP4_ADVICE_GOOD, now + 2u));
    TEST_ASSERT_EQUAL_HEX32(GW_A, hop(FAR, now + 2u));
}

// Bad advice alone does not end a gateway, and a caller that sends no probe never gets a dead one.
//
// RFC 1122 sec 3.2.2.1: "it MUST NOT be used as proof of a dead gateway"
void test_advice_without_a_probe_ends_no_gateway(void)
{
    for (embed_u32 at = 0u; at < 10u; at++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, advise(GW_A, 0u, IDEMIP_IP4_ADVICE_BAD, at * TRY));
        TEST_ASSERT_EQUAL_HEX32(GW_A, hop(FAR, at * TRY));
        TEST_ASSERT_EQUAL_HEX32(GW_A, IO->ask.addr);
    }
    // One probe is out, and more bad news does not send the next one early.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, advise(GW_A, 0u, IDEMIP_IP4_ADVICE_PROBED, 10u * TRY));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, advise(GW_A, 0u, IDEMIP_IP4_ADVICE_BAD, 10u * TRY));
    TEST_ASSERT_EQUAL_HEX32(GW_A, hop(FAR, (11u * TRY) - 1u));
    TEST_ASSERT_EQUAL_HEX32(0u, IO->ask.addr);
    // Each probe counts, also one that no lookup asked for.
    for (embed_u32 sent = 0u; sent < 300u; sent++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, advise(GW_A, 0u, IDEMIP_IP4_ADVICE_PROBED, 11u * TRY));
    }
    TEST_ASSERT_EQUAL_HEX32(GW_A, hop(FAR, 11u * TRY));
    TEST_ASSERT_EQUAL_HEX32(GW_B, hop(FAR, 12u * TRY));
}

// sec 3.3.1.5: "when the current default gateway is not the highest priority one, to "ping" the higher-priority
// gateways slowly to detect when they return to service."
void test_a_better_dead_gateway_gets_a_slow_probe(void)
{
    const embed_u32 dead = kill(GW_A, FAR, 0u);
    TEST_ASSERT_EQUAL_HEX32(GW_B, hop(FAR, dead));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, advise(GW_B, 0u, IDEMIP_IP4_ADVICE_GOOD, dead + AGAIN - 1u));
    TEST_ASSERT_EQUAL_HEX32(GW_B, hop(FAR, dead + AGAIN - 1u));
    TEST_ASSERT_EQUAL_HEX32(0u, IO->ask.addr);
    TEST_ASSERT_EQUAL_HEX32(GW_B, hop(FAR, dead + AGAIN));
    TEST_ASSERT_EQUAL_HEX32(GW_A, IO->ask.addr);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, advise(GW_A, 0u, IDEMIP_IP4_ADVICE_PROBED, dead + AGAIN));
    // Bad news of a dead gateway says nothing new.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, advise(GW_A, 0u, IDEMIP_IP4_ADVICE_BAD, dead + AGAIN));
    TEST_ASSERT_EQUAL_HEX32(GW_B, hop(FAR, dead + AGAIN + TRY));
    TEST_ASSERT_EQUAL_HEX32(0u, IO->ask.addr);

    // A dead gateway that is the worse one is not asked.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, advise(GW_A, 0u, IDEMIP_IP4_ADVICE_GOOD, dead + AGAIN + TRY));
    const embed_u32 later = dead + AGAIN + TRY;
    for (embed_u32 sent = 0u; sent < IDEMIP_IP4_GATEWAY_PROBES; sent++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, advise(GW_B, 0u, IDEMIP_IP4_ADVICE_PROBED, later));
    }
    TEST_ASSERT_EQUAL_HEX32(GW_A, hop(FAR, later + 1u));
    TEST_ASSERT_EQUAL_HEX32(0u, IO->ask.addr);
}

// With each gateway dead, a datagram still goes to the best one: there is no other way to learn that it came back.
void test_the_best_gateway_stays_when_each_one_is_dead(void)
{
    const embed_u32 first = kill(GW_A, FAR, 0u);
    TEST_ASSERT_EQUAL_HEX32(GW_B, hop(FAR, first));
    const embed_u32 second = kill(GW_B, FAR, first);
    TEST_ASSERT_EQUAL_HEX32(GW_A, hop(FAR, second));
    TEST_ASSERT_EQUAL_HEX32(0u, IO->ask.addr);
    TEST_ASSERT_EQUAL_HEX32(GW_A, hop(FAR, first + AGAIN));
    TEST_ASSERT_EQUAL_HEX32(GW_A, IO->ask.addr);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, advise(GW_B, 0u, IDEMIP_IP4_ADVICE_GOOD, first + AGAIN));
    TEST_ASSERT_EQUAL_HEX32(GW_B, hop(FAR, first + AGAIN));
}

// sec 3.3.1.4, the algorithm: "a new first-hop gateway would be chosen for all cache entries pointing to the failed
// gateway." sec 3.3.1.5 has a failed one that is not the default switch to a default gateway.
void test_each_row_of_a_dead_gateway_goes_to_another(void)
{
    // A Redirect gave the destination its own row, through A. RFC 1191 gave it a path MTU.
    IO->now_ms = 0u;
    IO->pmtu_args = (Ip4RoutePmtuArgs){.dst = FAR, .mtu = 1400u};
    Ip4Route.set_pmtu(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO->status);
    TEST_ASSERT_EQUAL_HEX32(GW_A, hop(FAR, 0u));
    TEST_ASSERT_EQUAL_UINT16(1400u, IO->path.pmtu);

    // The news comes by another destination.
    const embed_u32 dead = kill(GW_A, FAR + 1u, 0u);
    TEST_ASSERT_EQUAL_HEX32(GW_B, hop(FAR + 1u, dead));
    TEST_ASSERT_EQUAL_HEX32(GW_B, hop(FAR, dead));
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(0u, IO->path.pmtu, "the path MTU was one of the other path");
}

// A Redirect "from a particular gateway should be used as positive advice about that gateway" (sec 3.3.1.4), and it can
// point back to one that is dead (sec 3.3.1.5). The dead one gets no traffic for it.
void test_a_redirect_is_good_news_of_its_sender_alone(void)
{
    const embed_u32 dead = kill(GW_A, FAR, 0u);
    TEST_ASSERT_EQUAL_HEX32(GW_B, hop(FAR, dead));
    IO->now_ms = dead + TR;
    IO->redirect_args = (Ip4RouteRedirectArgs){.dst = FAR, .gw = GW_A, .src = GW_B};
    Ip4Route.redirect(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO->status);
    TEST_ASSERT_EQUAL_HEX32(GW_B, hop(FAR, dead + TR));
    TEST_ASSERT_EQUAL_HEX32(0u, IO->ask.addr);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, advise(GW_A, 0u, IDEMIP_IP4_ADVICE_GOOD, dead + TR));
    TEST_ASSERT_EQUAL_HEX32(GW_A, hop(FAR, dead + TR));
}

// A Redirect to a gateway that no row had starts its timer at the time of the Redirect.
void test_a_redirect_to_a_new_gateway_starts_its_timer(void)
{
    IO->now_ms = 10u * TR;
    IO->redirect_args = (Ip4RouteRedirectArgs){.dst = FAR, .gw = 0xC0000203u, .src = GW_A};
    Ip4Route.redirect(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO->status);
    TEST_ASSERT_EQUAL_HEX32(0xC0000203u, hop(FAR, (11u * TR) - 1u));
    TEST_ASSERT_EQUAL_HEX32(0u, IO->ask.addr);
    TEST_ASSERT_EQUAL_HEX32(0xC0000203u, hop(FAR, 11u * TR));
    TEST_ASSERT_EQUAL_HEX32(0xC0000203u, IO->ask.addr);
}

// A row that comes in after the news has the news, and the same address on another interface is another gateway.
void test_a_new_row_knows_that_its_gateway_is_dead(void)
{
    const embed_u32 dead = kill(GW_A, FAR, 0u);
    TEST_ASSERT_EQUAL_HEX32(GW_B, hop(FAR, dead));
    // The DHCP client writes its default route again.
    add(0u, 0u, GW_A, 0u, 1u);
    TEST_ASSERT_EQUAL_HEX32(GW_B, hop(FAR, dead));
    add(FAR, HOST, GW_A, 0u, 0u);
    TEST_ASSERT_EQUAL_HEX32(GW_B, hop(FAR, dead));
    // The row goes to the other interface, where nothing is known of that address.
    IO->now_ms = dead;
    add(FAR, HOST, GW_A, 1u, 0u);
    TEST_ASSERT_EQUAL_HEX32(GW_A, hop(FAR, dead));
    TEST_ASSERT_EQUAL_UINT8(1u, IO->netif);
    TEST_ASSERT_EQUAL_HEX32(0u, IO->ask.addr);
    TEST_ASSERT_EQUAL_HEX32(GW_A, hop(FAR, dead + TR));
    TEST_ASSERT_EQUAL_HEX32(GW_A, IO->ask.addr);
    TEST_ASSERT_EQUAL_UINT8(1u, IO->ask.netif);
}

// The rows that a dead gateway leaves can have no route for the Type of Service. The dead one is then the only route.
void test_a_dead_gateway_stays_where_the_others_have_no_type_of_service(void)
{
    Ip4Route.clear(work);
    IO->now_ms = 0u;
    add(0u, 0u, GW_A, 0u, 1u);
    IO->add_args = (Ip4RouteAddArgs){.gw = GW_B, .tos = 0x10u, .flags = IDEMIP_IP4_ROUTE_F_GATEWAY};
    Ip4Route.add(work);
    const embed_u32 dead = kill(GW_A, FAR, 0u);
    TEST_ASSERT_EQUAL_HEX32(GW_A, hop(FAR, dead));
    TEST_ASSERT_EQUAL_HEX32(0u, IO->ask.addr);
}

void test_an_advice_that_the_table_cannot_take(void)
{
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, advise(GW_C, 0u, IDEMIP_IP4_ADVICE_GOOD, 0u), "no row has it");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, advise(GW_A, 1u, IDEMIP_IP4_ADVICE_GOOD, 0u), "it is on interface 0");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, advise(0u, 0u, IDEMIP_IP4_ADVICE_BAD, 0u), "a link has no gateway");
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, advise(GW_A, 0u, (IdemIpIp4Advice)3u, 0u));
    mmgr_buf_zero(work, IDEMIP_IP4_ROUTE_BORROW);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, advise(GW_A, 0u, IDEMIP_IP4_ADVICE_GOOD, 0u), "a borrow with no clear");
    Ip4Route.advise(EMBED_NULL);
}
