// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for the interfaces of ip4_route: the routes of one that fails (RFC 1812 sec 5.3.12.3) and of one that comes
// back (sec 5.3.12.4).
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/ip/ip4_route.h"

#include "support/borrows.h"
#include <unity.h>

#define CANARY 0x5Au
#define WORK_BYTES ((embed_word)(IDEMIP_IP4_ROUTE_BORROW + 16u))
#define IO IDEMIP_IP4_ROUTE_IO(work)

// RFC 5737 sec 3 has these addresses for documentation.
#define GW_A 0xC0000201u // on interface 0
#define GW_B 0xC6336401u // on interface 1
#define FAR 0xCB007109u
#define MASK24 0xFFFFFF00u

static embed_u8 *work;

static void add(embed_u32 dst, embed_u32 mask, embed_u32 gw, embed_u8 netif, embed_u16 metric)
{
    IO->add_args = (Ip4RouteAddArgs){.dst = dst, .netmask = mask, .gw = gw, .metric = metric, .netif = netif};
    IO->add_args.flags = (gw != 0u) ? IDEMIP_IP4_ROUTE_F_GATEWAY : 0u;
    Ip4Route.add(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO->status);
}

// A default gateway on each interface, and the one on interface 0 is the better one.
void setUp(void)
{
    idemip_test_borrow(&work, WORK_BYTES, idemip_owner_ip4_route);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0u, .bytes = IDEMIP_IP4_ROUTE_BORROW);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_IP4_ROUTE_BORROW, .val = CANARY, .bytes = 16u);
    Ip4Route.clear(work);
    add(0xC0000200u, MASK24, 0u, 0u, 0u);
    add(0u, 0u, GW_A, 0u, 1u);
    add(0u, 0u, GW_B, 1u, 2u);
}

void tearDown(void)
{
    for (embed_word i = IDEMIP_IP4_ROUTE_BORROW; i < WORK_BYTES; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, work[i], "a write landed past IDEMIP_IP4_ROUTE_BORROW");
    }
}

static IdemIpStatus link_is(embed_u8 netif, embed_bool up)
{
    IO->link_args = (Ip4RouteLinkArgs){.netif = netif, .up = up};
    Ip4Route.set_link(work);
    return IO->status;
}

// The next hop of @p dst, or 0 for none.
static embed_u32 hop(embed_u32 dst)
{
    IO->lookup_args = (Ip4RouteLookupArgs){.dst = dst};
    Ip4Route.lookup(work);
    return (IO->status == IDEMIP_OK) ? IO->path.next_hop : 0u;
}

// sec 5.3.12.3: "If other routes to the same destination and TOS are learned or remembered by the router, the router
// MUST choose the best alternate". sec 5.3.12.4: "a router MUST reenable any static routes that use that interface."
//
// RFC 1812 sec 3.3.6: "A router MUST have a mechanism for informing the routing software when a physical interface
// becomes available or unavailable to send packets because of administrative action."
// RFC 1812 sec 3.3.6: "A router MUST have a mechanism for informing the routing software when it detects a Link level
// interface has become available or unavailable, for any reason."
// RFC 1812 sec 5.3.12.3: "It MUST disable all static routes that make use of that interface."
void test_the_routes_of_an_interface_go_with_it_and_come_back(void)
{
    TEST_ASSERT_EQUAL_HEX32(GW_A, hop(FAR));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, link_is(0u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_HEX32(GW_B, hop(FAR));
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(GW_B, hop(0xC0000209u), "the connected network of the interface went too");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, link_is(1u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_HEX32(0u, hop(FAR));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IO->status);
    TEST_ASSERT_FALSE(IO->tos_blocked);
    TEST_ASSERT_FALSE(IO->path.direct);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, link_is(0u, EMBED_TRUE));
    TEST_ASSERT_EQUAL_HEX32(GW_A, hop(FAR));
    TEST_ASSERT_EQUAL_HEX32(0xC0000209u, hop(0xC0000209u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, link_is(1u, EMBED_TRUE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, link_is(0u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_HEX32(GW_B, hop(FAR));
}

// "a router MUST remove and stop advertising all routes in its forwarding database that make use of that interface." A
// row that the table made from a Redirect or for a path MTU does not come back with the interface.
void test_a_row_that_the_table_made_goes_for_good(void)
{
    IO->pmtu_args = (Ip4RoutePmtuArgs){.dst = FAR, .mtu = 1400u};
    Ip4Route.set_pmtu(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO->status);
    TEST_ASSERT_EQUAL_HEX32(GW_A, hop(FAR));
    TEST_ASSERT_EQUAL_UINT16(1400u, IO->path.pmtu);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, link_is(1u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(1400u, (hop(FAR), IO->path.pmtu), "the row is on the other interface");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, link_is(0u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, link_is(0u, EMBED_TRUE));
    TEST_ASSERT_EQUAL_HEX32(GW_A, hop(FAR));
    TEST_ASSERT_EQUAL_UINT16(0u, IO->path.pmtu);
    // Its place is free, and a row that the caller writes there is one that stays.
    add(FAR, 0xFFFFFFFFu, GW_B, 1u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, link_is(1u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_HEX32(GW_A, hop(FAR));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, link_is(1u, EMBED_TRUE));
    TEST_ASSERT_EQUAL_HEX32(GW_B, hop(FAR));
}

// The caller can write a row over one that the table made. It is a row of the caller then.
void test_a_row_of_the_caller_replaces_one_that_the_table_made(void)
{
    IO->pmtu_args = (Ip4RoutePmtuArgs){.dst = FAR, .mtu = 1400u};
    Ip4Route.set_pmtu(work);
    add(FAR, 0xFFFFFFFFu, GW_A, 0u, 9u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, link_is(0u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, link_is(0u, EMBED_TRUE));
    TEST_ASSERT_EQUAL_HEX32(GW_A, hop(FAR));
    const embed_u8 row = IO->index;
    TEST_ASSERT_EQUAL_HEX32(GW_A, hop(FAR + 1u));
    TEST_ASSERT_NOT_EQUAL_UINT8(row, IO->index);
}

// A route that comes in while its interface is down waits for the interface.
//
// RFC 1812 sec 5.3.12.4: "these routes MUST be evaluated along with all the other learned routes, and the router MUST
// make a decision as to which routes should be placed in the forwarding database."
void test_a_new_route_of_an_interface_that_is_down_waits(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, link_is(0u, EMBED_FALSE));
    add(FAR, 0xFFFFFFFFu, 0xC0000203u, 0u, 0u);
    TEST_ASSERT_EQUAL_HEX32(GW_B, hop(FAR));
    // The same route by the other interface is in use at once.
    add(FAR, 0xFFFFFFFFu, 0xC0000203u, 1u, 0u);
    TEST_ASSERT_EQUAL_HEX32(0xC0000203u, hop(FAR));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, link_is(0u, EMBED_TRUE));
    TEST_ASSERT_EQUAL_HEX32(0xC0000203u, hop(FAR));
    TEST_ASSERT_EQUAL_UINT8(1u, IO->netif);

    // The caller can remove a route while it waits.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, link_is(1u, EMBED_FALSE));
    IO->remove_args = (Ip4RouteRemoveArgs){.dst = FAR, .netmask = 0xFFFFFFFFu};
    Ip4Route.remove(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, link_is(1u, EMBED_TRUE));
    TEST_ASSERT_EQUAL_HEX32(GW_A, hop(FAR));
}

// A gateway that left its probes with no answer because the link was down gets a new start with the link.
void test_a_link_that_comes_back_raises_its_dead_gateways(void)
{
#if IDEMIP_ENABLE_IP4_DEAD_GATEWAY
    IO->now_ms = 0u;
    IO->advise_args = (Ip4RouteAdviseArgs){.gw = GW_A, .advice = IDEMIP_IP4_ADVICE_PROBED};
    for (embed_u32 sent = 0u; sent < IDEMIP_IP4_GATEWAY_PROBES; sent++)
    {
        Ip4Route.advise(work);
    }
    IO->now_ms = IDEMIP_IP4_GATEWAY_PROBE_MS;
    TEST_ASSERT_EQUAL_HEX32(GW_B, hop(FAR));
    // The link of the other interface says nothing of this gateway, and nor does a link that was up before.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, link_is(1u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, link_is(1u, EMBED_TRUE));
    TEST_ASSERT_EQUAL_HEX32(GW_B, hop(FAR));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, link_is(0u, EMBED_TRUE));
    TEST_ASSERT_EQUAL_HEX32(GW_B, hop(FAR));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, link_is(0u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, link_is(0u, EMBED_TRUE));
    TEST_ASSERT_EQUAL_HEX32(GW_A, hop(FAR));
    TEST_ASSERT_EQUAL_HEX32(0u, IO->ask.addr);
#else
    TEST_IGNORE_MESSAGE("this build has no dead gateway detection");
#endif
}

void test_a_link_that_the_table_cannot_take(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, link_is((embed_u8)IDEMIP_NETIF_COUNT, EMBED_FALSE));
    // A row can have an interface that this build does not count, and its link stays up.
    add(FAR, 0xFFFFFFFFu, GW_A, 200u, 0u);
    TEST_ASSERT_EQUAL_HEX32(GW_A, hop(FAR));
    mmgr_buf_zero(work, IDEMIP_IP4_ROUTE_BORROW);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, link_is(0u, EMBED_FALSE), "a borrow with no clear");
    Ip4Route.set_link(EMBED_NULL);
}
