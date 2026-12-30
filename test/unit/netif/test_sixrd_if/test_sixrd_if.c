// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for sixrd_if: the row and the default route of a 6rd tunnel. test_sixrd_link has its packets.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/ip/ipv6_defines.h"
#include "src/nd/nd6.h"
#include "src/netif/netif.h"
#include "src/netif/sixrd_if.h"
#include "test/support/borrows.h"

#include <unity.h>

#define NOW 5000u
#define SITE 0x0A646401u
#define RELAY 0x0A000001u

static const SixrdDomain g_domain = {
    .prefix = {0x20u, 0x01u, 0x0Du, 0xB8u}, .relay = RELAY, .prefix_len = 32u, .mask_len = 8u};
static const embed_u8 g_world[IDEMIP_IP6_ADDR_LEN] = {0x20u, 0x01u, 0x48u, 0x60u, [15] = 0x88u};
static const embed_u8 g_inside[IDEMIP_IP6_ADDR_LEN] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0x64u, 0x64u, 0x01u, [15] = 1u};

static embed_u8 *g_unit;
static embed_u8 *g_netif;
static embed_u8 *g_nd;

static SixrdIfIo *io(void)
{
    return IDEMIP_SIXRD_IF_IO(g_unit);
}

void setUp(void)
{
    idemip_test_borrow(&g_unit, IDEMIP_SIXRD_IF_BORROW, idemip_owner_sixrd_if);
    idemip_test_borrow(&g_netif, IDEMIP_NETIF_BORROW, idemip_owner_netif);
    idemip_test_borrow(&g_nd, IDEMIP_ND6_BORROW, idemip_owner_nd6);
    Netif.clear(g_netif);
    Nd6.clear(g_nd);
    SixrdIf.clear(g_unit);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
}

void tearDown(void)
{
    // Each borrow goes back with the pool of the case.
}

static IdemIpStatus bind(embed_u8 index, embed_u8 link)
{
    io()->bind_args = (SixrdIfBindArgs){.netif = g_netif, .nd6 = g_nd, .index = index, .link = link};
    SixrdIf.bind(g_unit);
    return io()->status;
}

static IdemIpStatus up(const SixrdDomain *domain, embed_u32 site)
{
    io()->up_args = (SixrdIfUpArgs){.domain = *domain, .site = site, .lease_s = 100u, .now_ms = NOW};
    SixrdIf.up(g_unit);
    return io()->status;
}

static const NetifIo *row(void)
{
    IDEMIP_NETIF_IO(g_netif)->if_args.index = 1u;
    Netif.get(g_netif);
    return IDEMIP_NETIF_IO(g_netif);
}

static embed_bool has_router(void)
{
    Nd6.router_any(g_nd);
    return (embed_bool)(IDEMIP_ND6_IO(g_nd)->status == IDEMIP_OK);
}

// RFC 5969 sec 9.1: "Absent more specific information, the 6rd Tunnel MTU SHOULD default to 1280 bytes." The row is
// down until there is a domain, and each of the two parts goes with it.
//
// RFC 5969 sec 7.1.1: "The CE MUST be able to configure the 6rd mechanism to be disabled, in which case the 6rd DHCP
// option, if received, is silently ignored."
// RFC 4213 sec 3.2.1: "By default, the MTU MUST be between 1280 and 1480 bytes (inclusive), but it SHOULD be 1280
// bytes."
// RFC 4213 sec 3.2.1: "If the default is not 1280 bytes, the implementation MUST have a configuration knob that can be
// used to change the MTU value."
void test_the_row_and_the_route_go_with_the_domain(void)
{
    static const embed_u16 both = (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_SIXRD_IF_NONE, io()->index);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(1u, 0u));
    TEST_ASSERT_EQUAL_UINT8(1u, io()->index);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_SIXRD_MTU, row()->mtu);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_NETIF_FLAG_TUNNEL, row()->flags);
    TEST_ASSERT_FALSE(has_router());
    IDEMIP_ND6_IO(g_nd)->tick_args.now_ms = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up(&g_domain, SITE));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(NOW, IDEMIP_ND6_IO(g_nd)->tick_args.now_ms, "the route has the clock of the call");
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_NETIF_FLAG_TUNNEL | both, row()->flags);
    TEST_ASSERT_TRUE(has_router());
    TEST_ASSERT_EQUAL_HEX32(SITE, io()->site);
    // The route has no end of its own, because the caller has the one of the lease.
    IDEMIP_ND6_IO(g_nd)->tick_args.now_ms = NOW + 0x7FFFFFFFu;
    Nd6.tick(g_nd);
    TEST_ASSERT_TRUE(has_router());
    // The same domain again changes nothing, and a new relay has the one route.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up(&g_domain, SITE));
    SixrdDomain other = g_domain;
    other.relay = RELAY + 1u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up(&other, SITE));
    SixrdIf.down(g_unit);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_NETIF_FLAG_TUNNEL, row()->flags);
    TEST_ASSERT_FALSE_MESSAGE(has_router(), "the first relay left with the second one");
    TEST_ASSERT_EQUAL_HEX32(0u, io()->site);
    TEST_ASSERT_EQUAL_UINT8(0u, io()->prefix_len);
    SixrdIf.down(g_unit);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, io()->status, "a tunnel that is down stays down");
}

// A domain that cannot be one, and a site with no address, end the tunnel that is there.
void test_a_domain_that_is_not_valid_ends_the_tunnel(void)
{
    SixrdDomain bad = g_domain;
    bad.mask_len = 33u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(1u, 0u));
    for (unsigned i = 0u; i < 2u; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up(&g_domain, SITE));
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, up((i == 0u) ? &bad : &g_domain, (i == 0u) ? SITE : 0u));
        TEST_ASSERT_FALSE(has_router());
        TEST_ASSERT_EQUAL_HEX32(0u, io()->site);
    }
}

// The end of the tunnel for a packet, and the test of one that came. A tunnel that is down has neither.
void test_a_tunnel_that_is_down_has_no_peer(void)
{
    embed_u8 packet[IDEMIP_IPV6_HDR_LEN] = {0x60u};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = packet + IDEMIP_IP6_OFF_SRC, .src = g_world, .bytes = IDEMIP_IP6_ADDR_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = packet + IDEMIP_IP6_OFF_DST, .src = g_inside,
               .bytes = IDEMIP_IP6_ADDR_LEN);
    const SixrdIfTakeArgs good = {.packet = packet, .len = EMBED_SIZEOF(packet), .from = RELAY, .to = SITE};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(1u, 0u));
    for (unsigned i = 0u; i < 2u; i++)
    {
        io()->peer_args.dst = g_world;
        SixrdIf.peer(g_unit);
        TEST_ASSERT_EQUAL_INT((i == 0u) ? IDEMIP_ERR : IDEMIP_OK, io()->status);
        io()->take_args = good;
        SixrdIf.take(g_unit);
        TEST_ASSERT_EQUAL_INT((i == 0u) ? IDEMIP_ERR : IDEMIP_OK, io()->status);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up(&g_domain, SITE));
    }
    TEST_ASSERT_EQUAL_HEX32(RELAY, io()->endpoint);
    TEST_ASSERT_EQUAL_INT(IDEMIP_SIXRD_OK, io()->verdict);
    // Each one of these is a datagram that is not of the tunnel.
    SixrdIfTakeArgs bad[3] = {good, good, good};
    bad[0].to = SITE + 1u;
    bad[1].packet = EMBED_NULL;
    bad[2].len = IDEMIP_IPV6_HDR_LEN - 1u;
    for (unsigned i = 0u; i < 3u; i++)
    {
        io()->take_args = bad[i];
        SixrdIf.take(g_unit);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    }
    io()->peer_args.dst = EMBED_NULL;
    SixrdIf.peer(g_unit);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
}

void test_a_bind_refuses_what_makes_no_tunnel(void)
{
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, bind(1u, 1u), "a tunnel in itself");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, bind(1u, IDEMIP_NETIF_COUNT), "no such link");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, bind(IDEMIP_NETIF_COUNT, 0u), "no such row");
    for (unsigned i = 0u; i < 2u; i++)
    {
        io()->bind_args = (SixrdIfBindArgs){
            .netif = (i == 0u) ? EMBED_NULL : g_netif, .nd6 = (i == 0u) ? g_nd : EMBED_NULL, .index = 1u};
        SixrdIf.bind(g_unit);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    }
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_SIXRD_IF_NONE, io()->index);
#if IDEMIP_RUNS_IP6_SUBNETS
    static embed_u8 *subnets; // no clear ran on it
    idemip_test_borrow(&subnets, IDEMIP_IP6_SUBNETS_BORROW, idemip_owner_ip6_subnets);
    io()->bind_args = (SixrdIfBindArgs){.netif = g_netif, .nd6 = g_nd, .subnets = subnets, .index = 1u};
    SixrdIf.bind(g_unit);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
#endif
    // Positive control.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(1u, 0u));
}

void test_an_entry_refuses_a_borrow_that_is_not_ready(void)
{
    void (*const each[])(embed_u8 *) = {SixrdIf.bind, SixrdIf.up, SixrdIf.down, SixrdIf.peer, SixrdIf.take};
    SixrdIf.clear(EMBED_NULL);
    for (unsigned i = 0u; i < EMBED_SIZEOF(each) / EMBED_SIZEOF(each[0]); i++)
    {
        each[i](EMBED_NULL);
        SixrdIf.clear(g_unit);
        if (i != 0u)
        {
            each[i](g_unit);
            TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "no bind");
        }
        EMBED_CALL(memor.set, MemoriaCfg, .dst = g_unit, .val = 0, .bytes = IDEMIP_SIXRD_IF_BORROW);
        io()->status = IDEMIP_OK;
        each[i](g_unit);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "no clear");
    }
}
