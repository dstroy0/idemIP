// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for the path of an IPv4 datagram on its own. test_output takes the same paths to the frames.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/ip/ip4_path.h"

#include "src/ip/ip4_addr.h"
#include "src/ip/ip4_route.h"
#include "src/netif/loopif.h"
#include "src/netif/netif.h"
#include "support/borrows.h"
#include <unity.h>

// RFC 5737 sec 3 has these addresses for documentation.
#define LOCAL 0xC0000201u
#define PEER 0xC0000209u
#define GATEWAY 0xC00002FEu
#define FAR 0xCB007109u
#define GROUP 0xEF010203u
#define ANY IDEMIP_PATH_NETIF_ANY

static uint8_t *netif_mem;
static uint8_t *ip4_addr_mem;
static uint8_t *route_mem;
static uint8_t *phy_mem;
static Ip4PathArgs g_args;
static Ip4Path g_path;

static void set_flags(uint8_t netif, uint16_t set, uint16_t clear)
{
    IDEMIP_NETIF_IO(netif_mem)->if_args = (NetifIfArgs){.set = set, .clear = clear, .index = netif};
    Netif.set_flags(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NETIF_IO(netif_mem)->status);
}

static void bind_if(uint8_t netif, uint32_t addr, uint32_t mask, uint32_t gw, uint16_t flags)
{
    static const uint8_t mac[IDEMIP_MAC_LEN] = {0x02u, 0u, 0u, 0u, 0u, 1u};
    NetifIo *const nf = IDEMIP_NETIF_IO(netif_mem);
    nf->bind_args = (NetifBindArgs){.phy = phy_mem, .hwaddr = mac, .mtu = 1500u, .index = netif};
    Netif.bind(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
    set_flags(netif, (uint16_t)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP | flags), 0u);
    nf->addr4_args = (NetifAddr4Args){.addr = addr, .mask = mask, .gw = gw, .index = netif};
    Netif.set_addr4(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
}

static IdemIpPathError ask(uint32_t dst, uint32_t src, uint8_t on)
{
    g_args.dst = dst;
    g_args.src = src;
    g_args.on = on;
    return ip4_path.choose(&g_args, &g_path);
}

void setUp(void)
{
    idemip_test_borrow(&netif_mem, IDEMIP_NETIF_BORROW, idemip_owner_netif);
    idemip_test_borrow(&ip4_addr_mem, IDEMIP_IP4_ADDR_BORROW, idemip_owner_ip4_addr);
    idemip_test_borrow(&route_mem, IDEMIP_IP4_ROUTE_BORROW, idemip_owner_ip4_route);
    idemip_test_borrow(&phy_mem, IDEMIP_PHY_BORROW, idemip_owner_phy);
    Netif.clear(netif_mem);
    Ip4Addr.clear(ip4_addr_mem);
    Ip4Route.clear(route_mem);
    g_args = (Ip4PathArgs){.netif = netif_mem, .ip4_addr = ip4_addr_mem, .ip4_route = route_mem, .now_ms = 5000u};
}

void tearDown(void)
{
}

void test_operands_that_no_path_can_have(void)
{
    bind_if(0u, LOCAL, 0xFFFFFF00u, GATEWAY, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_ARGS, ip4_path.choose(NULL, &g_path));
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_ARGS, ip4_path.choose(&g_args, NULL));
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_ARGS, ask(PEER, 0u, IDEMIP_NETIF_COUNT));
    g_args.netif = NULL;
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_ARGS, ask(PEER, 0u, ANY));
    TEST_ASSERT_EQUAL_UINT8(ANY, g_path.netif);
    g_args.netif = netif_mem;
    g_args.ip4_addr = NULL;
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_ARGS, ask(PEER, 0u, ANY));
}

// RFC 1122 sec 3.3.1.1 and sec 3.3.1.2.
void test_a_neighbor_is_its_own_next_hop_and_a_far_host_is_not(void)
{
    bind_if(0u, LOCAL, 0xFFFFFF00u, GATEWAY, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(PEER, 0u, ANY));
    TEST_ASSERT_EQUAL_HEX32(PEER, g_path.next_hop);
    TEST_ASSERT_EQUAL_HEX32(LOCAL, g_path.src);
    TEST_ASSERT_FALSE(g_path.routed);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(FAR, 0u, ANY));
    TEST_ASSERT_EQUAL_HEX32(GATEWAY, g_path.next_hop);
    TEST_ASSERT_TRUE(g_path.routed);
    TEST_ASSERT_EQUAL_UINT16(1500u, g_path.mtu);
    TEST_ASSERT_EQUAL_UINT8(0u, ip4_path.owner(netif_mem, LOCAL));
    TEST_ASSERT_EQUAL_UINT8(ANY, ip4_path.owner(netif_mem, PEER));
}

// RFC 1122 sec 3.2.1.3 (g) keeps the loopback interface inside the host, so its record is no link. A group and the
// limited broadcast go out on the first link behind it.
void test_the_loopback_record_is_no_link(void)
{
    bind_if(0u, 0x7F000001u, 0xFF000000u, 0u, (uint16_t)IDEMIP_NETIF_FLAG_LOOPBACK);
    bind_if(1u, LOCAL, 0xFFFFFF00u, GATEWAY, 0u);
    static const uint32_t dst[3] = {GROUP, 0xFFFFFFFFu, PEER};
    for (unsigned i = 0u; i < 3u; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(dst[i], 0u, ANY));
        TEST_ASSERT_EQUAL_UINT8(1u, g_path.netif);
        TEST_ASSERT_EQUAL_HEX32(LOCAL, g_path.src);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NO_ROUTE, ask(GROUP, 0u, 0u));
}
