// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for dslite_if: the row and the address of a DS-Lite tunnel, and the name of its AFTR. test_dslite_link has
// the datagrams, and test_ip6_config_link the lease.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/dns/dns.h"
#include "src/dns/resolver.h"
#include "src/ip/ipv4_defines.h"
#include "src/netif/dslite_if.h"
#include "src/netif/netif.h"
#include "test/support/borrows.h"

#include <unity.h>

#define NOW 5000u

static const embed_u8 g_aftr[IDEMIP_IP6_ADDR_LEN] = {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 1u};

static embed_u8 *g_unit;
static embed_u8 *g_netif;

static DsliteIfIo *io(void)
{
    return IDEMIP_DSLITE_IF_IO(g_unit);
}

void setUp(void)
{
    idemip_test_borrow(&g_unit, IDEMIP_DSLITE_IF_BORROW, idemip_owner_dslite_if);
    idemip_test_borrow(&g_netif, IDEMIP_NETIF_BORROW, idemip_owner_netif);
    Netif.clear(g_netif);
    DsliteIf.clear(g_unit);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
}

void tearDown(void)
{
    // Each borrow goes back with the pool of the case.
}

static IdemIpStatus bind(embed_u8 index, embed_u8 link, embed_u32 addr)
{
    io()->bind_args = (DsliteIfBindArgs){.netif = g_netif, .addr = addr, .index = index, .link = link};
    DsliteIf.bind(g_unit);
    return io()->status;
}

static IdemIpStatus up(const embed_u8 *aftr)
{
    io()->up_args.aftr = aftr;
    DsliteIf.up(g_unit);
    return io()->status;
}

static const NetifIo *row(void)
{
    IDEMIP_NETIF_IO(g_netif)->if_args.index = 1u;
    Netif.get(g_netif);
    return IDEMIP_NETIF_IO(g_netif);
}

// RFC 6333 sec 5.7: "192.0.0.1 is reserved for the AFTR element, and 192.0.0.2 is reserved for the B4 element." A
// second B4 element has another address of the range.
void test_the_row_has_the_well_known_addresses(void)
{
    static const embed_u16 both = (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP);
    static const embed_u16 kind = (embed_u16)(IDEMIP_NETIF_FLAG_TUNNEL | IDEMIP_NETIF_FLAG_IP6_OFF);
    for (unsigned i = 0u; i < 2u; i++)
    {
        const embed_u32 addr = (i == 0u) ? 0xC0000002u : 0xC0000003u;
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(1u, 0u, (i == 0u) ? 0u : addr));
        TEST_ASSERT_EQUAL_UINT8(1u, io()->index);
        TEST_ASSERT_EQUAL_HEX16(kind, row()->flags);
        TEST_ASSERT_EQUAL_HEX32(0u, row()->addr);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up(g_aftr));
        TEST_ASSERT_TRUE(io()->live);
        TEST_ASSERT_EQUAL_HEX16(kind | both, row()->flags);
        TEST_ASSERT_EQUAL_HEX32(addr, row()->addr);
        TEST_ASSERT_EQUAL_HEX32(0xFFFFFFF8u, row()->netmask);
        TEST_ASSERT_EQUAL_HEX32(0xC0000001u, row()->gw);
        TEST_ASSERT_EQUAL_UINT16(1500u, row()->mtu);
        DsliteIf.down(g_unit);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        TEST_ASSERT_FALSE(io()->live);
        TEST_ASSERT_EQUAL_HEX16(kind, row()->flags);
        TEST_ASSERT_EQUAL_HEX32(0u, row()->addr);
    }
}

void test_an_address_that_is_no_aftr_ends_the_tunnel(void)
{
    static const embed_u8 group[IDEMIP_IP6_ADDR_LEN] = {0xFFu, 0x02u, [15] = 1u};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(1u, 0u, 0u));
    for (unsigned i = 0u; i < 2u; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up(g_aftr));
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, up((i == 0u) ? EMBED_NULL : group));
        TEST_ASSERT_FALSE(io()->live);
    }
}

void test_a_bind_refuses_what_makes_no_tunnel(void)
{
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, bind(1u, 1u, 0u), "a tunnel in itself");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, bind(1u, IDEMIP_NETIF_COUNT, 0u), "no such link");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, bind(IDEMIP_NETIF_COUNT, 0u, 0u), "no such row");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, bind(1u, 0u, 0xC0000001u), "the address of the AFTR");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, bind(1u, 0u, 0xC000000Au), "an address past the range");
    io()->bind_args = (DsliteIfBindArgs){.index = 1u};
    DsliteIf.bind(g_unit);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "no table");
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_DSLITE_IF_NONE, io()->index);
    // Positive control.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(1u, 0u, 0u));
}

// The AFTR alone sends into the tunnel, and a tunnel that is down takes nothing.
void test_a_packet_is_one_of_the_aftr(void)
{
    static const embed_u8 other[IDEMIP_IP6_ADDR_LEN] = {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 2u};
    static const embed_u8 datagram[IDEMIP_IPV4_HDR_LEN] = {0x45u};
    const DsliteIfTakeArgs good = {.datagram = datagram, .from = g_aftr, .len = EMBED_SIZEOF(datagram)};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(1u, 0u, 0u));
    io()->take_args = good;
    DsliteIf.take(g_unit);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "the tunnel is down");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up(g_aftr));
    DsliteIf.take(g_unit);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    DsliteIfTakeArgs bad[4] = {good, good, good, good};
    bad[0].from = other;
    bad[1].from = EMBED_NULL;
    bad[2].datagram = EMBED_NULL;
    bad[3].len = IDEMIP_IPV4_HDR_LEN - 1u;
    for (unsigned i = 0u; i < 4u; i++)
    {
        io()->take_args = bad[i];
        DsliteIf.take(g_unit);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, io()->refused, "the first one alone names another node");
    }
}

// A name with an octet that its text cannot have, or that does not end with its root, is no name to ask for.
void test_a_name_that_no_question_can_have_is_refused(void)
{
    static const embed_u8 good[] = {4u, 'a', 'f', 't', 'r', 1u, 'x', 0u};
    // The search of a label of this length has a word of 32 and of 64 bits that starts in the label and ends past the
    // name.
    static const embed_u8 wide[] = {12u, 'a', 'f', 't', 'r', '-', '1', '2', '3', '4', '5', '6', '7', 0u};
    static const embed_u8 dotted[] = {4u, 'a', '.', 't', 'r', 0u};
    static const embed_u8 zeroed[] = {4u, 'a', 0u, 't', 'r', 0u};
    static const embed_u8 root[] = {0u};
    static const embed_u8 empty[] = {0u, 1u, 'x', 0u};
    static const embed_u8 cut[] = {4u, 'a', 'f'};
    static const embed_u8 open[] = {1u, 'a', 1u};
    const struct
    {
        const embed_u8 *name;
        embed_u8 len;
        IdemIpStatus status;
    } list[] = {{good, EMBED_SIZEOF(good), IDEMIP_OK},
                {wide, EMBED_SIZEOF(wide), IDEMIP_OK},
                {dotted, EMBED_SIZEOF(dotted), IDEMIP_ERR},
                {zeroed, EMBED_SIZEOF(zeroed), IDEMIP_ERR},
                {root, EMBED_SIZEOF(root), IDEMIP_ERR},
                {empty, EMBED_SIZEOF(empty), IDEMIP_ERR},
                {cut, EMBED_SIZEOF(cut), IDEMIP_ERR},
                {open, EMBED_SIZEOF(open), IDEMIP_ERR},
                {good, 0u, IDEMIP_ERR},
                {EMBED_NULL, 0u, IDEMIP_OK}};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(1u, 0u, 0u));
    for (unsigned i = 0u; i < EMBED_SIZEOF(list) / EMBED_SIZEOF(list[0]); i++)
    {
        io()->learn_args = (DsliteIfLearnArgs){.name = list[i].name, .len = list[i].len};
        DsliteIf.learn(g_unit);
        TEST_ASSERT_EQUAL_INT(list[i].status, io()->status);
    }
}

// The name that is there already does not end the tunnel, and another one does.
void test_the_same_name_changes_nothing(void)
{
    static const embed_u8 one[] = {1u, 'a', 0u};
    static const embed_u8 two[] = {1u, 'b', 0u};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(1u, 0u, 0u));
    io()->learn_args = (DsliteIfLearnArgs){.name = one, .len = 3u};
    DsliteIf.learn(g_unit);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up(g_aftr));
    DsliteIf.learn(g_unit);
    TEST_ASSERT_TRUE(io()->live);
    io()->learn_args.name = two;
    DsliteIf.learn(g_unit);
    TEST_ASSERT_FALSE(io()->live);
}

// With no resolver nothing is due, but the end of a tunnel beside an address of IPv4 (RFC 7084 sec 4.4.2, DLW-3).
void test_the_tick_of_a_tunnel_with_no_resolver(void)
{
    static const embed_u8 name[] = {1u, 'a', 0u};
    NetifIo *const nf = IDEMIP_NETIF_IO(g_netif);
    static embed_u8 phy[8];
    static const embed_u8 mac[IDEMIP_MAC_LEN] = {2u};
    nf->bind_args = (NetifBindArgs){.phy = phy, .hwaddr = mac, .mtu = 1500u, .index = 0u};
    Netif.bind(g_netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(1u, 0u, 0u));
    io()->tick_args = (DsliteIfTickArgs){.now_ms = NOW};
    io()->learn_args = (DsliteIfLearnArgs){.name = name, .len = 3u};
    DsliteIf.learn(g_unit);
    DsliteIf.tick(g_unit);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io()->status);
    DsliteIf.wait(g_unit);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, io()->until_ms);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up(g_aftr));
    nf->addr4_args = (NetifAddr4Args){.addr = 0xC6336405u, .netmask = 0xFFFFFF00u, .index = 0u};
    Netif.set_addr4(g_netif);
    DsliteIf.wait(g_unit);
    TEST_ASSERT_EQUAL_UINT32(0u, io()->until_ms);
    DsliteIf.tick(g_unit);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_FALSE(io()->live);
    DsliteIf.wait(g_unit);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, io()->until_ms);
}

void test_an_entry_refuses_a_borrow_that_is_not_ready(void)
{
    void (*const each[])(embed_u8 *) = {DsliteIf.bind, DsliteIf.up,   DsliteIf.down, DsliteIf.learn,
                                        DsliteIf.tick, DsliteIf.wait, DsliteIf.take};
    DsliteIf.clear(EMBED_NULL);
    for (unsigned i = 0u; i < EMBED_SIZEOF(each) / EMBED_SIZEOF(each[0]); i++)
    {
        each[i](EMBED_NULL);
        DsliteIf.clear(g_unit);
        if (i != 0u)
        {
            each[i](g_unit);
            TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "no bind");
        }
        EMBED_CALL(memor.set, MemoriaCfg, .dst = g_unit, .val = 0, .bytes = IDEMIP_DSLITE_IF_BORROW);
        io()->status = IDEMIP_OK;
        each[i](g_unit);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "no clear");
    }
}
