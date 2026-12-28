// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The bounds of one interface: operands that are not valid, tables and rings that are full, a link that comes and goes,
// and addresses that other nodes have. test_ndp_link has the exchange of messages itself.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "test/support/nd_host.h"

static const Addr6 g_own = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 1u, [15] = 0x55u};
static const Addr6 g_own2 = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 2u, [15] = 0x55u}; // the group of g_own
static const Addr6 g_own3 = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 1u, [15] = 0x57u};
static const Addr6 g_net2 = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0x22u};
static const Addr6 g_better = {0xFEu, 0x80u, [15] = 0xA1u};

#define NS ((embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT)
#define NA ((embed_u8)IDEMIP_ICMP6_NEIGHBOR_ADVERT)
#define RS ((embed_u8)IDEMIP_ICMP6_ROUTER_SOLICIT)

void setUp(void)
{
    hosts_reset();
}

void tearDown(void)
{
    // Each borrow goes back with the pool of the case.
}

static NdpIo *unit(void)
{
    return IDEMIP_NDP_IO(g_host[0].u.near.ndp);
}

static void bind_again(void)
{
    Ndp.bind(g_host[0].u.near.ndp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, unit()->status);
}

// The message of the suite, to the unit itself.
static IdemIpStatus input(const embed_u8 *src, const embed_u8 *dst)
{
    g_at = 0u;
    unit()->input_args =
        (NdpInputArgs){.src = src, .dst = dst, .msg = g_msg, .len = g_msg_len, .now_ms = g_now, .rand = draw()};
    Ndp.input(g_host[0].u.near.ndp);
    return unit()->status;
}

static IdemIpStatus solicit(void)
{
    g_at = 0u;
    unit()->tick_args = (NdpTickArgs){.now_ms = g_now, .rand = draw()};
    Ndp.solicit(g_host[0].u.near.ndp);
    return unit()->status;
}

static IdemIpStatus remove_one(const embed_u8 *addr)
{
    g_at = 0u;
    unit()->addr_args = (NdpAddrArgs){.addr = addr, .now_ms = g_now};
    Ndp.remove(g_host[0].u.near.ndp);
    return unit()->status;
}

// A host whose link-local address is there, and that has asked for a router.
static void one_host(void)
{
    hosts_up(1u);
    run_for(4000u);
    TEST_ASSERT_NOT_NULL(link_local(0u));
    (void)events(0u);
}

// A ring with no room, and a send path whose rows have a datagram each. The next message has no place at all.
static void fill_the_ring(void)
{
    g_host[0].room = 0u;
    unsigned held = 0u;
    while (send_data(0u, g_all_nodes, EMBED_NULL) == IDEMIP_OK)
    {
        held++;
    }
    TEST_ASSERT_EQUAL_UINT(IDEMIP_OUTPUT_DATAGRAMS, held);
}

static void offer(const embed_u8 *prefix, embed_u8 bits, embed_u8 flags)
{
    advertisement(1800u, 0u);
    option_prefix(prefix, flags, 9000u, 9000u);
    g_msg[g_msg_len - 32u + IDEMIP_ICMP6_ND_OPT_OFF_PREFIX_LEN] = bits;
}

// Another node has the target of a solicitation.
static void take_address(const Packet *test)
{
    Addr6 target;
    keep(target, icmp_of(test) + IDEMIP_ICMP6_OFF_NS_TARGET);
    answer(target, IDEMIP_ICMP6_NA_FLAG_O, g_mac[ROUTER]);
    tell(target, g_all_nodes);
    run_for(1u);
}

// --- the operands ------------------------------------------------------------

static void (*const g_calls[])(embed_u8 *) = {idemip_ndp_bind,   idemip_ndp_input,   idemip_ndp_assign,
                                              idemip_ndp_remove, idemip_ndp_solicit, idemip_ndp_tick,
#if IDEMIP_ENABLE_ND6_ROUTER
                                              idemip_ndp_subnet,
#endif
                                              idemip_ndp_wait};

void test_a_unit_that_is_not_ready_refuses_each_call(void)
{
    embed_u8 *const w = g_host[0].u.near.ndp;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w, .val = 0, .bytes = IDEMIP_NDP_BORROW);
    for (unsigned pass = 0u; pass < 2u; pass++)
    {
        for (embed_word i = 0u; i < EMBED_SIZEOF(g_calls) / EMBED_SIZEOF(g_calls[0]); i++)
        {
            unit()->status = IDEMIP_OK;
            g_calls[i](w);
            TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, unit()->status);
            g_calls[i](EMBED_NULL);
        }
        TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, unit()->until_ms);
        // A clear is not enough, since the unit has no borrow to run.
        Ndp.clear(w);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, unit()->status);
        Ndp.clear(EMBED_NULL);
    }
}

void test_a_bind_with_a_wrong_operand_is_refused(void)
{
    static const embed_u8 name[3] = {1u, 2u, 3u};
    hosts_up(1u);
    const NdpBindArgs good = unit()->bind_args;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_host[1].u.near.dad, .val = 0, .bytes = IDEMIP_DAD_BORROW);
    for (unsigned i = 0u; i < 10u; i++)
    {
        NdpBindArgs *const a = &unit()->bind_args;
        *a = good;
        a->netif = (i == 0u) ? EMBED_NULL : a->netif;
        a->nd6 = (i == 1u) ? EMBED_NULL : a->nd6;
        a->dad = (i == 2u) ? EMBED_NULL : a->dad;
        a->slaac = (i == 3u) ? EMBED_NULL : a->slaac;
        a->output = (i == 4u) ? EMBED_NULL : a->output;
        a->network_id_len = (i == 5u) ? 3u : 0u;
        a->network_id = (i == 6u) ? name : EMBED_NULL;
        a->network_id_len = (i == 6u) ? (embed_u8)(IDEMIP_IID_NETWORK_ID_MAX + 1u) : a->network_id_len;
        a->index = (i == 7u) ? (embed_u8)IDEMIP_NETIF_COUNT : 0u;
        a->flag.temporary = (embed_bool)(i == 8u);
        a->iid = (i == 8u) ? EMBED_NULL : a->iid;
        a->dad = (i == 9u) ? g_host[1].u.near.dad : a->dad; // one with no clear
        Ndp.bind(g_host[0].u.near.ndp);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, unit()->status, "a wrong operand passed");
    }
    unit()->bind_args = good;
    unit()->bind_args.network_id = name;
    unit()->bind_args.network_id_len = EMBED_SIZEOF(name);
    bind_again();
}

void test_a_message_with_a_wrong_operand_is_refused(void)
{
    one_host();
    Addr6 own;
    keep(own, link_local(0u));
    solicitation(own, g_mac[ROUTER]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, input(EMBED_NULL, own));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, input(g_router, EMBED_NULL));
    unit()->input_args = (NdpInputArgs){.src = g_router, .dst = own, .msg = EMBED_NULL, .len = 32u, .now_ms = g_now};
    Ndp.input(g_host[0].u.near.ndp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, unit()->status);
    const embed_word whole = g_msg_len;
    g_msg_len = 7u; // no header at all
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, input(g_router, own));
    g_msg_len = 23u; // no whole Target Address
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, input(g_router, own));
    g_msg_len = whole;
    g_msg[IDEMIP_ICMP6_NS_HDR_LEN + 1u] = 0u; // an option with no length
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, input(g_router, own));
    g_msg[IDEMIP_ICMP6_NS_HDR_LEN + 1u] = 1u;
    g_msg[0] = (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, input(g_router, own));
    TEST_ASSERT_EQUAL_UINT(0u, count(0u, NA));
    g_msg[0] = NS;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(g_router, own));
    TEST_ASSERT_EQUAL_UINT(1u, count(0u, NA));
}

void test_an_address_with_a_wrong_operand_is_refused(void)
{
    one_host();
    Addr6 local;
    keep(local, link_local(0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, assign(0u, EMBED_NULL, 10u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, assign(0u, g_own, 0u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, assign(0u, g_all_nodes, 10u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, assign(0u, g_all_nodes, 10u, EMBED_TRUE));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, assign(0u, local, 10u, EMBED_FALSE), "the unit owns this one");
    unit()->addr_args = (NdpAddrArgs){.addr = g_own, .preferred_s = 11u, .valid_s = 10u, .now_ms = g_now};
    Ndp.assign(g_host[0].u.near.ndp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, unit()->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, remove_one(EMBED_NULL));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, remove_one(g_own));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, remove_one(local), "the unit owns this one");
    TEST_ASSERT_NOT_NULL(link_local(0u));
    // RFC 4862 sec 5.5.4: with no preferred lifetime left, an address is deprecated.
    unit()->addr_args = (NdpAddrArgs){.addr = g_own, .preferred_s = 0u, .valid_s = 100u, .now_ms = g_now};
    Ndp.assign(g_host[0].u.near.ndp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, unit()->status);
    run_for(1100u);
    TEST_ASSERT_NULL(global(0u));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_own, address(0u, 0x20u, IDEMIP_NETIF_ADDR6_DEPRECATED, 0u), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(0u, g_own, 100u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_own, global(0u), IDEMIP_IP6_ADDR_LEN);
}

// An interface with no IPv6 takes no message, gives no address and sends nothing.
void test_an_interface_that_is_down_does_nothing(void)
{
    hosts_up(1u);
    advertisement(1800u, 0u);
    option_prefix(g_net, PREFIX_LA, 900u, 900u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(g_router, g_all_nodes));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, assign(0u, g_own, 100u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit());
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    TEST_ASSERT_NULL(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_TENTATIVE, 0u));
    // One that is up has all three.
    run_for(4000u);
    const unsigned asked = count(0u, RS);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit());
    TEST_ASSERT_EQUAL_UINT(asked + 1u, count(0u, RS));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(g_router, g_all_nodes));
    TEST_ASSERT_NOT_NULL(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_TENTATIVE, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(0u, g_own, 100u, EMBED_FALSE));
    // A router asks for none (RFC 4861 sec 6.2.8 has it advertise).
    unit()->bind_args.flag.router = EMBED_TRUE;
    bind_again();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit());
    TEST_ASSERT_EQUAL_UINT(asked + 1u, count(0u, RS));
}

// --- the link ----------------------------------------------------------------

// RFC 4862 sec 5.3 has a new link as the start of the configuration, and a test needs a link.
void test_a_link_that_comes_late_starts_the_configuration(void)
{
    hosts_up(1u);
    set_flags(0u, 0u, (embed_u16)IDEMIP_NETIF_FLAG_LINK_UP);
    run_for(3000u);
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    set_flags(0u, (embed_u16)IDEMIP_NETIF_FLAG_LINK_UP, 0u);
    run_for(4000u);
    TEST_ASSERT_NOT_NULL(link_local(0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(0u, g_own, 3000u, EMBED_FALSE));
    run_for(10u);
    const unsigned tests = count(0u, NS);
    const unsigned asked = count(0u, RS);
    set_flags(0u, 0u, (embed_u16)IDEMIP_NETIF_FLAG_LINK_UP);
    run_for(5000u);
    TEST_ASSERT_NULL_MESSAGE(global(0u), "a test passed on a link that was down");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit());
    TEST_ASSERT_EQUAL_UINT(tests, count(0u, NS));
    TEST_ASSERT_EQUAL_UINT(asked, count(0u, RS));
    set_flags(0u, (embed_u16)IDEMIP_NETIF_FLAG_LINK_UP, 0u);
    run_for(4000u);
    TEST_ASSERT_EQUAL_UINT(tests + 1u, count(0u, NS));
    TEST_ASSERT_GREATER_THAN_UINT(asked, count(0u, RS));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_own, global(0u), IDEMIP_IP6_ADDR_LEN);
}

// RFC 4862 sec 5.4.5 turns IPv6 off on the interface. A link that comes back is no new start, and the person who takes
// the interface down and up again is.
void test_an_interface_that_is_off_needs_a_new_start(void)
{
    g_config[0].iid = g_msg;
    hosts_up(1u);
    take_address(next_test(0u));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_NDP_EV_DUPLICATE | IDEMIP_NDP_EV_DISABLED, events(0u));
    run_for(20u);
    g_logged = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, assign(0u, g_own, 100u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit());
    advertisement(1800u, 0u);
    option_prefix(g_net, PREFIX_LA, 900u, 900u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(g_router, g_all_nodes));
    set_flags(0u, 0u, (embed_u16)IDEMIP_NETIF_FLAG_LINK_UP);
    run_for(5u);
    set_flags(0u, (embed_u16)IDEMIP_NETIF_FLAG_LINK_UP, 0u);
    run_for(4000u);
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    set_flags(0u, 0u, (embed_u16)IDEMIP_NETIF_FLAG_UP);
    run_for(5u);
    set_flags(0u, (embed_u16)IDEMIP_NETIF_FLAG_UP, 0u);
    run_for(4000u);
    TEST_ASSERT_NOT_NULL(link_local(0u));
}

// An interface table that has no such interface any more is one whose interface is down, and it bars no packet.
void test_an_interface_that_the_table_lost_is_down(void)
{
    one_host();
    Netif.clear(g_host[0].u.netif);
    unit()->tick_args = (NdpTickArgs){.now_ms = g_now, .rand = draw()};
    Ndp.tick(g_host[0].u.near.ndp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, unit()->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, assign(0u, g_own, 100u, EMBED_FALSE));
    StatsIo *const st = IDEMIP_STATS_IO(g_host[0].u.stats);
    advertise_prefix(900u, 900u);
    deliver_wire();
    st->ctr_args.id = IDEMIP_STAT_IP6_IN_DISCARDS;
    Stats.read(g_host[0].u.stats);
    TEST_ASSERT_EQUAL_UINT32(0u, st->value);
    st->ctr_args.id = IDEMIP_STAT_IP6_IN_RECEIVES;
    Stats.read(g_host[0].u.stats);
    TEST_ASSERT_EQUAL_UINT32(1u, st->value);
}

// --- full tables and full rings ----------------------------------------------

void test_a_full_table_takes_no_more_addresses(void)
{
    g_config[0].flag.temporary = EMBED_TRUE;
    one_host();
    for (embed_u8 i = 0u; i < IDEMIP_IP6_ADDRESSES - 2u; i++)
    {
        Addr6 one;
        keep(one, g_own);
        one[14] = i;
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(0u, one, 3000u, EMBED_FALSE));
    }
    run_for(2000u);
    // One row is left. The stable address takes it, and the temporary one finds none.
    advertise_prefix(9000u, 9000u);
    run_for(3000u);
    TEST_ASSERT_NOT_NULL(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_PREFERRED, IDEMIP_IP6_ADDRESSES - 2u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, assign(0u, g_own3, 3000u, EMBED_FALSE));
    const unsigned tests = count(0u, NS);
    advertisement(1800u, 0u);
    option_prefix(g_net2, PREFIX_LA, 9000u, 9000u);
    tell(g_router, g_all_nodes);
    run_for(3000u);
    TEST_ASSERT_EQUAL_UINT(tests, count(0u, NS));
    Addr6 first;
    keep(first, g_own);
    first[14] = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, remove_one(first));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(0u, g_own3, 3000u, EMBED_FALSE));
}

// RFC 4862 sec 5.4.2 has the group before the test. With no room for the Report, the group and the test wait, and an
// address that goes keeps its group until its message goes.
void test_the_groups_wait_for_the_ring(void)
{
    static const Addr6 any = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 1u, [15] = 0x58u};
    static const Addr6 other = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 1u, [15] = 0x59u};
    one_host();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(0u, g_own, 3000u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(0u, other, 3000u, EMBED_FALSE));
    run_for(2000u);
    TEST_ASSERT_TRUE(in_group(0u, other));
    fill_the_ring();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, remove_one(g_own));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, remove_one(other));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(0u, g_own3, 3000u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(0u, any, 3000u, EMBED_TRUE));
    g_logged = 0u;
    run_for(3000u);
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    TEST_ASSERT_TRUE(in_group(0u, other));
    TEST_ASSERT_FALSE(in_group(0u, any));
    g_host[0].room = 1000u;
    run_for(3000u);
    TEST_ASSERT_FALSE(in_group(0u, other));
    TEST_ASSERT_TRUE(in_group(0u, any));
    TEST_ASSERT_TRUE(in_group(0u, g_own3));
    TEST_ASSERT_NOT_NULL_MESSAGE(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_PREFERRED, 1u), "an address got no test");
}

// RFC 7217 sec 6: "Hosts SHOULD introduce a random delay between 0 and IDGEN_DELAY seconds (see Section 7) before
// trying a new tentative address, to avoid lockstep behavior of multiple hosts."
void test_the_next_identifier_comes_after_a_random_delay(void)
{
    hosts_up(1u);
    embed_u32 first = 0u;
    embed_bool same = EMBED_TRUE;
    for (unsigned i = 0u; i < IDEMIP_IID_IDGEN_RETRIES; i++)
    {
        take_address(next_test(i));
        const embed_u32 from = g_now;
        const embed_u32 wait = next_test(i + 1u)->at - from;
        TEST_ASSERT_LESS_OR_EQUAL_UINT32(IDEMIP_IID_IDGEN_DELAY_MS, wait);
        first = (i == 0u) ? wait : first;
        same = (embed_bool)(same && wait == first);
    }
    TEST_ASSERT_FALSE_MESSAGE(same, "each delay is the same");
}

// The next identifier of a duplicate waits for the group of the one before it.
void test_the_next_identifier_waits_for_the_ring(void)
{
    one_host();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(0u, g_own, 3000u, EMBED_FALSE));
    run_for(2000u);
    advertise_prefix(9000u, 9000u);
    const Packet *const p = next_test(2u);
    fill_the_ring();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, remove_one(g_own));
    take_address(p);
    const unsigned tests = count(0u, NS);
    run_for(IDEMIP_IID_IDGEN_DELAY_MS + 1000u);
    TEST_ASSERT_NULL(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_TENTATIVE, 0u));
    g_host[0].room = 1000u;
    run_for(3000u);
    TEST_ASSERT_EQUAL_UINT(tests + 1u, count(0u, NS));
    TEST_ASSERT_NOT_NULL(global(0u));
}

// Each row waits to leave its group when the interface comes up, because the Report of another interface has no room.
// The link-local address then waits for a row, and it is not lost.
void test_an_interface_that_comes_up_waits_for_a_row(void)
{
    const Units *const u = &g_host[0].u;
    one_host();
    IDEMIP_NETIF_IO(u->netif)->bind_args =
        (NetifBindArgs){.phy = u->link.phy, .hwaddr = g_mac[1], .mtu = 1500u, .index = 1u};
    Netif.bind(u->netif);
    IDEMIP_NETIF_IO(u->netif)->if_args = (NetifIfArgs){
        .set = (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP | IDEMIP_NETIF_FLAG_MULTICAST),
        .index = 1u};
    Netif.set_flags(u->netif);
    IDEMIP_OUTPUT_IO(u->output)->if_args = (OutputIfArgs){.dma = u->link.dma, .nd6 = u->near.nd, .index = 1u};
    Output.if_bind(u->output);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_OUTPUT_IO(u->output)->status);
    for (embed_u8 i = 0u; i < IDEMIP_IP6_ADDRESSES - 1u; i++)
    {
        Addr6 one;
        keep(one, g_own);
        one[15] = i;
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(0u, one, 3000u, EMBED_FALSE));
    }
    run_for(3000u);
    g_host[0].room = 0u;
    // The Reports of the other interface fill the rows of the send path, and one more waits in the group table.
    for (embed_u8 i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS + 1u; i++)
    {
        Addr6 group;
        idemip_ip6_addr_solicited(group, g_far);
        group[14] = i;
        IDEMIP_MLD6_IO(u->mld)->group_args = (Mld6GroupArgs){.group = group, .now_ms = g_now, .rand = 1u, .netif = 1u};
        Mld6.join(u->mld);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_MLD6_IO(u->mld)->status);
    }
    set_flags(0u, 0u, (embed_u16)IDEMIP_NETIF_FLAG_UP);
    run_for(5u);
    set_flags(0u, (embed_u16)IDEMIP_NETIF_FLAG_UP, 0u);
    run_for(100u);
    TEST_ASSERT_NULL(address(0u, 0xFEu, IDEMIP_NETIF_ADDR6_TENTATIVE, 0u));
    g_host[0].room = 1000u;
    run_for(4000u);
    TEST_ASSERT_NOT_NULL(link_local(0u));
}

// Two addresses with the same last 24 bits have one group, and the group stays with the last of them.
//
// RFC 4861 sec 7.2.1: "a node MUST NOT leave the solicited-node multicast group until all assigned addresses
// corresponding to that multicast address have been removed."
void test_two_addresses_share_a_group(void)
{
    one_host();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(0u, g_own, 3000u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(0u, g_own2, 3000u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(0u, g_own3, 3000u, EMBED_FALSE));
    run_for(3000u);
    TEST_ASSERT_TRUE(in_group(0u, g_own));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, remove_one(g_own));
    run_for(20u);
    TEST_ASSERT_TRUE_MESSAGE(in_group(0u, g_own2), "the group of the other address went");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, remove_one(g_own2));
    run_for(20u);
    TEST_ASSERT_FALSE(in_group(0u, g_own2));
}

// The messages that find no room have a bound. One past it is a message that the link lost.
void test_the_messages_that_wait_have_a_bound(void)
{
    one_host();
    g_host[0].room = 0u;
    for (unsigned i = 0u; i < IDEMIP_NDP_OWED + 1u; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit());
    }
    g_logged = 0u;
    g_host[0].room = 1000u;
    run_for(3u);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_NDP_OWED, count(0u, RS));
}

// --- duplicates --------------------------------------------------------------

// RFC 4862 sec 5.4.5 disables IP for the hardware address in a link-local address, and for no other address.
void test_a_duplicate_of_the_caller_ends_that_address_alone(void)
{
    g_config[0].iid = g_msg;
    one_host();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(0u, g_own, 3000u, EMBED_FALSE));
    TEST_ASSERT_TRUE(idemip_bytes_zero(unit()->duplicate, IDEMIP_IP6_ADDR_LEN));
    take_address(next_test(1u));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_NDP_EV_DUPLICATE | IDEMIP_NDP_EV_FAILED, events(0u));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_own, unit()->duplicate, IDEMIP_IP6_ADDR_LEN);
    advertise_prefix(9000u, 9000u);
    take_address(next_test(2u));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_NDP_EV_DUPLICATE | IDEMIP_NDP_EV_FAILED, events(0u));
    run_for(4000u);
    TEST_ASSERT_EQUAL_UINT(3u, count(0u, NS));
    TEST_ASSERT_NULL(global(0u));
    TEST_ASSERT_NOT_NULL(link_local(0u));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_own, unit()->duplicate, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(0u, g_own, 3000u, EMBED_FALSE));
    TEST_ASSERT_TRUE_MESSAGE(idemip_bytes_zero(unit()->duplicate, IDEMIP_IP6_ADDR_LEN), "the address has a new test");
}

// A prefix goes on while its address waits for the next identifier: the lifetimes of the last advertisement count.
void test_an_advertisement_reaches_an_address_that_waits(void)
{
    one_host();
    advertise_prefix(9000u, 9000u);
    take_address(next_test(1u));
    TEST_ASSERT_NULL(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_TENTATIVE, 0u));
    advertise_prefix(500u, 400u);
    run_for(4000u);
    TEST_ASSERT_NOT_NULL(global(0u));
    TEST_ASSERT_EQUAL_UINT(3u, count(0u, NS));
    run_for(390000u);
    TEST_ASSERT_NOT_NULL(global(0u));
    run_for(10000u);
    TEST_ASSERT_NULL(global(0u));
    TEST_ASSERT_NOT_NULL(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_DEPRECATED, 0u));
    run_for(100000u);
    TEST_ASSERT_NULL(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_DEPRECATED, 0u));
}

// The wait of the unit gives its clock to each list that has a lifetime.
void test_the_wait_gives_its_clock_to_each_list(void)
{
#if IDEMIP_ENABLE_PD_PREFERRED
    g_config[0].pd_preferred = g_msg; // the harness has the list
#endif
    one_host();
    const Units *const own = &g_host[0].u;
    const embed_u32 later = g_now + 7u;
    SlaacIo *const slaac = IDEMIP_SLAAC_IO(own->near.slaac);
    RdnssIo *const rdnss = IDEMIP_RDNSS_IO(own->near.rdnss);
    slaac->tick_args.now_ms = NOT_GIVEN;
    rdnss->tick_args.now_ms = NOT_GIVEN;
    IDEMIP_NETIF_IO(own->netif)->now_ms = NOT_GIVEN;
#if IDEMIP_ENABLE_DNSSL
    IDEMIP_DNSSL_IO(own->near.dnssl)->tick_args.now_ms = NOT_GIVEN;
#endif
#if IDEMIP_ENABLE_NAT64
    IDEMIP_NAT64_IO(own->near.nat64)->tick_args.now_ms = NOT_GIVEN;
#endif
#if IDEMIP_ENABLE_PD_PREFERRED
    IDEMIP_PD_PREFERRED_IO(own->near.pd)->tick_args.now_ms = NOT_GIVEN;
#endif
    unit()->tick_args.now_ms = later;
    Ndp.wait(own->near.ndp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, unit()->status);
    TEST_ASSERT_EQUAL_UINT32(later, slaac->tick_args.now_ms);
    TEST_ASSERT_EQUAL_UINT32(later, rdnss->tick_args.now_ms);
    TEST_ASSERT_EQUAL_UINT32(later, IDEMIP_NETIF_IO(own->netif)->now_ms);
#if IDEMIP_ENABLE_DNSSL
    TEST_ASSERT_EQUAL_UINT32(later, IDEMIP_DNSSL_IO(own->near.dnssl)->tick_args.now_ms);
#endif
#if IDEMIP_ENABLE_NAT64
    TEST_ASSERT_EQUAL_UINT32(later, IDEMIP_NAT64_IO(own->near.nat64)->tick_args.now_ms);
#endif
#if IDEMIP_ENABLE_PD_PREFERRED
    TEST_ASSERT_EQUAL_UINT32(later, IDEMIP_PD_PREFERRED_IO(own->near.pd)->tick_args.now_ms);
#endif
}

// RFC 7217 sec 5 has the Network_ID in the hash of a stable identifier.
void test_the_name_of_the_network_is_in_the_identifier(void)
{
    static const embed_u8 name[] = {'l', 'a', 'b'};
    one_host();
    advertise_prefix(9000u, 9000u);
    run_for(3000u);
    Addr6 plain;
    keep(plain, global(0u));
    hosts_reset();
    g_config[0].network_id = name;
    g_config[0].network_id_len = EMBED_SIZEOF(name);
    one_host();
    advertise_prefix(9000u, 9000u);
    run_for(3000u);
    TEST_ASSERT_NOT_NULL(global(0u));
    TEST_ASSERT_EQUAL_PTR(name, IDEMIP_IID_IO(g_host[0].u.near.iid)->gen_args.network_id);
    TEST_ASSERT_FALSE(idemip_bytes_eq(plain, global(0u), IDEMIP_IP6_ADDR_LEN));
}

// RFC 4191 sec 2.1: the preference of a router decides between two that a host can use.
void test_the_preference_of_a_router_decides(void)
{
    static const Addr6 better = {0xFEu, 0x80u, [15] = 0xB7u};
    one_host();
    for (unsigned i = 0u; i < 2u; i++)
    {
        advertisement(1800u, (i == 0u) ? 0u : (embed_u8)(IDEMIP_ICMP6_PRF_HIGH << IDEMIP_ICMP6_RA_PRF_SHIFT));
        option_prefix(g_net, PREFIX_LA, 9000u, 9000u);
        tell((i == 0u) ? g_router : better, g_all_nodes);
        run_for(3000u);
        (void)path_to(0u, g_far);
        TEST_ASSERT_EQUAL_HEX8_ARRAY((i == 0u) ? g_router : better,
                                     IDEMIP_OUTPUT_IO(g_host[0].u.output)->path.next_hop6, IDEMIP_IP6_ADDR_LEN);
    }
}

// A lifetime that ends in that wait leaves nothing to make, and a later advertisement starts again.
void test_a_lifetime_ends_in_the_wait(void)
{
    one_host();
    advertise_prefix(1u, 1u);
    take_address(next_test(1u));
    run_for(4000u);
    TEST_ASSERT_EQUAL_UINT(2u, count(0u, NS));
    advertise_prefix(9000u, 9000u);
    run_for(4000u);
    TEST_ASSERT_NOT_NULL(global(0u));
}

// RFC 8981 sec 3.4 step 7: after the last identifier the prefix gets no more temporary address, whatever its router
// says.
//
// RFC 8981 sec 3.4: "The host MUST perform DAD on the generated temporary address."
// RFC 8981 sec 3.4: "the host MUST generate a new randomized IID and repeat the previous steps as appropriate (starting
// from step 4), up to TEMP_IDGEN_RETRIES times."
// RFC 8981 sec 3.4: "the host is unable to generate a unique temporary address, the host MUST log a system error"
// RFC 8981 sec 3.4: "SHOULD NOT attempt to generate a temporary address for the given prefix for the duration of the
// host's attachment to the network via this interface."
void test_a_temporary_address_has_a_last_try(void)
{
    const unsigned tries = IDEMIP_SLAAC_TEMP_IDGEN_RETRIES + 1u;
    g_config[0].flag.temporary = EMBED_TRUE;
    one_host();
    advertise_prefix(90000u, 90000u);
    unsigned taken = 0u;
    for (unsigned i = 1u; i < tries + 2u; i++)
    {
        const Packet *const p = next_test(i);
        SlaacIo *const list = IDEMIP_SLAAC_IO(g_host[0].u.near.slaac);
        list->addr_args.addr = icmp_of(p) + IDEMIP_ICMP6_OFF_NS_TARGET;
        Slaac.find(g_host[0].u.near.slaac);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, list->status);
        if (list->temporary)
        {
            take_address(p);
            taken++;
            // The advertisement comes while the next try waits, and it makes no second one.
            advertise_prefix(90000u, 90000u);
        }
    }
    TEST_ASSERT_EQUAL_UINT(tries, taken);
    run_for(2000u);
    TEST_ASSERT_NOT_EQUAL_UINT8(0u, events(0u) & IDEMIP_NDP_EV_FAILED);
    advertise_prefix(90000u, 90000u);
    run_for(4000u);
    TEST_ASSERT_EQUAL_UINT(tries + 2u, count(0u, NS));
    TEST_ASSERT_NOT_NULL(global(0u));
    TEST_ASSERT_NULL(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_PREFERRED, 1u));
}

// The wait of one prefix says nothing of another one, and a prefix with no preferred lifetime gets no temporary address
// (RFC 8981 sec 3.4 step 5).
void test_each_prefix_has_its_own_temporary_address(void)
{
    g_config[0].flag.temporary = EMBED_TRUE;
    one_host();
    advertise_prefix(90000u, 90000u);
    const Packet first = *next_test(1u);
    const Packet second = *next_test(2u);
    SlaacIo *const list = IDEMIP_SLAAC_IO(g_host[0].u.near.slaac);
    list->addr_args.addr = icmp_of(&first) + IDEMIP_ICMP6_OFF_NS_TARGET;
    Slaac.find(g_host[0].u.near.slaac);
    take_address(list->temporary ? &first : &second);
    offer(g_net2, 64u, PREFIX_LA);
    tell(g_router, g_all_nodes);
    run_for(4000u);
    TEST_ASSERT_NOT_NULL(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_PREFERRED, 2u));
    // The same host after a new start.
    set_flags(0u, 0u, (embed_u16)IDEMIP_NETIF_FLAG_UP);
    run_for(5u);
    set_flags(0u, (embed_u16)IDEMIP_NETIF_FLAG_UP, 0u);
    run_for(4000u);
    const unsigned tests = count(0u, NS);
    advertise_prefix(9000u, 0u);
    run_for(4000u);
    TEST_ASSERT_EQUAL_UINT(tests + 1u, count(0u, NS));
    TEST_ASSERT_NOT_NULL(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_DEPRECATED, 0u));
    TEST_ASSERT_NULL(global(0u));
}

// The number of preferred addresses that the host has in the prefix @p net, the stable one among them.
static unsigned addresses_in(const embed_u8 *net)
{
    unsigned found = 0u;
    for (unsigned nth = 0u; nth < IDEMIP_IP6_ADDRESSES; nth++)
    {
        const embed_u8 *const own = address(0u, 0x20u, IDEMIP_NETIF_ADDR6_PREFERRED, nth);
        found += (own != EMBED_NULL && idemip_bytes_eq(own, net, 8u)) ? 1u : 0u;
    }
    return found;
}

// The host with a rule for g_net alone, and one for the 32 bits that g_net and g_net2 share. Each prefix has its stable
// address, and the return has one bit for each prefix with a temporary address too.
static unsigned temporary_with_rules(embed_bool general, embed_bool wide, embed_bool narrow)
{
#if IDEMIP_ENABLE_ND6_TEMPORARY_RULES
    static NdpTemporaryRule rules[2];
    rules[0] = (NdpTemporaryRule){.prefix = g_net, .len = 64u, .allow = narrow};
    rules[1] = (NdpTemporaryRule){.prefix = g_net2, .len = 32u, .allow = wide};
    hosts_reset();
    g_config[0].flag.temporary = general;
    g_config[0].temporary_rules = rules;
    g_config[0].temporary_rule_count = 2u;
    one_host();
    advertisement(1800u, 0u);
    option_prefix(g_net, PREFIX_LA, 90000u, 90000u);
    option_prefix(g_net2, PREFIX_LA, 90000u, 90000u);
    tell(g_router, g_all_nodes);
    run_for(5000u);
    const unsigned first = addresses_in(g_net);
    const unsigned second = addresses_in(g_net2);
    TEST_ASSERT_TRUE(first != 0u && second != 0u);
    return ((first > 1u) ? 1u : 0u) | ((second > 1u) ? 2u : 0u);
#else
    (void)general;
    (void)addresses_in;
    return (narrow ? 1u : 0u) | (wide ? 2u : 0u);
#endif
}

// RFC 8981 sec 3.7: "implementations SHOULD provide a way to enable and disable generation of temporary addresses for
// specific prefix subranges."
// RFC 8981 sec 3.7: "This per-prefix setting SHOULD override the global settings on the host with respect to the
// specified prefix subranges."
void test_a_rule_for_a_prefix_overrides_the_general_one(void)
{
    // The longest rule of a prefix is the one, and the general setting has no part in it.
    for (unsigned general = 0u; general < 2u; general++)
    {
        TEST_ASSERT_EQUAL_UINT(0u, temporary_with_rules((embed_bool)general, EMBED_FALSE, EMBED_FALSE));
        TEST_ASSERT_EQUAL_UINT(1u, temporary_with_rules((embed_bool)general, EMBED_FALSE, EMBED_TRUE));
        TEST_ASSERT_EQUAL_UINT(2u, temporary_with_rules((embed_bool)general, EMBED_TRUE, EMBED_FALSE));
    }
}

// RFC 8981 sec 3.7: "MUST provide a way for the end user to explicitly enable or disable the use of temporary
// addresses."
//
// RFC 8981 sec 3.7: "implementations SHOULD provide a way for trusted system administrators to enable or disable the
// use of temporary addresses."
void test_a_prefix_with_no_rule_has_the_general_setting(void)
{
#if IDEMIP_ENABLE_ND6_TEMPORARY_RULES
    static const NdpTemporaryRule rule = {.prefix = g_net2, .len = 64u, .allow = EMBED_FALSE};
    g_config[0].temporary_rules = &rule;
    g_config[0].temporary_rule_count = 1u;
#endif
    g_config[0].flag.temporary = EMBED_TRUE;
    one_host();
    advertise_prefix(90000u, 90000u);
    run_for(5000u);
    TEST_ASSERT_EQUAL_UINT(2u, addresses_in(g_net));
}

void test_a_rule_that_is_not_valid_is_refused(void)
{
#if IDEMIP_ENABLE_ND6_TEMPORARY_RULES
    static const NdpTemporaryRule good = {.prefix = g_net, .len = 128u, .allow = EMBED_TRUE};
    static const NdpTemporaryRule nameless = {.len = 64u};
    static const NdpTemporaryRule wide = {.prefix = g_net, .len = 129u};
    static const NdpTemporaryRule *const rules[] = {&good, EMBED_NULL, &nameless, &wide, &good};
    one_host();
    for (unsigned i = 0u; i < 5u; i++)
    {
        const NdpBindArgs kept = unit()->bind_args;
        unit()->bind_args.temporary_rules = rules[i];
        unit()->bind_args.temporary_rule_count = 1u;
        unit()->bind_args.iid = (i == 4u) ? EMBED_NULL : kept.iid; // a temporary address needs a random identifier
        Ndp.bind(g_host[0].u.near.ndp);
        TEST_ASSERT_EQUAL_INT((i == 0u) ? IDEMIP_OK : IDEMIP_ERR, unit()->status);
        unit()->bind_args = kept;
    }
#else
    TEST_IGNORE_MESSAGE("the build has no rules for a prefix");
#endif
}

// A temporary address has the lifetimes of the stable one, so it needs it. Whichever of two duplicates tries first,
// both addresses come.
void test_two_duplicates_of_one_prefix_both_come_back(void)
{
    g_config[0].flag.temporary = EMBED_TRUE;
    for (embed_u32 seed = 1u; seed < 9u; seed++)
    {
        g_logged = 0u;
        g_random = seed * 0x9E3779B9u;
        one_host();
        advertise_prefix(90000u, 90000u);
        const Packet first = *next_test(1u);
        const Packet second = *next_test(2u);
        take_address(&first);
        take_address(&second);
        TEST_ASSERT_NULL(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_TENTATIVE, 0u));
        run_for(6000u);
        TEST_ASSERT_NOT_NULL(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_PREFERRED, 1u));
    }
}

// The next temporary address compares its identifier with those in use, and it takes the one after an equal one (RFC
// 8981 sec 3.3.1 step 3). The unit makes the successor at one known time, so the case knows its identifier.
// RFC 7217 sec 5: "this situation SHOULD be handled in the same way as the case of duplicate addresses".
void test_an_identifier_in_use_is_not_taken_again(void)
{
    const Units *const u = &g_host[0].u;
    static const embed_u32 advance_ms = IDEMIP_SLAAC_REGEN_ADVANCE_S * 1000u;
    one_host();
    advertise_prefix(2592000u, 604800u);
    run_for(3000u);
    const embed_u32 due = g_now + (IDEMIP_SLAAC_TEMP_PREFERRED_S * 1000u) - advance_ms;
    IidIo *const iid = IDEMIP_IID_IO(u->near.iid);
    iid->gen_args = (IidGenArgs){
        .prefix = g_net, .net_iface = g_mac[0], .now_ms = due, .prefix_len = 64u, .net_iface_len = IDEMIP_MAC_LEN};
    Iid.temporary(u->near.iid);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, iid->status);
    SlaacIo *const list = IDEMIP_SLAAC_IO(u->near.slaac);
    list->prefix_args =
        (SlaacPrefixArgs){.prefix = g_net, .iid = iid->iid, .now_ms = g_now, .prefix_len = 64u, .iid_bits = 64u};
    Slaac.temporary_in(u->near.slaac);
    TEST_ASSERT_TRUE(list->event.created);
    Addr6 taken;
    keep(taken, list->addr);
    unit()->bind_args.flag.temporary = EMBED_TRUE;
    bind_again();
    g_logged = 0u;
    run_for(due - g_now - 1u);
    TEST_ASSERT_EQUAL_UINT(0u, count(0u, NS));
    run_for(3000u);
    TEST_ASSERT_EQUAL_UINT(1u, count(0u, NS));
    const embed_u8 *const target = icmp_of(sent(0u, NS, 0u)) + IDEMIP_ICMP6_OFF_NS_TARGET;
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_net, target, 8u);
    TEST_ASSERT_FALSE(idemip_bytes_eq(taken, target, IDEMIP_IP6_ADDR_LEN));
}

// An identifier needs its key. Without one there is no address, and the host asks for a router from no address.
void test_an_interface_with_no_key_has_no_address(void)
{
    hosts_up(1u);
    Iid.clear(g_host[0].u.near.iid);
    run_for(4000u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_NDP_EV_FAILED, events(0u));
    TEST_ASSERT_EQUAL_UINT(0u, count(0u, NS));
    const Packet *const p = sent(0u, RS, 0u);
    TEST_ASSERT_NOT_NULL(p);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_unspecified, idemip_ip6_src(ip_of(p)), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN + IDEMIP_ICMP6_RS_HDR_LEN, p->len);
}

// --- what a router says ------------------------------------------------------

// RFC 4862 sec 5.5.3 has an address for a prefix of 64 bits with the A flag, and RFC 4861 sec 6.3.4 has the L flag
// alone say what is on the link.
void test_a_prefix_gives_an_address_by_its_flag_and_length(void)
{
    one_host();
    const unsigned tests = count(0u, NS);
    offer(g_net2, 63u, IDEMIP_ICMP6_ND_PREFIX_FLAG_A);
    tell(g_router, g_all_nodes);
    offer(g_net2, 200u, PREFIX_LA);
    tell(g_router, g_all_nodes);
    offer(g_net2, 64u, IDEMIP_ICMP6_ND_PREFIX_FLAG_L);
    tell(g_router, g_all_nodes);
    // A Prefix Information option has four units, and this one has three.
    advertisement(1800u, 0u);
    option_prefix(g_net2, PREFIX_LA, 9000u, 9000u);
    g_msg[g_msg_len - 31u] = 3u;
    g_msg_len = (embed_word)(g_msg_len - 8u);
    tell(g_router, g_all_nodes);
    run_for(3000u);
    TEST_ASSERT_EQUAL_UINT(tests, count(0u, NS));
    offer(g_net, 64u, IDEMIP_ICMP6_ND_PREFIX_FLAG_A);
    tell(g_router, g_all_nodes);
    run_for(3000u);
    TEST_ASSERT_NOT_NULL(global(0u));
    Addr6 peer;
    keep(peer, g_net);
    peer[15] = 9u;
    (void)path_to(0u, peer);
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(g_router, IDEMIP_OUTPUT_IO(g_host[0].u.output)->path.next_hop6,
                                         IDEMIP_IP6_ADDR_LEN, "a prefix with no L flag is on the link");
    keep(peer, g_net2);
    peer[15] = 9u;
    (void)path_to(0u, peer);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(peer, IDEMIP_OUTPUT_IO(g_host[0].u.output)->path.next_hop6, IDEMIP_IP6_ADDR_LEN);
}

// A second prefix gives a second address, and the advertisement of one of them leaves the other as it is.
//
// RFC 8064 sec 3: "Nodes SHOULD implement and employ [RFC7217] as the default scheme for generating stable IPv6
// addresses with SLAAC." RFC 8064 sec 3: "nodes SHOULD NOT employ IPv6 address generation schemes that embed a stable
// link-layer address in the IID."
void test_each_prefix_has_its_address(void)
{
    one_host();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(0u, g_own, 60u, EMBED_FALSE));
    advertise_prefix(9000u, 9000u);
    offer(g_net2, 64u, PREFIX_LA);
    tell(g_router, g_all_nodes);
    run_for(3000u);
    TEST_ASSERT_NOT_NULL(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_PREFERRED, 2u));
    const embed_u8 *const made = address(0u, 0x20u, IDEMIP_NETIF_ADDR6_PREFERRED, 1u);
    TEST_ASSERT_NOT_NULL(made);
    TEST_ASSERT_FALSE_MESSAGE(made[11] == 0xFFu && made[12] == 0xFEu, "the address has the link-layer address in it");
    advertise_prefix(9000u, 0u);
    run_for(2u);
    TEST_ASSERT_NOT_NULL(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_DEPRECATED, 0u));
    TEST_ASSERT_NOT_NULL(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_PREFERRED, 1u));
    TEST_ASSERT_NULL(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_PREFERRED, 2u));
    // The refresh of the prefixes gives the address of the caller no new lifetime.
    run_for(60000u);
    TEST_ASSERT_NULL(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_PREFERRED, 1u));
}

// RFC 4191 sec 2.3: a router that is no default router can have a route.
void test_a_route_of_a_router_gives_the_next_hop(void)
{
    one_host();
    advertisement(0u, 0u);
    option_prefix(g_net, IDEMIP_ICMP6_ND_PREFIX_FLAG_A, 9000u, 9000u);
    tell(g_router, g_all_nodes);
    run_for(3000u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, send_data(0u, g_far, EMBED_NULL), "there is a route before the option");
    advertisement(0u, 0u);
    embed_u8 *const o = &g_msg[g_msg_len];
    o[0] = IDEMIP_ICMP6_ND_OPT_ROUTE_INFO;
    o[1] = 2u;
    o[IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_PREFIX_LEN] = 64u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = o + IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_LIFETIME, .val = 1000u,
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = o + 8u, .src = g_far, .bytes = 8u);
    g_msg_len += 16u;
    tell(g_router, g_all_nodes);
    run_for(2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_data(0u, g_far, EMBED_NULL));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_router, IDEMIP_OUTPUT_IO(g_host[0].u.output)->path.next_hop6, IDEMIP_IP6_ADDR_LEN);
}

// A Route Information Option of 48 bits.
static void option_route(const embed_u8 *prefix, embed_u32 lifetime_s)
{
    embed_u8 *const o = &g_msg[g_msg_len];
    o[0] = IDEMIP_ICMP6_ND_OPT_ROUTE_INFO;
    o[1] = 2u;
    o[IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_PREFIX_LEN] = 48u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = o + IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_LIFETIME, .val = lifetime_s,
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = o + 8u, .src = prefix, .bytes = 8u);
    g_msg_len += 16u;
}

// Whether the address selection has the address as a known-local one, after the choice of a path.
static embed_bool known_local(const embed_u8 *addr)
{
    embed_u8 *const select = g_host[0].u.select6;
    (void)path_to(0u, g_far);
    IDEMIP_IP6_SELECT_IO(select)->query_args.addr = addr;
    Ip6Select.policy_lookup(select);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_SELECT_IO(select)->status);
    return (embed_bool)(IDEMIP_IP6_SELECT_IO(select)->label == IDEMIP_IP6_SELECT_LOCAL_LABEL);
}

// Two unique local prefixes, and an address of another subnet of each one.
static const Addr6 g_ula[2] = {{0xFDu, 1u, 1u, 1u, 1u, 0u, 0u, 1u}, {0xFDu, 2u, 2u, 2u, 2u, 0u, 0u, 1u}};
static const Addr6 g_in_ula[2] = {{0xFDu, 1u, 1u, 1u, 1u, 0u, 0u, 9u, [15] = 9u},
                                  {0xFDu, 2u, 2u, 2u, 2u, 0u, 0u, 9u, [15] = 9u}};

// A prefix with neither flag, and a route. Each one counts while its lifetime runs.
//
// RFC 10076 sec 3.3: "This document thus elevates the MAY requirement above for insertion to a MUST for the specific
// case of known-local ULAs." RFC 10076 sec 3.3: "Entries MUST be removed from the known-local ULA list and the Policy
// Table when the announced RIOs or PIOs become invalid, or an interface address is removed, and there is no covering
// RIO or PIO."
// RFC 8028 sec 2.1: "A host SHOULD NOT ignore a PIO simply because both L and A flags are cleared"
void test_rfc10076_a_local_prefix_counts_while_a_router_has_it(void)
{
    one_host();
    advertisement(1800u, 0u);
    option_prefix(g_ula[0], 0u, 30u, 30u);
    option_route(g_ula[1], 60u);
    tell(g_router, g_all_nodes);
    run_for(2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ENABLE_IP6_KNOWN_LOCAL && IDEMIP_ENABLE_ND6_SOURCE_ROUTER, known_local(g_in_ula[0]));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ENABLE_IP6_KNOWN_LOCAL, known_local(g_in_ula[1]));
    run_for(31000u);
    TEST_ASSERT_FALSE_MESSAGE(known_local(g_in_ula[0]), "the prefix outlasts its lifetime");
    TEST_ASSERT_EQUAL_INT(IDEMIP_ENABLE_IP6_KNOWN_LOCAL, known_local(g_in_ula[1]));
    run_for(30000u);
    TEST_ASSERT_FALSE_MESSAGE(known_local(g_in_ula[1]), "the route outlasts its lifetime");
}

// The address of a prefix that a SNAC router alone advertises makes no known-local prefix either.
//
// RFC 10076 sec 3.3: "Any RIO or PIO that is delivered in an RA in which the "SNAC Router" RA header flag bit
// [RFC10075] is set MUST be ignored when considering the following rules." RFC 10076 sec 3.3: "this ULA prefix MUST NOT
// be used as described in this rule (rule 5)."
void test_rfc10076_the_prefixes_of_a_snac_router_do_not_count(void)
{
    one_host();
    advertisement(1800u, (embed_u8)(0x80u >> IDEMIP_ICMP6_RA_BIT_S));
    option_prefix(g_ula[0], PREFIX_LA, 9000u, 9000u);
    option_route(g_ula[1], 9000u);
    tell(g_router, g_all_nodes);
    run_for(4000u);
    TEST_ASSERT_NOT_NULL(address(0u, 0xFDu, IDEMIP_NETIF_ADDR6_PREFERRED, 0u));
#if IDEMIP_ENABLE_ND6_SOURCE_ROUTER
    TEST_ASSERT_FALSE(known_local(g_in_ula[0]));
#endif
    TEST_ASSERT_FALSE(known_local(g_in_ula[1]));
    // The same router with the flag clear.
    advertisement(1800u, 0u);
    option_prefix(g_ula[0], PREFIX_LA, 9000u, 9000u);
    option_route(g_ula[1], 9000u);
    tell(g_router, g_all_nodes);
    run_for(2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ENABLE_IP6_KNOWN_LOCAL, known_local(g_in_ula[0]));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ENABLE_IP6_KNOWN_LOCAL, known_local(g_in_ula[1]));
}

static void option_servers(void)
{
    embed_u8 *const o = &g_msg[g_msg_len];
    o[0] = IDEMIP_RDNSS_OPT_TYPE;
    o[1] = 3u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = o + IDEMIP_RDNSS_OPT_OFF_LIFETIME, .val = 100u,
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = o + IDEMIP_RDNSS_OPT_OFF_ADDRS, .src = g_far,
               .bytes = IDEMIP_IP6_ADDR_LEN);
    g_msg_len += 24u;
#if IDEMIP_ENABLE_NAT64
    embed_u8 *const p = &g_msg[g_msg_len];
    p[0] = IDEMIP_NAT64_OPT_TYPE;
    p[1] = IDEMIP_NAT64_OPT_LEN;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = p + IDEMIP_NAT64_OPT_OFF_LIFETIME, .val = (embed_u16)(10u << 3),
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = p + IDEMIP_NAT64_OPT_OFF_PREFIX, .val = 0x0064FF9Bu,
               .width = MMGR_ENDIAN_32);
    g_msg_len += IDEMIP_NAT64_OPT_BYTES;
#endif
}

// The lists and the group table are for a node that wants them.
void test_a_unit_runs_without_the_lists(void)
{
    hosts_up(1u);
    unit()->bind_args.mld6 = EMBED_NULL;
    unit()->bind_args.rdnss = EMBED_NULL;
#if IDEMIP_ENABLE_DNSSL
    unit()->bind_args.dnssl = EMBED_NULL;
#endif
#if IDEMIP_ENABLE_NAT64
    unit()->bind_args.nat64 = EMBED_NULL;
#endif
    bind_again();
    run_for(4000u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_NDP_EV_ADDRESS, events(0u));
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, count(0u, 143u), "a Report of a group came");
    advertisement(1800u, 0u);
    option_servers();
    // RFC 8106 sec 5.2: an option for the search list, with the name "a".
    static const embed_u8 names[16] = {31u, 2u, [7] = 100u, [8] = 1u, [9] = 'a'};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &g_msg[g_msg_len], .src = names, .bytes = EMBED_SIZEOF(names));
    g_msg_len += EMBED_SIZEOF(names);
    tell(g_router, g_all_nodes);
    run_for(101000u);
    TEST_ASSERT_EQUAL_HEX8(0u, events(0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(0u, g_own, 3000u, EMBED_TRUE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, remove_one(g_own));
    run_for(20u);
    TEST_ASSERT_EQUAL_UINT(0u, count(0u, 143u));
}

// The M flag has news of its own, and a list that has no change has none.
void test_the_application_hears_of_each_change_once(void)
{
    one_host();
    advertisement(1800u, IDEMIP_ICMP6_RA_FLAG_M);
    option_servers();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(g_router, g_all_nodes));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_NDP_EV_CONFIG | IDEMIP_NDP_EV_SERVERS, events(0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(g_router, g_all_nodes));
    TEST_ASSERT_EQUAL_HEX8(0u, events(0u));
}

// RFC 9762 sec 7.1: the list of the prefixes with the P flag changes with an option and with the end of a lifetime.
void test_a_prefix_for_delegation_has_an_end(void)
{
#if IDEMIP_ENABLE_PD_PREFERRED
    g_config[0].pd_preferred = g_msg;
    one_host();
    for (unsigned i = 0u; i < 2u; i++)
    {
        advertisement(1800u, 0u);
        option_prefix(g_net, (embed_u8)(PREFIX_LA | IDEMIP_ICMP6_ND_PREFIX_FLAG_P), 20u, 20u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(g_router, g_all_nodes));
        TEST_ASSERT_EQUAL_HEX8((i == 0u) ? IDEMIP_NDP_EV_DELEGATE : 0u, events(0u));
    }
    offer(g_net2, 64u, PREFIX_LA);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(g_router, g_all_nodes));
    run_for(3000u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(g_net2, global(0u), 8u, "a prefix with no P flag gave no address");
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_NDP_EV_ADDRESS, events(0u));
    run_for(18000u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_NDP_EV_DELEGATE, events(0u));
#else
    TEST_IGNORE_MESSAGE("the build has no P flag");
#endif
}

// RFC 4429 sec 3.3: "A host that does not know the SLLAO of its router SHOULD NOT configure a new address as
// Optimistic."
// RFC 4429 sec 3.2: "it MUST leave the address Tentative until DAD completes despite being unable to send any packets
// to the router."
void test_an_unknown_router_gives_no_optimistic_address(void)
{
    g_config[0].flag.optimistic = EMBED_TRUE;
    one_host();
    message((embed_u8)IDEMIP_ICMP6_ROUTER_ADVERT, IDEMIP_ICMP6_RA_HDR_LEN);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + IDEMIP_ICMP6_OFF_RA_LIFETIME, .val = 1800u,
               .width = MMGR_ENDIAN_16);
    option_prefix(g_net, PREFIX_LA, 9000u, 9000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(g_router, g_all_nodes));
    TEST_ASSERT_NOT_NULL(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_TENTATIVE, 0u));
}

// RFC 4429 sec 3.1: "Optimistic DAD SHOULD NOT be used for manually entered addresses."
void test_an_address_of_the_caller_is_not_optimistic(void)
{
    g_config[0].flag.optimistic = EMBED_TRUE;
    one_host();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(0u, g_own, 9000u, EMBED_FALSE));
    TEST_ASSERT_NOT_NULL(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_TENTATIVE, 0u));
}

// RFC 4429 sec 3.3: "A router SHOULD NOT configure an Optimistic Address."
void test_a_router_makes_no_optimistic_address(void)
{
    // A host makes one from the same advertisement.
    for (unsigned router = 0u; router < 2u; router++)
    {
        setUp();
        g_config[0].flag.optimistic = EMBED_TRUE;
        g_config[0].flag.router = (embed_bool)(router != 0u);
        one_host();
        advertise_prefix(9000u, 9000u);
        run_for(2u);
        const embed_u8 *const made = address(0u, 0x20u, IDEMIP_NETIF_ADDR6_OPTIMISTIC, 0u);
        TEST_ASSERT_EQUAL_INT((IDEMIP_ENABLE_ND6_OPTIMISTIC_DAD && router == 0u) ? 1 : 0, (made != EMBED_NULL) ? 1 : 0);
        tearDown();
    }
    setUp();
}

// RFC 7527 sec 4.2: "If a match is found, the node SHOULD log a system management message, SHOULD update any statistics
// counter, and MUST drop the received message."
void test_rfc7527_a_link_that_gives_a_solicitation_back_is_an_event(void)
{
#if IDEMIP_ENABLE_ND6_ENHANCED_DAD
    g_echo = EMBED_TRUE;
    hosts_up(1u);
    run_for(3000u);
    TEST_ASSERT_NULL(link_local(0u));
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_NDP_EV_LOOPED, events(0u));
    g_echo = EMBED_FALSE;
    run_for(9000u);
    TEST_ASSERT_NOT_NULL(link_local(0u));
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_NDP_EV_ADDRESS, events(0u) & (embed_u16)~IDEMIP_NDP_EV_LOOPED);
    run_for(1000u);
    TEST_ASSERT_EQUAL_HEX16(0u, events(0u));
#else
    TEST_IGNORE_MESSAGE("a solicitation has no nonce");
#endif
}

// RFC 7527 sec 4.2 has a node drop its own solicitation, and an optimistic address gives no answer to it. The test ends
// after the link gives none back.
void test_an_optimistic_address_does_not_answer_itself(void)
{
#if IDEMIP_ENABLE_ND6_OPTIMISTIC_DAD && IDEMIP_ENABLE_ND6_ENHANCED_DAD
    g_config[0].flag.optimistic = EMBED_TRUE;
    one_host();
    g_echo = EMBED_TRUE;
    advertise_prefix(9000u, 9000u);
    run_for(4000u);
    TEST_ASSERT_NULL(global(0u));
    g_echo = EMBED_FALSE;
    run_for(9000u);
    TEST_ASSERT_NOT_NULL(global(0u));
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_NDP_EV_ADDRESS | IDEMIP_NDP_EV_LOOPED, events(0u));
    for (unsigned i = 0u; i < count(0u, NA); i++)
    {
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(g_all_routers, idemip_ip6_dst(ip_of(sent(0u, NA, i))), IDEMIP_IP6_ADDR_LEN,
                                             "the host answered itself");
    }
#else
    TEST_IGNORE_MESSAGE("the build has no optimistic address, or no nonce");
#endif
}

// RFC 4862 sec 5.1: a DupAddrDetectTransmits of zero has no test, and the address is there at once.
//
// RFC 7527 sec 3.1: "A service provider router, such as an access concentrator, or network core router, SHOULD support
// the DAD deactivation per interface."
void test_an_interface_with_no_test_has_its_address_at_once(void)
{
    static const IdemIpDadCfg none = {.transmits = 0u};
    hosts_up(1u);
    unit()->bind_args.dad_cfg = &none;
    bind_again();
    run_for(1u);
    TEST_ASSERT_NOT_NULL(link_local(0u));
    TEST_ASSERT_EQUAL_UINT(0u, count(0u, NS));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_NDP_EV_ADDRESS, events(0u));
}

static IdemIpStatus found(const embed_u8 *addr)
{
    unit()->addr_args = (NdpAddrArgs){.addr = addr, .now_ms = g_now};
    Ndp.find(g_host[0].u.near.ndp);
    return unit()->status;
}

// The state of an address: in its test, in use, or not there.
void test_find_tells_where_an_address_is(void)
{
    Ndp.find(EMBED_NULL);
    hosts_up(1u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, found(EMBED_NULL), "the interface has no tick yet");
    TEST_ASSERT_NULL(unit()->found);
    embed_u8 *const unbound = g_host[1].u.near.ndp;
    Ndp.clear(unbound);
    Ndp.find(unbound);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_NDP_IO(unbound)->status, "no bind ran");
    run_for(1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, found(EMBED_NULL));
    run_for(4000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, found(EMBED_NULL));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(link_local(0u), unit()->found, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, found(g_own));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(0u, g_own, 3000u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, found(g_own));
    run_for(4000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, found(g_own));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_own, unit()->found, IDEMIP_IP6_ADDR_LEN);
}

// RFC 9915 sec 18.2.12 has a DHCPv6 client hear of an on-link prefix that comes and of one that is deprecated.
void test_the_changes_of_the_prefixes_have_a_count(void)
{
    one_host();
    static const embed_u32 preferred_s[] = {9000u, 8000u, 0u, 0u};
    static const embed_u8 want[] = {1u, 1u, 2u, 2u};
    TEST_ASSERT_EQUAL_UINT8(0u, unit()->links);
    for (embed_word i = 0u; i < EMBED_SIZEOF(want); i++)
    {
        advertise_prefix(9000u, preferred_s[i]);
        run_for(1u);
        TEST_ASSERT_EQUAL_UINT8(want[i], unit()->links);
    }
}

static void redirect(const embed_u8 *target)
{
    message((embed_u8)IDEMIP_ICMP6_REDIRECT, IDEMIP_ICMP6_RD_HDR_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_msg + IDEMIP_ICMP6_OFF_RD_TARGET, .src = target,
               .bytes = IDEMIP_IP6_ADDR_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_msg + IDEMIP_ICMP6_OFF_RD_DEST, .src = g_far,
               .bytes = IDEMIP_IP6_ADDR_LEN);
}

// RFC 4861 sec 4.5 has each option of a Redirect as a possible one. One to the destination itself needs none. One to
// another router needs the packet that it is about, since it is for that source alone (RFC 8028 sec 3.4).
void test_a_redirect_with_no_options_changes_the_next_hop(void)
{
    one_host();
    advertise_prefix(9000u, 9000u);
    run_for(3000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_data(0u, g_far, EMBED_NULL));
#if IDEMIP_ENABLE_ND6_SOURCE_ROUTER
    redirect(g_better);
    g_msg[g_msg_len] = IDEMIP_ICMP6_ND_OPT_RD_HDR; // with no packet in it
    g_msg[g_msg_len + 1u] = 1u;
    g_msg_len += 8u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, input(g_router, global(0u)));
    (void)path_to(0u, g_far);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_router, IDEMIP_OUTPUT_IO(g_host[0].u.output)->path.next_hop6, IDEMIP_IP6_ADDR_LEN);
#endif
    redirect(g_far);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(g_router, global(0u)));
    (void)path_to(0u, g_far);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_far, IDEMIP_OUTPUT_IO(g_host[0].u.output)->path.next_hop6, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, neighbor(0u, g_far)->status, "a neighbor with no address is there");
}

// RFC 4861 sec 8.2: "A router MUST NOT update its routing tables upon receipt of a Redirect." The same message changes
// the next hop of a host.
void test_a_router_keeps_its_next_hop_after_a_redirect(void)
{
    for (unsigned router = 0u; router < 2u; router++)
    {
        g_logged = 0u;
        one_host();
        advertise_prefix(9000u, 9000u);
        run_for(3000u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_data(0u, g_far, EMBED_NULL));
        IDEMIP_NDP_IO(g_host[0].u.near.ndp)->bind_args.flag.router = (embed_bool)(router != 0u);
        Ndp.bind(g_host[0].u.near.ndp);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NDP_IO(g_host[0].u.near.ndp)->status);
        redirect(g_far);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(g_router, global(0u)));
        (void)path_to(0u, g_far);
        TEST_ASSERT_EQUAL_HEX8_ARRAY((router != 0u) ? g_router : g_far,
                                     IDEMIP_OUTPUT_IO(g_host[0].u.output)->path.next_hop6, IDEMIP_IP6_ADDR_LEN);
    }
}

// RFC 4861 sec 6.1.1 and sec 6.2.6 for a Router Solicitation, and sec 8.2 for a Redirect. A host learns from neither
// what a router does.
//
// RFC 4861 sec 6.1.1: "Hosts MUST silently discard any received Router Solicitation Messages."
// RFC 4861 sec 6.2.6: "A host MUST silently discard any received Router Solicitation messages."
void test_a_router_learns_from_a_solicitation_and_from_no_redirect(void)
{
    static const Addr6 asker = {0xFEu, 0x80u, [15] = 0xC1u};
    for (unsigned router = 0u; router < 2u; router++)
    {
        g_logged = 0u;
        g_config[0].flag.router = (embed_bool)(router != 0u);
        one_host();
        message(RS, IDEMIP_ICMP6_RS_HDR_LEN);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(g_unspecified, g_all_routers));
        option_mac(IDEMIP_ICMP6_ND_OPT_SLLA, g_mac[1]);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, input(g_unspecified, g_all_routers), "no address has this one");
        for (unsigned twice = 0u; twice < 2u; twice++)
        {
            tell(asker, link_local(0u));
            deliver_wire();
            const Nd6Io *const nd = neighbor(0u, asker);
            TEST_ASSERT_EQUAL_INT((router != 0u) ? IDEMIP_OK : IDEMIP_ERR, nd->status);
            if (router != 0u)
            {
                TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_STALE, nd->state);
                TEST_ASSERT_FALSE(nd->is_router);
            }
        }
    }
    redirect(g_better);
    option_mac(IDEMIP_ICMP6_ND_OPT_TLLA, g_mac[1]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(g_router, link_local(0u)));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, neighbor(0u, g_better)->status);
}

// RFC 4861 sec 6.2.6: "Whether or not a Source Link-Layer Address option is provided, if a Neighbor Cache entry for the
// solicitation's sender exists (or is created) the entry's IsRouter flag MUST be set to FALSE."
//
// RFC 4861 sec 6.2.6: "Router Solicitations in which the Source Address is the unspecified address MUST NOT update the
// router's Neighbor Cache"
// RFC 4861 sec 6.2.6: "then the link-layer address SHOULD be updated in the appropriate Neighbor Cache entry, and its
// reachability state MUST also be set to STALE."
void test_a_solicitation_says_that_its_sender_is_no_router(void)
{
    static const Addr6 asker = {0xFEu, 0x80u, [15] = 0xC1u};
    static const Addr6 other = {0xFEu, 0x80u, [15] = 0xC2u};
    const embed_u8 says = (embed_u8)(IDEMIP_ICMP6_NA_FLAG_R | IDEMIP_ICMP6_NA_FLAG_S | IDEMIP_ICMP6_NA_FLAG_O);
    g_config[0].flag.router = EMBED_TRUE;
    one_host();
    Addr6 local;
    keep(local, link_local(0u));
    message(RS, IDEMIP_ICMP6_RS_HDR_LEN);
    option_mac(IDEMIP_ICMP6_ND_OPT_SLLA, g_mac[1]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(asker, g_all_routers));
    for (unsigned with = 0u; with < 3u; with++)
    {
        answer(asker, says, g_mac[1]);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(asker, local));
        TEST_ASSERT_TRUE(neighbor(0u, asker)->is_router);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_REACHABLE, neighbor(0u, asker)->state);
        message(RS, IDEMIP_ICMP6_RS_HDR_LEN);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(g_unspecified, g_all_routers));
        TEST_ASSERT_TRUE(neighbor(0u, asker)->is_router);
        if (with != 0u)
        {
            option_mac(IDEMIP_ICMP6_ND_OPT_SLLA, (with == 1u) ? g_mac[1] : g_mac[ROUTER]);
        }
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(asker, g_all_routers));
        const Nd6Io *const nd = neighbor(0u, asker);
        TEST_ASSERT_FALSE(nd->is_router);
        // Another hardware address makes the entry STALE, and the same one or none leaves its state.
        TEST_ASSERT_EQUAL_INT((with == 2u) ? IDEMIP_ND6_STALE : IDEMIP_ND6_REACHABLE, nd->state);
        TEST_ASSERT_EQUAL_HEX8_ARRAY((with == 2u) ? g_mac[ROUTER] : g_mac[1], nd->lladdr, IDEMIP_MAC_LEN);
    }
    message(RS, IDEMIP_ICMP6_RS_HDR_LEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(other, g_all_routers));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, neighbor(0u, other)->status, "a neighbor with no address is there");
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, neighbor(0u, g_unspecified)->status);
}

// --- the options and the reserved bits ----------------------------------------

// The end of @p len octets of options that @p from has.
static void option_copy(const embed_u8 *from, embed_word len)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &g_msg[g_msg_len], .src = from, .bytes = len);
    g_msg_len += len;
}

static void option_mtu(embed_u32 mtu)
{
    static const embed_u8 head[8] = {IDEMIP_ICMP6_ND_OPT_MTU, 1u, 0xFFu, 0xFFu};
    option_copy(head, EMBED_SIZEOF(head));
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = &g_msg[g_msg_len - 4u], .val = mtu, .width = MMGR_ENDIAN_32);
}

// The Redirected Header option of a packet from @p src to g_far. Its reserved bits are set.
static void option_packet(const embed_u8 *src)
{
    embed_u8 *const o = &g_msg[g_msg_len];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = o, .val = 0xFF, .bytes = 8u);
    o[0] = IDEMIP_ICMP6_ND_OPT_RD_HDR;
    o[1] = 7u;
    const IdemIpIp6BuildArgs about = {.src = src, .dst = g_far, .payload_len = 8u, .next_hdr = DATA, .hop_limit = 33u};
    idemip_ip6_build(o + IDEMIP_ICMP6_ND_OPT_OFF_RD_DATA, &about);
    g_msg_len += 56u;
}

// The options that the message does not use: one of an unknown type, one with a hardware address of the other kind, and
// those of another message.
static void option_useless(void)
{
    static const embed_u8 unknown[8] = {200u, 1u, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu};
    static const embed_u8 wrong[IDEMIP_MAC_LEN] = {0x02u, 0u, 0u, 0u, 0xEEu, 0xEEu};
    const embed_bool targets = (embed_bool)(g_msg[0] == NA || g_msg[0] == (embed_u8)IDEMIP_ICMP6_REDIRECT);
    option_copy(unknown, EMBED_SIZEOF(unknown));
    option_mac(targets ? IDEMIP_ICMP6_ND_OPT_SLLA : IDEMIP_ICMP6_ND_OPT_TLLA, wrong);
    if (g_msg[0] != (embed_u8)IDEMIP_ICMP6_ROUTER_ADVERT)
    {
        option_prefix(g_net2, PREFIX_LA, 9000u, 9000u);
        option_mtu(1300u);
    }
    if (g_msg[0] != (embed_u8)IDEMIP_ICMP6_REDIRECT)
    {
        g_msg[g_msg_len] = IDEMIP_ICMP6_ND_OPT_RD_HDR;
        g_msg[g_msg_len + 1u] = 1u;
        g_msg_len += 8u;
    }
}

// The options @p used of a message, with those of no use in front of them or behind them.
static void options_both(const embed_u8 *used, embed_word len, embed_bool behind)
{
    if (behind)
    {
        option_copy(used, len);
    }
    option_useless();
    if (!behind)
    {
        option_copy(used, len);
    }
}

static const Nd6Io *params(void)
{
    Nd6.params_get(g_host[0].u.near.nd);
    return IDEMIP_ND6_IO(g_host[0].u.near.nd);
}

#define LLADDR(type, mac) {(type), 1u, 0x02u, 0u, 0u, 0u, 0u, (mac)}

// RFC 4861 sec 9: "In order to ensure that future extensions properly coexist with current implementations, all nodes
// MUST silently ignore any options they do not recognize in received ND packets and continue processing the packet."
// The reserved bits of each message are set too.
//
// RFC 4861 sec 4.1, sec 4.2, sec 4.3, sec 4.4 and sec 9: "Receivers MUST silently ignore any options they do not
// recognize and continue processing the message."
// RFC 4861 sec 4.6.1: "These options MUST be silently ignored for other Neighbor Discovery messages."
// RFC 4861 sec 4.6.2: "The Prefix Information option appears in Router Advertisement packets and MUST be silently
// ignored for other messages."
// RFC 4861 sec 4.6.3: "They MUST be initialized to zero by the sender and MUST be ignored by the receiver."
// RFC 4861 sec 4.6.3 and sec 4.6.4: "This option MUST be silently ignored for other Neighbor Discovery messages."
// RFC 4861 sec 6.1.1, sec 6.1.2, sec 7.1.1, sec 7.1.2 and sec 8.1: "The contents of the Reserved field, and of any
// unrecognized options, MUST be ignored."
// RFC 4861 sec 6.1.1: "The contents of any defined options that are not specified to be used with Router Solicitation
// messages MUST be ignored and the packet processed as normal."
// RFC 4861 sec 6.1.2: "The contents of any defined options that are not specified to be used with Router Advertisement
// messages MUST be ignored and the packet processed as normal."
// RFC 4861 sec 7.1.1: "The contents of any defined options that are not specified to be used with Neighbor Solicitation
// messages MUST be ignored and the packet processed as normal."
// RFC 4861 sec 7.1.2: "The contents of any defined options that are not specified to be used with Neighbor
// Advertisement messages MUST be ignored and the packet processed as normal."
// RFC 4861 sec 8.1: "The contents of any defined options that are not specified to be used with Redirect messages MUST
// be ignored and the packet processed as normal."
// RFC 4861 sec 9: "All options specified in this document MUST be recognized."
// RFC 4861 sec 9: "A node MUST NOT ignore valid options just because the ND message contains unrecognized ones."
// RFC 4861 sec 9: "receivers MUST be prepared to process them independently of their order."
void test_what_a_message_does_not_use_changes_nothing(void)
{
    static const Addr6 peer = {0xFEu, 0x80u, [15] = 0xC1u};
    static const embed_u8 first[8] = LLADDR(IDEMIP_ICMP6_ND_OPT_SLLA, 0xA1u);
    static const embed_u8 second[8] = LLADDR(IDEMIP_ICMP6_ND_OPT_TLLA, 0xA2u);
    static const embed_u8 third[8] = LLADDR(IDEMIP_ICMP6_ND_OPT_SLLA, 0xA3u);
    static const embed_u8 fourth[8] = LLADDR(IDEMIP_ICMP6_ND_OPT_TLLA, 0xA4u);
    for (unsigned behind = 0u; behind < 2u; behind++)
    {
        g_logged = 0u;
        one_host();
        Addr6 local;
        keep(local, link_local(0u));
        solicitation(local, EMBED_NULL);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + 4u, .val = 0xFFFFFFFFu, .width = MMGR_ENDIAN_32);
        options_both(first, EMBED_SIZEOF(first), (embed_bool)(behind != 0u));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(peer, local));
        TEST_ASSERT_EQUAL_UINT(1u, count(0u, NA));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(first + 2, neighbor(0u, peer)->lladdr, IDEMIP_MAC_LEN);

        answer(peer, 0u, EMBED_NULL);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + 4u, .val = 0x7FFFFFFFu,
                   .width = MMGR_ENDIAN_32); // each bit but the Router flag
        options_both(second, EMBED_SIZEOF(second), (embed_bool)(behind != 0u));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(peer, local));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(second + 2, neighbor(0u, peer)->lladdr, IDEMIP_MAC_LEN);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_REACHABLE, neighbor(0u, peer)->state);
        TEST_ASSERT_FALSE(neighbor(0u, peer)->is_router);

        // The bits of the prefix past its length are of no use too.
        message((embed_u8)IDEMIP_ICMP6_ROUTER_ADVERT, IDEMIP_ICMP6_RA_HDR_LEN);
        g_msg[IDEMIP_ICMP6_OFF_RA_FLAGS] = 0x03u;
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + IDEMIP_ICMP6_OFF_RA_LIFETIME, .val = 1800u,
                   .width = MMGR_ENDIAN_16);
        options_both(third, EMBED_SIZEOF(third), (embed_bool)(behind != 0u));
        option_prefix(g_net, (embed_u8)(PREFIX_LA | 0x0Fu), 9000u, 9000u);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = &g_msg[g_msg_len - 20u], .val = 0xFFFFFFFFu,
                   .width = MMGR_ENDIAN_32);
        g_msg[g_msg_len - 1u] = 0xFFu;
        option_mtu(1400u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(g_router, g_all_nodes));
        run_for(3000u);
        Addr6 own;
        keep(own, global(0u));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_net, own, 8u);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(third + 2, neighbor(0u, g_router)->lladdr, IDEMIP_MAC_LEN);
        TEST_ASSERT_EQUAL_UINT32(1400u, params()->link_mtu);

        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_data(0u, g_far, EMBED_NULL));
        redirect(g_better);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + 4u, .val = 0xFFFFFFFFu, .width = MMGR_ENDIAN_32);
        options_both(fourth, EMBED_SIZEOF(fourth), (embed_bool)(behind != 0u));
        option_packet(own);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(g_router, own));
        (void)path_to(0u, g_far);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_better, IDEMIP_OUTPUT_IO(g_host[0].u.output)->path.next_hop6,
                                     IDEMIP_IP6_ADDR_LEN);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(fourth + 2, neighbor(0u, g_better)->lladdr, IDEMIP_MAC_LEN);

        run_for(3000u);
        TEST_ASSERT_NULL_MESSAGE(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_PREFERRED, 1u), "a prefix of another message");
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(1400u, params()->link_mtu, "an MTU of another message");
    }
    g_config[0].flag.router = EMBED_TRUE;
    for (unsigned behind = 0u; behind < 2u; behind++)
    {
        one_host();
        message(RS, IDEMIP_ICMP6_RS_HDR_LEN);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + 4u, .val = 0xFFFFFFFFu, .width = MMGR_ENDIAN_32);
        options_both(first, EMBED_SIZEOF(first), (embed_bool)(behind != 0u));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(peer, g_all_routers));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(first + 2, neighbor(0u, peer)->lladdr, IDEMIP_MAC_LEN);
    }
}

// RFC 4861 sec 4.1, sec 4.3 and sec 4.4, on the Reserved field: "It MUST be initialized to zero by the sender and MUST
// be ignored by the receiver."
void test_a_message_goes_out_with_its_reserved_field_at_zero(void)
{
    // Explicit cast narrows the read to its width.
    static const Addr6 peer = {0xFEu, 0x80u, [15] = 0xC1u};
    hosts_up(1u);
    run_for(4000u);
    solicitation(link_local(0u), g_mac[1]);
    tell(peer, link_local(0u));
    run_for(2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_data(0u, g_better, EMBED_NULL));
    run_for(2u);
    TEST_ASSERT_EQUAL_HEX32(0u, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                      .src = icmp_of(sent(0u, RS, 0u)) + 4, .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_HEX32(0u, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                      .src = icmp_of(sent(0u, NS, 0u)) + 4, .width = MMGR_ENDIAN_32));
    const embed_u8 *const asked = icmp_of(sent(0u, NS, count(0u, NS) - 1u));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_better, asked + IDEMIP_ICMP6_OFF_NS_TARGET, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX32(
        0u, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = asked + 4, .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_HEX32(0u, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                      .src = icmp_of(sent(0u, NA, 0u)) + 4, .width = MMGR_ENDIAN_32) &
                                    0x1FFFFFFFu);
}

// A solicitation gives the hardware address of its sender, and says nothing of whether it is a router.
//
// RFC 4861 sec 7.2.3: "the cached address should be replaced by the received address, and the entry's reachability
// state MUST be set to STALE."
// RFC 4861 sec 7.2.3: "If a Neighbor Cache entry is created, the IsRouter flag SHOULD be set to FALSE."
// RFC 4861 sec 7.2.3: "If a Neighbor Cache entry already exists, its IsRouter flag MUST NOT be modified."
void test_a_solicitation_keeps_the_router_flag(void)
{
    static const Addr6 peer = {0xFEu, 0x80u, [15] = 0xC1u};
    const embed_u8 says = (embed_u8)(IDEMIP_ICMP6_NA_FLAG_R | IDEMIP_ICMP6_NA_FLAG_S | IDEMIP_ICMP6_NA_FLAG_O);
    one_host();
    Addr6 local;
    keep(local, link_local(0u));
    solicitation(local, g_mac[1]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(peer, local));
    TEST_ASSERT_FALSE(neighbor(0u, peer)->is_router);
    answer(peer, says, g_mac[1]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(peer, local));
    // With the same address the entry stays, and with another one it is STALE until the answer uses it.
    solicitation(local, g_mac[1]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(peer, local));
    TEST_ASSERT_TRUE(neighbor(0u, peer)->is_router);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_REACHABLE, neighbor(0u, peer)->state);
    solicitation(local, g_mac[ROUTER]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(peer, local));
    const Nd6Io *const nd = neighbor(0u, peer);
    TEST_ASSERT_TRUE(nd->is_router);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_DELAY, nd->state);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_mac[ROUTER], nd->lladdr, IDEMIP_MAC_LEN);
}

// RFC 4861 sec 8.3 has the neighbor of a target as STALE, whether the Redirect makes its entry or changes it.
//
// RFC 4861 sec 8.3: "If a Neighbor Cache entry is created for the target, its reachability state MUST be set to STALE
// as specified in Section 7.3.3."
// RFC 4861 sec 8.3: "If a cache entry already existed and it is updated with a different link-layer address, its
// reachability state MUST also be set to STALE."
// RFC 4861 sec 8.3: "If the Target Address is not the same as the Destination Address, the host MUST set IsRouter to
// TRUE for the target."
void test_the_target_of_a_redirect_is_a_stale_router(void)
{
    for (unsigned known = 0u; known < 2u; known++)
    {
        g_logged = 0u;
        one_host();
        advertise_prefix(9000u, 9000u);
        run_for(3000u);
        Addr6 own;
        keep(own, global(0u));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_data(0u, g_far, EMBED_NULL));
        if (known != 0u)
        {
            solicitation(own, g_mac[ROUTER]);
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(g_better, own));
            answer(g_better, (embed_u8)(IDEMIP_ICMP6_NA_FLAG_S | IDEMIP_ICMP6_NA_FLAG_O), g_mac[ROUTER]);
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(g_better, own));
            TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_REACHABLE, neighbor(0u, g_better)->state);
            TEST_ASSERT_FALSE(neighbor(0u, g_better)->is_router);
        }
        redirect(g_better);
        option_mac(IDEMIP_ICMP6_ND_OPT_TLLA, g_mac[1]);
        option_packet(own);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(g_router, own));
        const Nd6Io *const nd = neighbor(0u, g_better);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd->status);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_STALE, nd->state);
        TEST_ASSERT_TRUE(nd->is_router);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_mac[1], nd->lladdr, IDEMIP_MAC_LEN);
    }
}

// --- the variables of the interface --------------------------------------------

// RFC 4861 sec 6.3.4: "the receipt of a Router Advertisement MUST NOT invalidate all information received in a previous
// advertisement or from another source."
//
// RFC 4861 sec 6.3.4: "a host MUST NOT interpret the unspecified value as meaning change back to the default value that
// was in use before the first Router Advertisement was received."
// RFC 4861 sec 6.3.4: "If the received Reachable Time value is non-zero, the host SHOULD set its BaseReachableTime
// variable to the received value."
// RFC 4861 sec 9: "a receiver MUST NOT associate any action with the absence of an option in a particular packet."
void test_an_advertisement_takes_nothing_of_another_back(void)
{
    one_host();
    advertisement(1800u, 0u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + IDEMIP_ICMP6_OFF_RA_REACHABLE, .val = 100000u,
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + IDEMIP_ICMP6_OFF_RA_RETRANS, .val = 2500u,
               .width = MMGR_ENDIAN_32);
    option_prefix(g_net, PREFIX_LA, 9000u, 9000u);
    option_mtu(1400u);
    tell(g_router, g_all_nodes);
    run_for(4000u);
    const embed_u32 reachable_ms = params()->reachable_ms;
    TEST_ASSERT_UINT32_WITHIN(50000u, 100000u, reachable_ms);
    for (unsigned i = 0u; i < 2u; i++)
    {
        message((embed_u8)IDEMIP_ICMP6_ROUTER_ADVERT, IDEMIP_ICMP6_RA_HDR_LEN);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + IDEMIP_ICMP6_OFF_RA_LIFETIME,
                   .val = (i == 0u) ? 0u : 1800u, .width = MMGR_ENDIAN_16);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input((i == 0u) ? g_better : g_router, g_all_nodes));
        const Nd6Io *const nd = params();
        TEST_ASSERT_EQUAL_UINT8(33u, nd->cur_hop_limit);
        TEST_ASSERT_EQUAL_UINT32(2500u, nd->retrans_ms);
        TEST_ASSERT_EQUAL_UINT32(reachable_ms, nd->reachable_ms);
        TEST_ASSERT_EQUAL_UINT32(1400u, nd->link_mtu);
        TEST_ASSERT_NOT_NULL(global(0u));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_data(0u, g_far, EMBED_NULL));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_router, IDEMIP_OUTPUT_IO(g_host[0].u.output)->path.next_hop6,
                                     IDEMIP_IP6_ADDR_LEN);
    }
}

// RFC 4861 sec 6.2.5: "the host MUST ensure that subsequent Neighbor Advertisement messages sent from the interface
// have the Router flag set to zero."
//
// RFC 4861 sec 7.2.4: "if the node is a router, it MUST set the Router flag to one; otherwise, it MUST set the flag to
// zero."
void test_the_router_flag_goes_with_the_configuration(void)
{
    static const Addr6 peer = {0xFEu, 0x80u, [15] = 0xC1u};
    g_config[0].flag.router = EMBED_TRUE;
    one_host();
    for (unsigned router = 2u; router-- > 0u;)
    {
        unit()->bind_args.flag.router = (embed_bool)(router != 0u);
        Ndp.bind(g_host[0].u.near.ndp);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, unit()->status);
        run_for(4000u);
        g_logged = 0u;
        solicitation(link_local(0u), g_mac[1]);
        tell(peer, link_local(0u));
        run_for(2u);
        const embed_u8 flags = (router != 0u) ? IDEMIP_ICMP6_NA_FLAG_R : 0u;
        TEST_ASSERT_EQUAL_HEX8(flags | IDEMIP_ICMP6_NA_FLAG_S | IDEMIP_ICMP6_NA_FLAG_O,
                               icmp_of(sent(0u, NA, 0u))[IDEMIP_ICMP6_OFF_NA_FLAGS]);
    }
}

// RFC 4861 sec 6.2.1, on CurHopLimit, RetransTimer and ReachableTime: "external router behavior MUST be the same as
// host behavior with respect to these variables."
void test_a_router_uses_the_values_that_it_advertises(void)
{
#if IDEMIP_ENABLE_ND6_ROUTER
    router_config(0u);
    g_advertised.cur_hop = 77u;
    g_advertised.reachable_ms = 200000u;
    g_advertised.retrans_ms = 2500u;
    g_advertised.mtu = 1400u;
    g_advertised.managed = EMBED_TRUE;
    hosts_up(1u);
    run_for(4000u);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_ND6_RETRANS_TIMER_MS, params()->retrans_ms);
    router_start(0u);
    run_for(IDEMIP_RA_INITIAL_INTERVAL_MS + 10u);
    const Nd6Io *const nd = params();
    TEST_ASSERT_EQUAL_UINT8(77u, nd->cur_hop_limit);
    TEST_ASSERT_EQUAL_UINT32(2500u, nd->retrans_ms);
    TEST_ASSERT_UINT32_WITHIN(100000u, 200000u, nd->reachable_ms);
    TEST_ASSERT_EQUAL_UINT32(1400u, nd->link_mtu);
    TEST_ASSERT_FALSE_MESSAGE(nd->managed, "a router is no client of its own message");
    TEST_ASSERT_EQUAL_UINT(0u, events(0u) & IDEMIP_NDP_EV_CONFIG);
#else
    TEST_IGNORE_MESSAGE("the build has no router");
#endif
}

// --- what a neighbor says ----------------------------------------------------

// RFC 4861 sec 7.2.7 has a delay for each answer of an anycast address. The answers that wait have a bound, one past it
// goes now, and an address that goes takes its answers with it.
//
// RFC 4861 sec 7.2.4: "If the Target Address is an anycast address, the sender SHOULD delay sending a response for a
// random time between 0 and MAX_ANYCAST_DELAY_TIME seconds."
// RFC 4861 sec 7.2.7: "Neighbor Advertisements sent in response to a Neighbor Solicitation SHOULD be delayed by a
// random time between 0 and MAX_ANYCAST_DELAY_TIME to reduce the probability of network congestion."
// RFC 4291 sec 2.6: "the nodes to which the address is assigned must be explicitly configured to know that it is an
// anycast address."
void test_the_answers_of_an_anycast_address(void)
{
    one_host();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(0u, g_own, 3000u, EMBED_TRUE));
    solicitation(g_own, g_mac[ROUTER]);
    for (unsigned i = 0u; i < IDEMIP_NDP_OWED; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(g_router, g_own));
    }
    TEST_ASSERT_EQUAL_UINT(0u, count(0u, NA));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(g_router, g_own));
    TEST_ASSERT_EQUAL_UINT(1u, count(0u, NA));
    // The answers of an address wait on while another address goes.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(0u, g_own3, 3000u, EMBED_TRUE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, remove_one(g_own3));
    run_for(IDEMIP_ND6_MAX_ANYCAST_DELAY_MS + 2u);
    TEST_ASSERT_EQUAL_UINT(1u + IDEMIP_NDP_OWED, count(0u, NA));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(g_router, g_own));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, remove_one(g_own));
    run_for(IDEMIP_ND6_MAX_ANYCAST_DELAY_MS + 2u);
    TEST_ASSERT_EQUAL_UINT(1u + IDEMIP_NDP_OWED, count(0u, NA));
}

// RFC 4862 sec 5.4.4 for an address that is there. An advertisement of this interface that comes back, and one of
// another node with the same anycast address, are no news.
void test_an_advertisement_of_our_address(void)
{
    one_host();
    Addr6 local;
    keep(local, link_local(0u));
    answer(local, IDEMIP_ICMP6_NA_FLAG_O, g_mac[0]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(local, g_all_nodes));
    TEST_ASSERT_EQUAL_HEX8(0u, events(0u));
    answer(local, IDEMIP_ICMP6_NA_FLAG_O, EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(local, g_all_nodes));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_NDP_EV_DUPLICATE, events(0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(0u, g_own, 3000u, EMBED_TRUE));
    answer(g_own, 0u, g_mac[ROUTER]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(g_own, g_all_nodes));
    TEST_ASSERT_EQUAL_HEX8(0u, events(0u));
}

#if IDEMIP_ENABLE_ND6_GRATUITOUS_NA
// The first one of an optimistic address goes during its test, and that of another one goes after it.
//
// RFC 9131 sec 6.1.2: "If the address is preferred, then the Override flag SHOULD NOT be set."
// RFC 9131 sec 6.1.2: "If the address is in the Optimistic state, then the Override flag MUST NOT be set."
// RFC 9131 sec 6.1.2: "The destination address SHOULD be set to the all-routers multicast address."
void test_rfc9131_a_new_address_goes_to_the_routers(void)
{
    for (unsigned optimistic = 0u; optimistic < 2u; optimistic++)
    {
        setUp();
        g_config[0].flag.optimistic = (embed_bool)(optimistic != 0u);
        one_host();
        advertise_prefix(9000u, 9000u);
        run_for(4000u);
        TEST_ASSERT_NOT_EQUAL_UINT(0u, count(0u, NA));
        for (unsigned i = 0u; i < count(0u, NA); i++)
        {
            const Packet *const p = sent(0u, NA, i);
            TEST_ASSERT_EQUAL_HEX8_ARRAY(g_all_routers, idemip_ip6_dst(ip_of(p)), IDEMIP_IP6_ADDR_LEN);
            TEST_ASSERT_EQUAL_HEX8(0u, icmp_of(p)[IDEMIP_ICMP6_OFF_NA_FLAGS]);
        }
        tearDown();
    }
    setUp();
}
#endif

// RFC 5942 sec 4: "The assignment of an IPv6 address -- whether through IPv6 stateless address autoconfiguration
// [RFC4862], DHCPv6 [RFC3315], or manual configuration -- MUST NOT implicitly cause a prefix derived from that address
// to be treated as on-link and added to the Prefix List."
void test_an_address_alone_puts_no_prefix_on_the_link(void)
{
    static const Addr6 peer = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 1u, [15] = 0x99u};
    const OutputIo *const out = IDEMIP_OUTPUT_IO(g_host[0].u.output);
    one_host();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(0u, g_own, 3000u, EMBED_FALSE));
    advertisement(1800u, 0u);
    tell(g_router, g_all_nodes);
    run_for(3000u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_own, global(0u), IDEMIP_IP6_ADDR_LEN);
    (void)path_to(0u, peer);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_router, out->path.next_hop6, IDEMIP_IP6_ADDR_LEN);
    // The same prefix with the L flag.
    advertisement(1800u, 0u);
    option_prefix(g_own, IDEMIP_ICMP6_ND_PREFIX_FLAG_L, 9000u, 9000u);
    tell(g_router, g_all_nodes);
    run_for(2u);
    (void)path_to(0u, peer);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(peer, out->path.next_hop6, IDEMIP_IP6_ADDR_LEN);
}

// An advertisement about an address that the cache does not have. A router makes an entry from its option, and a host
// makes none.
//
// RFC 9131 sec 6.1.1: "Hosts SHOULD silently discard the advertisement."
// RFC 9131 sec 6.1.1: "Routers SHOULD create a new entry for the target address with the link-layer address set to the
// Target Link-Layer Address Option (if supplied)."
// RFC 9131 sec 6.1.1: "The entry's reachability state MUST be set to STALE."
// RFC 9131 sec 6.1.1: "If the received Neighbor Advertisement does not contain the Target Link-Layer Address Option,
// the advertisement SHOULD be silently discarded."
void test_a_router_takes_a_new_neighbor_from_its_advertisement(void)
{
    for (unsigned router = 0u; router < 2u; router++)
    {
        setUp();
        g_config[0].flag.router = (embed_bool)(router != 0u);
        one_host();
        embed_u8 *const cache = g_host[0].u.near.nd;
        Nd6Io *const nd = IDEMIP_ND6_IO(cache);
        answer(g_own3, 0u, EMBED_NULL);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(g_own3, g_all_nodes));
        nd->neighbor_args.addr = g_own3;
        Nd6Cache.neighbor_find(cache);
        TEST_ASSERT_NOT_EQUAL_INT_MESSAGE(IDEMIP_OK, nd->status, "there is an entry with no hardware address");
        answer(g_own3, 0u, g_mac[ROUTER]);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(g_own3, g_all_nodes));
        nd->neighbor_args.addr = g_own3;
        Nd6Cache.neighbor_find(cache);
        const embed_bool made = (embed_bool)(IDEMIP_ENABLE_ND6_GRATUITOUS_NA && router != 0u);
        TEST_ASSERT_EQUAL_INT(made ? 1 : 0, (nd->status == IDEMIP_OK) ? 1 : 0);
        if (made)
        {
            TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_STALE, nd->state);
            TEST_ASSERT_EQUAL_HEX8_ARRAY(g_mac[ROUTER], nd->lladdr, IDEMIP_MAC_LEN);
        }
        tearDown();
    }
    setUp();
}

// RFC 4861 sec 7.1.1 has the hop limit of 255 as the proof that the sender is on the link. So the answer goes straight
// to it, with no route to its address.
//
// RFC 4861 sec 4.4: "When responding to a unicast Neighbor Solicitation this option SHOULD be included."
void test_the_answer_goes_straight_to_the_neighbor(void)
{
    one_host();
    Addr6 local;
    keep(local, link_local(0u));
    solicitation(local, g_mac[ROUTER]);
    tell(g_far, local);
    run_for(1u);
    const Packet *const p = sent(0u, NA, 0u);
    TEST_ASSERT_NOT_NULL(p);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_far, idemip_ip6_dst(ip_of(p)), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_mac[ROUTER], p->bytes, IDEMIP_MAC_LEN);
}

// --- the units below ---------------------------------------------------------

// An entry that no row of the unit has: its end is no event, and its test sends nothing.
void test_an_entry_of_another_owner_changes_no_row(void)
{
    static const embed_u8 iid[8] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
    const Units *const u = &g_host[0].u;
    one_host();
    SlaacIo *const list = IDEMIP_SLAAC_IO(u->near.slaac);
    list->prefix_args = (SlaacPrefixArgs){.prefix = g_net2,
                                          .iid = iid,
                                          .valid_s = 2u,
                                          .preferred_s = 2u,
                                          .now_ms = g_now,
                                          .prefix_len = 64u,
                                          .iid_bits = 64u,
                                          .autonomous = EMBED_TRUE};
    Slaac.prefix_in(u->near.slaac);
    TEST_ASSERT_TRUE(list->event.created);
    IDEMIP_DAD_IO(u->near.dad)->start_args = (DadStartArgs){.addr = g_own, .retrans_ms = 1000u, .now_ms = g_now};
    Dad.start(u->near.dad);
    const unsigned tests = count(0u, NS);
    run_for(3000u);
    TEST_ASSERT_EQUAL_UINT(tests, count(0u, NS));
    TEST_ASSERT_EQUAL_HEX8(0u, events(0u));
    TEST_ASSERT_NOT_NULL(link_local(0u));
}

// The tick of an interface with no unit bound sends no Router Solicitation.
void test_a_tick_without_the_unit_asks_for_no_router(void)
{
    const Units *const u = &g_host[0].u;
    one_host();
    for (unsigned with = 0u; with < 2u; with++)
    {
        IDEMIP_TICK_IO(u->tick)->if_args = (TickIfArgs){.dma = u->link.dma,
                                                        .nd6 = u->near.nd,
                                                        .ndp = (with != 0u) ? u->near.ndp : EMBED_NULL,
                                                        .out = g_scratch[0],
                                                        .out_cap = IDEMIP_ETH_FRAME_MAX,
                                                        .index = 0u};
        Tick.if_bind(u->tick);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TICK_IO(u->tick)->status);
        Nd6Io *const nd = IDEMIP_ND6_IO(u->near.nd);
        nd->tick_args.now_ms = g_now;
        nd->solicit_args.delayed = EMBED_TRUE;
        Nd6.solicit_start(u->near.nd);
        const unsigned asked = count(0u, RS);
        run_for(10u);
        TEST_ASSERT_EQUAL_UINT(asked + with, count(0u, RS));
    }
}

// --- the messages of a router ------------------------------------------------

#if IDEMIP_ENABLE_ND6_ROUTER

#define RA ((embed_u8)IDEMIP_ICMP6_ROUTER_ADVERT)

// A router that sent its first messages, and whose next one is a long time away.
static void one_router(void)
{
    router_config(0u);
    hosts_up(1u);
    router_start(0u);
    run_for(70000u);
    TEST_ASSERT_GREATER_OR_EQUAL_UINT(IDEMIP_RA_INITIAL_COUNT, count(0u, RA));
    g_logged = 0u;
}

static void hurry(void)
{
    (void)advertised(0u);
    Ra.announce(g_host[0].u.near.ra);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_RA_IO(g_host[0].u.near.ra)->status);
}

#endif

#if IDEMIP_ENABLE_ND6_ROUTER

// A subnet of the router for an hour. A null @p prefix has none, and a null @p route has no route.
static IdemIpStatus subnet(const embed_u8 *prefix, const embed_u8 *route, embed_u32 valid_s)
{
    g_at = 0u;
    unit()->subnet_args = (NdpSubnetArgs){.prefix = prefix,
                                          .route = route,
                                          .valid_s = valid_s,
                                          .preferred_s = valid_s,
                                          .now_ms = g_now,
                                          .rand = draw(),
                                          .route_len = 48u};
    Ndp.subnet(g_host[0].u.near.ndp);
    return unit()->status;
}

static embed_u8 items(void)
{
    return IDEMIP_RA_IO(g_host[0].u.near.ra)->items;
}

#endif

// Each part of a subnet can be there alone.
void test_a_subnet_has_a_prefix_or_a_route(void)
{
#if IDEMIP_ENABLE_ND6_ROUTER
    static const Addr6 site = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 9u};
    router_config(0u);
    hosts_up(1u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, subnet(g_net, g_net, 3600u), "the interface has no IPv6 yet");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, subnet(g_net, g_net, 0u));
    run_for(4000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, subnet(EMBED_NULL, EMBED_NULL, 3600u));
    unit()->subnet_args = (NdpSubnetArgs){.prefix = g_net, .valid_s = 1u, .preferred_s = 2u, .now_ms = g_now};
    Ndp.subnet(g_host[0].u.near.ndp);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, unit()->status, "the preferred lifetime is the longer one");
    unit()->subnet_args = (NdpSubnetArgs){.route = g_net, .valid_s = 1u, .now_ms = g_now, .route_len = 129u};
    Ndp.subnet(g_host[0].u.near.ndp);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, unit()->status, "no such length");
    const embed_u8 before = items();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, subnet(EMBED_NULL, site, 3600u));
    TEST_ASSERT_EQUAL_UINT8(before + 1u, items());
    TEST_ASSERT_NULL(global(0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, subnet(g_net2, EMBED_NULL, 3600u));
    TEST_ASSERT_EQUAL_UINT32(3600u, IDEMIP_ND6_IO(g_host[0].u.near.nd)->prefix_args.preferred_s);
    TEST_ASSERT_EQUAL_UINT8(before + 2u, items());
    run_for(2000u);
    TEST_ASSERT_NOT_NULL(global(0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, subnet(g_net2, EMBED_NULL, 0u));
    TEST_ASSERT_NULL(global(0u));
    // A router that sends no message has the address alone.
    unit()->bind_args.ra = EMBED_NULL;
    Ndp.bind(g_host[0].u.near.ndp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, subnet(g_net2, g_net2, 3600u));
    TEST_ASSERT_EQUAL_UINT8(before + 2u, items());
#else
    TEST_IGNORE_MESSAGE("the build has no router");
#endif
}

// A table that is full keeps its part out, and the other parts go in.
void test_a_subnet_with_no_room_is_busy(void)
{
#if IDEMIP_ENABLE_ND6_ROUTER
    Addr6 other;
    router_config(0u);
    hosts_up(1u);
    run_for(4000u);
    keep(other, g_net2);
    IdemIpStatus status = IDEMIP_OK;
    other[5] = 1u;
    while (status == IDEMIP_OK)
    {
        status = subnet(EMBED_NULL, other, 3600u);
        other[5]++;
    }
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, subnet(g_net2, EMBED_NULL, 3600u), "no room in the messages");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, subnet(EMBED_NULL, g_net2, 3600u), "no room in the messages");
    run_for(2000u);
    TEST_ASSERT_NOT_NULL_MESSAGE(global(0u), "the address has room");

    setUp();
    router_config(0u);
    hosts_up(1u);
    run_for(4000u);
    Nd6Io *const nd = IDEMIP_ND6_IO(g_host[0].u.near.nd);
    nd->status = IDEMIP_OK;
    for (other[5] = 1u; nd->status == IDEMIP_OK; other[5]++)
    {
        nd->tick_args.now_ms = g_now;
        nd->prefix_args =
            (Nd6PrefixArgs){.prefix = other, .lifetime_s = 3600u, .prefix_len = 64u, .on_link = EMBED_TRUE};
        Nd6.prefix_set(g_host[0].u.near.nd);
    }
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, subnet(g_net2, EMBED_NULL, 3600u), "no room in the Prefix List");

    // The interface table has room for one of the two addresses.
    setUp();
    router_config(0u);
    hosts_up(1u);
    run_for(4000u);
    NetifIo *const nf = IDEMIP_NETIF_IO(g_host[0].u.netif);
    for (embed_u8 i = 2u; i < IDEMIP_IP6_ADDRESSES; i++)
    {
        other[5] = i;
        nf->now_ms = g_now;
        nf->addr6_args = (NetifAddr6Args){
            .addr = other, .preferred_s = 3600u, .valid_s = 3600u, .state = IDEMIP_NETIF_ADDR6_PREFERRED};
        NetifAddr6.add(g_host[0].u.netif);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
    }
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, subnet(g_net2, EMBED_NULL, 3600u), "no room for the anycast address");
#else
    TEST_IGNORE_MESSAGE("the build has no router");
#endif
}

// RFC 7217 sec 6: another node has the address, and the next identifier has its time. New lifetimes can come before it.
void test_a_subnet_whose_address_is_a_duplicate(void)
{
#if IDEMIP_ENABLE_ND6_ROUTER && IDEMIP_ENABLE_ND6_ENHANCED_DAD
    router_config(0u);
    hosts_up(1u);
    run_for(4000u);
    g_logged = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, subnet(g_net2, EMBED_NULL, 3600u));
    Addr6 first;
    keep(first, icmp_of(next_test(0u)) + IDEMIP_ICMP6_OFF_NS_TARGET);
    take_address(sent(0u, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT, 0u));
    run_for(1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, subnet(g_net2, EMBED_NULL, 1800u));
    run_for(IDEMIP_IID_IDGEN_DELAY_MS + 3000u);
    TEST_ASSERT_NOT_NULL(global(0u));
    TEST_ASSERT_FALSE(idemip_bytes_eq(first, global(0u), IDEMIP_IP6_ADDR_LEN));
#else
    TEST_IGNORE_MESSAGE("the build has no router, or no nonce");
#endif
}

// A generator with no key makes no identifier. The prefix is in the messages, and the row makes no other try.
void test_a_subnet_with_no_identifier(void)
{
#if IDEMIP_ENABLE_ND6_ROUTER
    router_config(0u);
    hosts_up(1u);
    run_for(4000u);
    (void)events(0u);
    Iid.clear(g_host[0].u.near.iid);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, subnet(g_net2, EMBED_NULL, 3600u));
    TEST_ASSERT_BITS_HIGH(IDEMIP_NDP_EV_FAILED, events(0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, subnet(g_net2, EMBED_NULL, 3600u));
    run_for(1000u);
    TEST_ASSERT_EQUAL_UINT(0u, events(0u) & IDEMIP_NDP_EV_FAILED);
#else
    TEST_IGNORE_MESSAGE("the build has no router");
#endif
}

// Router Advertisements come from a router alone.
//
// RFC 4861 sec 6.2.4: "A host MUST NOT send Router Advertisement messages at any time."
void test_a_host_does_not_advertise(void)
{
#if IDEMIP_ENABLE_ND6_ROUTER
    router_config(0u);
    hosts_up(1u);
    unit()->bind_args.flag.router = EMBED_FALSE;
    Ndp.bind(g_host[0].u.near.ndp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, unit()->status);
    // With no such borrow, the interface sends none.
    unit()->bind_args.flag.router = EMBED_TRUE;
    unit()->bind_args.ra = EMBED_NULL;
    bind_again();
    router_start(0u);
    run_for(70000u);
    TEST_ASSERT_NOT_NULL(link_local(0u));
    TEST_ASSERT_EQUAL_UINT(0u, count(0u, RA));
    TEST_ASSERT_FALSE(has_group(0u, g_all_routers));
#else
    TEST_IGNORE_MESSAGE("the build has no router");
#endif
}

// RFC 4861 sec 4.2 has a link-local address as the source, so the first message waits for the end of its test.
//
// RFC 4861 sec 2.3: "All interfaces on routers MUST have a link-local address."
void test_the_first_message_waits_for_the_link_local_address(void)
{
#if IDEMIP_ENABLE_ND6_ROUTER
    static const IdemIpDadCfg slow = {.transmits = 40u};
    router_config(0u);
    g_config[0].dad_cfg = &slow;
    hosts_up(1u);
    router_start(0u);
    run_for(30000u);
    TEST_ASSERT_NULL(link_local(0u));
    TEST_ASSERT_EQUAL_UINT(0u, count(0u, RA));
    run_for(40000u);
    TEST_ASSERT_NOT_NULL(link_local(0u));
    TEST_ASSERT_NOT_EQUAL_UINT(0u, count(0u, RA));
#else
    TEST_IGNORE_MESSAGE("the build has no router");
#endif
}

// A message that finds the ring full waits, and it goes whole when the ring has room.
void test_a_full_ring_does_not_lose_an_advertisement(void)
{
#if IDEMIP_ENABLE_ND6_ROUTER
    one_router();
    hurry();
    fill_the_ring();
    g_logged = 0u;
    run_for(IDEMIP_RA_INITIAL_INTERVAL_MS + 10u);
    TEST_ASSERT_EQUAL_UINT(0u, count(0u, RA));
    g_host[0].room = 1000u;
    run_for(2u);
    TEST_ASSERT_EQUAL_UINT(1u, count(0u, RA));
    const Packet *const p = sent(0u, RA, 0u);
    const embed_u8 *const ip = ip_of(p);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ICMP6_RA_HDR_LEN + 8u + 32u, idemip_ip6_payload_len(ip));
    TEST_ASSERT_EQUAL_HEX16(
        0u, idemip_icmp6_cksum_compute(icmp_of(p), idemip_ip6_payload_len(ip), idemip_ip6_src(ip), idemip_ip6_dst(ip)));
#else
    TEST_IGNORE_MESSAGE("the build has no router");
#endif
}

// RFC 4861 sec 6.2.2: "An interface may become an advertising interface at times other than system startup." One that
// comes up is such an interface, and sec 6.2.4 has its first messages soon.
void test_a_router_advertises_again_when_its_link_comes_back(void)
{
#if IDEMIP_ENABLE_ND6_ROUTER
    static const embed_u16 flags[2] = {(embed_u16)IDEMIP_NETIF_FLAG_LINK_UP, (embed_u16)IDEMIP_NETIF_FLAG_UP};
    for (unsigned i = 0u; i < 2u; i++)
    {
        one_router();
        set_flags(0u, 0u, flags[i]);
        run_for(10u);
        g_logged = 0u;
        run_for(700000u);
        TEST_ASSERT_EQUAL_UINT(0u, count(0u, RA));
        TEST_ASSERT_EQUAL(i == 0u, has_group(0u, g_all_routers));
        set_flags(0u, flags[i], 0u);
        run_for(70000u);
        TEST_ASSERT_GREATER_OR_EQUAL_UINT(IDEMIP_RA_INITIAL_COUNT, count(0u, RA));
        TEST_ASSERT_TRUE(has_group(0u, g_all_routers));
    }
#else
    TEST_IGNORE_MESSAGE("the build has no router");
#endif
}

// RFC 4861 sec 6.2.2 has the group of the routers. With no room for the Report before it, the join waits.
void test_the_group_of_the_routers_waits_for_the_ring(void)
{
#if IDEMIP_ENABLE_ND6_ROUTER
    router_config(0u);
    hosts_up(1u);
    run_for(3000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(0u, g_own, 3000u, EMBED_FALSE));
    run_for(3000u);
    fill_the_ring();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, remove_one(g_own));
    router_start(0u);
    run_for(100u);
    TEST_ASSERT_FALSE(has_group(0u, g_all_routers));
    g_host[0].room = 1000u;
    run_for(100u);
    TEST_ASSERT_TRUE(has_group(0u, g_all_routers));
#else
    TEST_IGNORE_MESSAGE("the build has no router");
#endif
}

// A configuration that RFC 4861 sec 6.2.1 does not allow gives no message, and the unit does not try without an end.
void test_a_router_with_a_configuration_that_is_not_valid_is_silent(void)
{
#if IDEMIP_ENABLE_ND6_ROUTER
    one_router();
    hurry();
    g_advertised.lifetime_s = 1u;
    run_for(IDEMIP_RA_INITIAL_INTERVAL_MS + 10u);
    TEST_ASSERT_EQUAL_UINT(0u, count(0u, RA));
    g_advertised.lifetime_s = 1800u;
    run_for(2u * IDEMIP_RA_INITIAL_INTERVAL_MS);
    TEST_ASSERT_NOT_EQUAL_UINT(0u, count(0u, RA));
#else
    TEST_IGNORE_MESSAGE("the build has no router");
#endif
}

// A message that the caller has due already goes out too.
void test_a_message_that_is_due_goes_out(void)
{
#if IDEMIP_ENABLE_ND6_ROUTER
    one_router();
    g_now += 700000u;
    const RaIo *const io = advertised(0u);
    Ra.tick(g_host[0].u.near.ra);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    run_for(2u);
    TEST_ASSERT_EQUAL_UINT(1u, count(0u, RA));
#else
    TEST_IGNORE_MESSAGE("the build has no router");
#endif
}
