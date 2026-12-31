// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// One host on a link, with its whole receive path, send path, IPv4 configuration and tick. The suite plays a neighbor
// and a DHCP server. It moves frames and reads the clock. It takes no decision of RFC 5227, RFC 2131 or RFC 3927.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/nd/nd6.h"
#include "src/netif/sixrd_if.h"
#include "test/support/ip4_host.h"
#include "test/support/wire_audit.h"

void setUp(void)
{
    host_reset();
}

void tearDown(void)
{
    // Each borrow goes back with the pool of the case.
}

// --- an address that a person gives --------------------------------------------

// RFC 5227 sec 2.1.1: "The client MUST fill in the 'sender hardware address' field of the ARP Request with the hardware
// address of the interface through which it is sending the packet. The 'sender IP address' field MUST be set to all
// zeroes".
//
// RFC 1122 sec 3.3.1.6: "A manual method of entering this configuration data MUST be provided."
// RFC 5227 sec 1.1: "The 'sender hardware address' MUST contain the hardware address of the interface sending the
// packet."
// RFC 5227 sec 1.1: "The 'sender IP address' field MUST be set to all zeroes, to avoid polluting ARP caches in other
// hosts"
// RFC 5227 sec 1.1: "The 'target hardware address' field is ignored and SHOULD be set to all zeroes."
// RFC 5227 sec 1.1: "The 'target IP address' field MUST be set to the address being probed."
// RFC 5227 sec 2.1: "a host implementing this specification MUST test to see if the address is already in use, by
// broadcasting ARP Probe packets."
// RFC 5227 sec 2.1: "A host MUST NOT perform this check periodically as a matter of course."
// RFC 5227 sec 2.1.1: "The client MUST fill in the 'sender hardware address' field of the ARP Request with the hardware
// address of the interface through which it is sending the packet."
// RFC 5227 sec 2.1.1: "The 'target hardware address' field is ignored and SHOULD be set to all zeroes."
// RFC 5227 sec 2.1.1: "The 'target IP address' field MUST be set to the address being probed."
// RFC 3927 sec 2.2.1: "The 'sender IP address' field MUST be set to all zeroes, to avoid polluting ARP caches in other
// hosts on the same link"
// RFC 3927 sec 4: "Hosts SHOULD NOT send periodic gratuitous ARPs."
void test_a_static_address_is_tested_before_its_use(void)
{
    host_up(EMBED_FALSE, EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(STATIC, GATEWAY, EMBED_TRUE));
    run_for(5000u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, g_logged, "the interface is down");
    link_goes(EMBED_TRUE);
    const embed_u32 up = g_now;
    run_for(1000u);
    const Packet *const probe = arp_sent(0u, STATIC, 0u);
    TEST_ASSERT_NOT_NULL(probe);
    TEST_ASSERT_TRUE(probe->at - up <= IDEMIP_ACD_PROBE_WAIT_MS + 1u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_everyone, probe->bytes, IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_mac[HOST], idemip_arp_sha(arp_of(probe)), IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_nobody, idemip_arp_tha(arp_of(probe)), IDEMIP_MAC_LEN);
    for (unsigned i = 0u; i < 6000u && !has(STATIC); i++)
    {
        TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, arp_count(STATIC, STATIC), "the address is announced and not in use");
        run_for(1u);
    }
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ACD_PROBE_NUM, arp_count(0u, STATIC));
    const Packet *const last = arp_sent(0u, STATIC, IDEMIP_ACD_PROBE_NUM - 1u);
    const Packet *const announced = arp_sent(STATIC, STATIC, 0u);
    TEST_ASSERT_NOT_NULL(announced);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_ACD_ANNOUNCE_WAIT_MS, announced->at - last->at);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP4_CONFIG_EV_ADDRESS, events());
    TEST_ASSERT_EQUAL_HEX32(STATIC, first()->addr);
    TEST_ASSERT_EQUAL_HEX32(MASK, first()->netmask);
    TEST_ASSERT_EQUAL_HEX32(GATEWAY, first()->gw);
    run_for(60000u);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ACD_ANNOUNCE_NUM, arp_count(STATIC, STATIC));
    TEST_ASSERT_EQUAL_HEX8(0u, events());
}

// RFC 5227 sec 2.1.1: "If during this period [...] the host receives any ARP packet (Request *or* Reply) on the
// interface where the probe is being performed, where the packet's 'sender IP address' is the address being probed for,
// then the host MUST treat this address as being in use by some other host".
void test_a_static_address_of_another_host_is_not_in_use(void)
{
    host_up(EMBED_FALSE, EMBED_FALSE);
    link_goes(EMBED_TRUE);
    g_taken[0] = STATIC;
    g_taken[1] = SECOND;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(STATIC, GATEWAY, EMBED_TRUE));
    run_for(20000u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP4_CONFIG_EV_CONFLICT | IDEMIP_IP4_CONFIG_EV_FAILED, events());
    TEST_ASSERT_EQUAL_HEX32(STATIC, conf()->conflict);
    TEST_ASSERT_FALSE(has(STATIC));
    TEST_ASSERT_EQUAL_UINT(1u, arp_count(0u, STATIC));
#if IDEMIP_IP4_ADDRESSES > 1u
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(SECOND, 0u, EMBED_FALSE));
    run_for(20000u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP4_CONFIG_EV_CONFLICT | IDEMIP_IP4_CONFIG_EV_FAILED, events());
    TEST_ASSERT_EQUAL_HEX32(SECOND, conf()->conflict);
    TEST_ASSERT_FALSE(has(SECOND));
#endif
    // The host that had the address left, and the person tries it again.
    g_taken[0] = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(STATIC, GATEWAY, EMBED_TRUE));
    run_for(20000u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP4_CONFIG_EV_ADDRESS, events());
    TEST_ASSERT_EQUAL_HEX32(STATIC, first()->addr);
}

// RFC 791 sec 3.2 has several addresses for an interface, and each one has its test.
void test_an_interface_has_the_addresses_that_it_has_places_for(void)
{
#if IDEMIP_IP4_ADDRESSES == 3u
    host_up(EMBED_FALSE, EMBED_FALSE);
    link_goes(EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(STATIC, GATEWAY, EMBED_TRUE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(SECOND, 0u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(THIRD, 0u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, assign(LEASE, 0u, EMBED_FALSE), "each place has an address");
    run_for(20000u);
    TEST_ASSERT_TRUE(has(STATIC) && has(SECOND) && has(THIRD));
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ACD_PROBE_NUM, arp_count(0u, SECOND));
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ACD_PROBE_NUM, arp_count(0u, THIRD));
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ACD_ANNOUNCE_NUM, arp_count(THIRD, THIRD));
    // One that goes gives its place to another one.
    (void)events();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, take_out(SECOND));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP4_CONFIG_EV_REMOVED, events());
    TEST_ASSERT_FALSE(has(SECOND));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, take_out(SECOND), "the address is not there");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(THIRD, GATEWAY, EMBED_FALSE));
    TEST_ASSERT_EQUAL_HEX32(GATEWAY, first()->gw);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(IDEMIP_ACD_PROBE_NUM, arp_count(0u, THIRD), "it has no new test");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(LEASE, 0u, EMBED_FALSE));
    run_for(20000u);
    TEST_ASSERT_TRUE(has(STATIC) && has(LEASE) && has(THIRD));
    // An address has one place. A person removes it before they give it another one.
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, assign(THIRD, 0u, EMBED_TRUE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, assign(STATIC, 0u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, take_out(STATIC));
    TEST_ASSERT_EQUAL_HEX32(0u, first()->addr);
#endif
}

// An address that is there gets its new mask and gateway, and no new test.
void test_an_assign_of_an_address_in_use_changes_its_mask(void)
{
    host_up(EMBED_FALSE, EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(STATIC, 0u, EMBED_TRUE));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, assign(STATIC, GATEWAY + 1u, EMBED_TRUE), "before the test");
    link_goes(EMBED_TRUE);
    run_for(20000u);
    TEST_ASSERT_EQUAL_HEX32(GATEWAY + 1u, first()->gw);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(STATIC, GATEWAY, EMBED_TRUE));
    TEST_ASSERT_EQUAL_HEX32(GATEWAY, first()->gw);
    TEST_ASSERT_TRUE(has(STATIC));
    // STATIC is the broadcast address of the network that has this mask.
    conf()->addr_args.netmask = ~(STATIC & 0xFFu);
    Ip4Config.assign(u.conf);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, conf()->status, "the interface cannot have the address with that mask");
    run_for(20000u);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ACD_PROBE_NUM, arp_count(0u, STATIC));
    // Another first address takes the place of this one.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(LEASE, GATEWAY, EMBED_TRUE));
    TEST_ASSERT_FALSE(has(STATIC));
    run_for(20000u);
    TEST_ASSERT_TRUE(has(LEASE));
}

// The interface table refuses an address that no host can have (RFC 1122 sec 3.2.1.3).
void test_an_address_that_the_interface_refuses_is_reported(void)
{
    host_up(EMBED_FALSE, EMBED_FALSE);
    link_goes(EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(NET + 255u, 0u, EMBED_TRUE));
    run_for(20000u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP4_CONFIG_EV_FAILED, events());
    TEST_ASSERT_EQUAL_HEX32(0u, first()->addr);
    TEST_ASSERT_EQUAL_UINT(0u, arp_count(NET + 255u, 0u));
}

// RFC 5227 sec 2.4 (b): "However, if this is not the first conflicting ARP packet the host has seen, and the time
// recorded for the previous conflicting ARP packet is recent, within DEFEND_INTERVAL seconds, then the host MUST
// immediately cease using this address and signal an error to the configuring agent".
void test_an_address_in_use_is_defended_one_time(void)
{
    host_up(EMBED_FALSE, EMBED_FALSE);
    link_goes(EMBED_TRUE);
    (void)assign(STATIC, GATEWAY, EMBED_TRUE);
    run_for(20000u);
    (void)events();
    say_arp(PEER, IDEMIP_ARP_OP_REQUEST, STATIC, STATIC);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ACD_ANNOUNCE_NUM + 1u, arp_count(STATIC, STATIC));
    TEST_ASSERT_TRUE(has(STATIC));
    TEST_ASSERT_EQUAL_HEX8(0u, events());
    run_for(5000u);
    // The conflict takes the address before the host answers for it.
    say_arp(PEER, IDEMIP_ARP_OP_REQUEST, STATIC, STATIC);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ACD_ANNOUNCE_NUM + 1u, arp_count(STATIC, 0u));
    TEST_ASSERT_FALSE(has(STATIC));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP4_CONFIG_EV_CONFLICT | IDEMIP_IP4_CONFIG_EV_FAILED | IDEMIP_IP4_CONFIG_EV_REMOVED,
                           events());
}

#if IDEMIP_ENABLE_TCP
// A connection in ESTABLISHED from @p ip, which has 16 octets, to port 80 of the neighbor.
static embed_u16 connection(embed_u8 version, const embed_u8 *ip, embed_u16 port)
{
    static const embed_u8 peer[16] = {192u, 0u, 2u, 99u};
    static const IdemIpTcpState steps[] = {IDEMIP_TCP_STATE_SYN_SENT, IDEMIP_TCP_STATE_ESTABLISHED};
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(u.tcp.pcb);
    tp->open_args.ip_version = version;
    TcpPcb.open(u.tcp.pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    const embed_u16 pcb = tp->index;
    tp->addr.bind = (TcpPcbAddrArgs){.ip = ip, .port = port, .index = pcb};
    TcpPcb.bind(u.tcp.pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    tp->addr.connect = (TcpPcbAddrArgs){.ip = peer, .port = 80u, .index = pcb};
    TcpPcb.connect(u.tcp.pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    tp->pcb_args.index = pcb;
    TcpPcb.load(u.tcp.pcb);
    tp->vars = (IdemIpTcpVars){.snd_una = 1001u, .snd_nxt = 1001u, .snd_wnd = 0x4000u, .iss = 1000u, .rcv_nxt = 1u};
    for (unsigned i = 0u; i < 2u; i++)
    {
        tp->state = steps[i];
        TcpPcb.store(u.tcp.pcb);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    }
    return pcb;
}

static IdemIpTcpState state_of(embed_u16 pcb)
{
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(u.tcp.pcb);
    tp->pcb_args.index = pcb;
    TcpPcb.load(u.tcp.pcb);
    return (tp->status == IDEMIP_OK) ? tp->state : IDEMIP_TCP_STATE_CLOSED;
}
#endif

// RFC 5227 sec 2.4: "Before abandoning an address due to a conflict, hosts SHOULD actively attempt to reset any
// existing connections using that address."
void test_a_conflict_resets_the_connections_of_the_address(void)
{
#if IDEMIP_ENABLE_TCP
    static const embed_u8 own[16] = {192u, 0u, 2u, 10u};
    // Explicit cast narrows the read to its width.
    static const embed_u8 other[16] = {198u, 51u, 100u, 5u};
    host_up(EMBED_FALSE, EMBED_FALSE);
    link_goes(EMBED_TRUE);
    (void)assign(STATIC, GATEWAY, EMBED_TRUE);
    run_for(20000u);
    // The packet gives the host the hardware address of its peer.
    say_arp(PEER, IDEMIP_ARP_OP_REQUEST, NET + 99u, STATIC);
    const embed_u16 lost = connection(4u, own, 1000u);
    const embed_u16 kept = connection(4u, other, 1001u);
#if IDEMIP_ENABLE_IPV6
    const embed_u16 wide = connection(6u, own, 1002u);
#endif
    say_arp(PEER, IDEMIP_ARP_OP_REQUEST, STATIC, STATIC);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_TCP_STATE_ESTABLISHED, state_of(lost), "the host defends the address");
    g_logged = 0u;
    say_arp(PEER, IDEMIP_ARP_OP_REQUEST, STATIC, STATIC);
    run_for(100u);
    TEST_ASSERT_FALSE(has(STATIC));
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    const embed_u8 *const ip = g_log[0].bytes + IDEMIP_ETH_HDR_LEN;
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_mac[PEER], g_log[0].bytes, IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_HEX32(STATIC, idemip_ip4_src(ip));
    TEST_ASSERT_EQUAL_HEX32(NET + 99u, idemip_ip4_dst(ip));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP4_PROTO_TCP, idemip_ip4_proto(ip));
    TEST_ASSERT_EQUAL_UINT32(1001u, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                          .src = ip + IDEMIP_IPV4_HDR_LEN + IDEMIP_TCP_OFF_SEQ,
                                                          .width = MMGR_ENDIAN_32));
    TEST_ASSERT_TRUE((ip[IDEMIP_IPV4_HDR_LEN + 13u] & IDEMIP_TCP_RST) != 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_CLOSED, state_of(lost));
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, state_of(kept));
#if IDEMIP_ENABLE_IPV6
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, state_of(wide));
#endif
    // A unit with no TCP takes the address all the same.
    conf()->bind_args.tcp_out = EMBED_NULL;
    conf()->bind_args.tcp_pcb = EMBED_NULL;
    Ip4Config.bind(u.conf);
    (void)assign(STATIC, GATEWAY, EMBED_TRUE);
    run_for(20000u);
    say_arp(PEER, IDEMIP_ARP_OP_REQUEST, STATIC, STATIC);
    say_arp(PEER, IDEMIP_ARP_OP_REQUEST, STATIC, STATIC);
    TEST_ASSERT_FALSE(has(STATIC));
#endif
}

// RFC 5227 sec 2.1: "This also applies when a network interface transitions from an inactive to an active state".
void test_each_address_is_tested_again_when_the_link_comes_back(void)
{
    host_up(EMBED_FALSE, EMBED_FALSE);
    link_goes(EMBED_TRUE);
    (void)assign(STATIC, GATEWAY, EMBED_TRUE);
#if IDEMIP_IP4_ADDRESSES > 1u
    (void)assign(SECOND, 0u, EMBED_FALSE);
#endif
    run_for(20000u);
    TEST_ASSERT_EQUAL(IDEMIP_IP4_ADDRESSES > 1u, has(SECOND));
    (void)events();
    link_goes(EMBED_FALSE);
    run_for(1000u);
    TEST_ASSERT_FALSE(has(STATIC) || has(SECOND));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP4_CONFIG_EV_REMOVED, events());
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, (Ip4Config.wait(u.conf), conf()->until_ms));
    link_goes(EMBED_TRUE);
    run_for(20000u);
    TEST_ASSERT_TRUE(has(STATIC));
    TEST_ASSERT_EQUAL(IDEMIP_IP4_ADDRESSES > 1u, has(SECOND));
    TEST_ASSERT_EQUAL_UINT(2u * IDEMIP_ACD_PROBE_NUM, arp_count(0u, STATIC));
    // An interface that the table does not have is down.
    (void)events();
    Netif.clear(u.netif);
    conf()->tick_args.now_ms = g_now;
    Ip4Config.tick(u.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, conf()->status);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP4_CONFIG_EV_REMOVED, events());
}

// RFC 5227 sec 2.1.1: "the host MUST limit the rate at which it probes for new addresses on this interface to no more
// than one attempted new address per RATE_LIMIT_INTERVAL."
void test_a_person_who_tries_too_often_waits(void)
{
    host_up(EMBED_FALSE, EMBED_FALSE);
    link_goes(EMBED_TRUE);
    g_taken[0] = STATIC;
    for (unsigned i = 0u; i < IDEMIP_ACD_MAX_CONFLICTS; i++)
    {
        (void)assign(STATIC, GATEWAY, EMBED_TRUE);
        run_for(5000u);
        TEST_ASSERT_EQUAL_UINT(i + 1u, arp_count(0u, STATIC));
    }
    const embed_u32 last = arp_sent(0u, STATIC, IDEMIP_ACD_MAX_CONFLICTS - 1u)->at;
    g_taken[0] = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(STATIC, GATEWAY, EMBED_TRUE));
    run_for(20000u);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ACD_MAX_CONFLICTS, arp_count(0u, STATIC));
    run_for(60000u);
    TEST_ASSERT_TRUE(has(STATIC));
    TEST_ASSERT_TRUE(arp_sent(0u, STATIC, IDEMIP_ACD_MAX_CONFLICTS)->at - last >= IDEMIP_ACD_RATE_LIMIT_INTERVAL_MS);
}

// A probe that finds no room in the ring goes when the ring has room.
void test_a_probe_waits_for_room_in_the_ring(void)
{
    host_up(EMBED_FALSE, EMBED_FALSE);
    link_goes(EMBED_TRUE);
    g_room = 0u;
    (void)assign(STATIC, GATEWAY, EMBED_TRUE);
    run_for(10000u);
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    TEST_ASSERT_FALSE(has(STATIC));
    g_room = 1000u;
    run_for(20000u);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ACD_PROBE_NUM, arp_count(0u, STATIC));
    TEST_ASSERT_TRUE(has(STATIC));
}

// --- a lease --------------------------------------------------------------------

// RFC 2131 sec 3.1 has the whole exchange. RFC 2131 sec 4.1: "DHCP messages broadcast by a client prior to that client
// obtaining its IP address must have the source address field in the IP header set to 0."
//
// RFC 2131 sec 2.2: "the client SHOULD probe the newly received address, e.g., with ARP."
// RFC 2131 sec 3.1: "The client SHOULD perform a final check on the parameters (e.g., ARP for allocated network
// address)"
// RFC 2131 sec 4.4.1: "The client SHOULD perform a check on the suggested address to ensure that the address is not
// already in use."
// RFC 2131 sec 4.4.1: "The client SHOULD broadcast an ARP reply to announce the client's new IP address and clear any
// outdated ARP cache entries in hosts on the client's subnet."
// RFC 4039 sec 3.1: "The client SHOULD perform a final check on the parameters (e.g., ARP for allocated network
// address)"
void test_a_lease_comes_and_its_address_is_tested(void)
{
#if IDEMIP_ENABLE_UDP
    host_up(EMBED_TRUE, EMBED_FALSE);
    g_serves = EMBED_TRUE;
    link_goes(EMBED_TRUE);
    run_for(20000u);
    const Packet *const discover = dhcp_sent((embed_u8)IDEMIP_DHCP4_DISCOVER, 0u);
    const Packet *const request = dhcp_sent((embed_u8)IDEMIP_DHCP4_REQUEST, 0u);
    TEST_ASSERT_NOT_NULL(discover);
    TEST_ASSERT_NOT_NULL(request);
    const embed_u8 *const ip = discover->bytes + IDEMIP_ETH_HDR_LEN;
    const embed_u8 *const udp = ip + IDEMIP_IPV4_HDR_LEN;
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_everyone, discover->bytes, IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_HEX32(0u, from(discover));
    TEST_ASSERT_EQUAL_HEX32(BROADCAST, to(discover));
    TEST_ASSERT_EQUAL_UINT16(68u, idemip_udp_src_port(udp));
    TEST_ASSERT_TRUE(idemip_udp_cksum_valid(udp, idemip_udp_len(udp), 0u, BROADCAST));
    // RFC 3442: the size that the client takes is the MTU of the interface at least.
    TEST_ASSERT_EQUAL_UINT16(1500u,
                             (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                   .src = option(dhcp_of(discover), IDEMIP_DHCP4_OPT_MAX_MSG_SIZE),
                                                   .width = MMGR_ENDIAN_16));
    TEST_ASSERT_EQUAL_HEX32(0u, from(request));
    TEST_ASSERT_EQUAL_HEX32(LEASE, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                         .src = option(dhcp_of(request), IDEMIP_DHCP4_OPT_REQUESTED_IP),
                                                         .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ACD_PROBE_NUM, arp_count(0u, LEASE));
    TEST_ASSERT_TRUE(arp_sent(0u, LEASE, 0u)->at >= request->at);
    TEST_ASSERT_EQUAL_HEX32(LEASE, first()->addr);
    TEST_ASSERT_EQUAL_HEX32(MASK, first()->netmask);
    TEST_ASSERT_EQUAL_HEX32(GATEWAY, first()->gw);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP4_CONFIG_EV_LEASE | IDEMIP_IP4_CONFIG_EV_ADDRESS, events());
    TEST_ASSERT_EQUAL_UINT(1u, dhcp_count((embed_u8)IDEMIP_DHCP4_DISCOVER));
    wire_audit_looked(WIRE_DHCP4_HOST_NAME);
    wire_audit_looked(WIRE_802_3_LENGTH);
    wire_audit_looked(WIRE_DHCP4_OVERLOAD);
    wire_audit_looked(WIRE_DHCP4_ASKED);
#endif
}

// RFC 2131 sec 4.4.1: "If the network address appears to be in use, the client MUST send a DHCPDECLINE message to the
// server." RFC 2131 sec 3.1: "The client SHOULD wait a minimum of ten seconds before restarting the configuration
// process".
//
// RFC 1122 sec 3.3.6: "Hosts SHOULD use the Limited Broadcast address to broadcast to a connected network."
// RFC 1812 sec 4.2.3.1: "SHOULD (by default) use the limited broadcast address (255.255.255.255) when originating an IP
// broadcast destined for a connected (sub)network"
// RFC 2131 sec 3.2: "If the client detects that the IP address in the DHCPACK message is already in use, the client
// MUST send a DHCPDECLINE message to the server"
// RFC 5227 sec 1: "the client MUST send a DHCPDECLINE message to the server"
// RFC 4039 sec 3.1: "the client MUST send a DHCPDECLINE message to the server, and it restarts the configuration
// process."
void test_a_lease_of_an_address_of_another_host_is_declined(void)
{
#if IDEMIP_ENABLE_UDP
    host_up(EMBED_TRUE, EMBED_FALSE);
    g_serves = EMBED_TRUE;
    g_taken[0] = LEASE;
    link_goes(EMBED_TRUE);
    for (unsigned i = 0u; i < 200u && dhcp_count((embed_u8)IDEMIP_DHCP4_DECLINE) == 0u; i++)
    {
        run_for(100u);
    }
    // Explicit cast narrows the read to its width.
    const Packet *const decline = dhcp_sent((embed_u8)IDEMIP_DHCP4_DECLINE, 0u);
    TEST_ASSERT_NOT_NULL(decline);
    TEST_ASSERT_EQUAL_HEX32(0u, from(decline));
    TEST_ASSERT_EQUAL_HEX32(BROADCAST, to(decline));
    TEST_ASSERT_EQUAL_HEX32(LEASE, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                         .src = option(dhcp_of(decline), IDEMIP_DHCP4_OPT_REQUESTED_IP),
                                                         .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_HEX32(SERVER_IP,
                            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                  .src = option(dhcp_of(decline), IDEMIP_DHCP4_OPT_SERVER_ID),
                                                  .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP4_CONFIG_EV_LEASE | IDEMIP_IP4_CONFIG_EV_CONFLICT, events());
    TEST_ASSERT_EQUAL_HEX32(LEASE, conf()->conflict);
    TEST_ASSERT_FALSE(has(LEASE));
    g_offer = OTHER_LEASE;
    run_for(40000u);
    TEST_ASSERT_EQUAL_HEX32(OTHER_LEASE, first()->addr);
    TEST_ASSERT_TRUE(dhcp_sent((embed_u8)IDEMIP_DHCP4_DISCOVER, 1u)->at - decline->at >= 10000u);
#endif
}

// RFC 2131 sec 4.4.5: "T1 is the time at which the client enters the RENEWING state and attempts to contact the server
// that originally issued the client's network address."
void test_a_lease_is_renewed_and_its_new_values_are_in_use(void)
{
#if IDEMIP_ENABLE_UDP
    g_lease_s = 1000u;
    lease_up();
    g_router = GATEWAY + 3u;
    const embed_u32 start = dhcp_sent((embed_u8)IDEMIP_DHCP4_REQUEST, 0u)->at;
    run_for(start + 468000u - g_now);
    TEST_ASSERT_NULL_MESSAGE(dhcp_sent((embed_u8)IDEMIP_DHCP4_REQUEST, 1u),
                             "T1 is one half of the lease, less 1/32 of it at most");
    run_for(64000u);
    const Packet *const sent = dhcp_sent((embed_u8)IDEMIP_DHCP4_REQUEST, 1u);
    TEST_ASSERT_NOT_NULL(sent);
    TEST_ASSERT_EQUAL_HEX32(LEASE, from(sent));
    TEST_ASSERT_EQUAL_HEX32(SERVER_IP, to(sent));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_mac[SERVER], sent->bytes, IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_HEX32(LEASE, first()->addr);
    TEST_ASSERT_EQUAL_HEX32(GATEWAY + 3u, first()->gw);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP4_CONFIG_EV_LEASE, events());
    g_mask = 0xFFFFFE00u;
    run_for(540000u);
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFE00u, first()->netmask);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(IDEMIP_ACD_PROBE_NUM, arp_count(0u, LEASE), "the address has no new test");
    (void)events();
    // 192.0.2.51 is the broadcast address of 192.0.2.48/30, so the interface cannot have it (RFC 1122 sec 3.2.1.3).
    g_mask = 0xFFFFFFFCu;
    run_for(540000u);
    TEST_ASSERT_FALSE(has(LEASE));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP4_CONFIG_EV_LEASE | IDEMIP_IP4_CONFIG_EV_FAILED | IDEMIP_IP4_CONFIG_EV_REMOVED,
                           events());
    // A client that has no use of its address cannot ask its server alone, and it asks each one (RFC 2131 sec 4.4.5).
    g_mask = MASK;
    const unsigned asked = dhcp_count((embed_u8)IDEMIP_DHCP4_REQUEST);
    g_loud = EMBED_TRUE;
    run_for(920000u);
    TEST_ASSERT_TRUE(has(LEASE));
    TEST_ASSERT_EQUAL_UINT_MESSAGE(1u, dhcp_count((embed_u8)IDEMIP_DHCP4_DISCOVER), "it is the same lease");
    TEST_ASSERT_EQUAL_HEX32(0u, from(dhcp_sent((embed_u8)IDEMIP_DHCP4_REQUEST, asked)));
    TEST_ASSERT_EQUAL_HEX32(BROADCAST, to(dhcp_sent((embed_u8)IDEMIP_DHCP4_REQUEST, asked)));
#endif
}

// RFC 2131 sec 4.4.5: "If the lease expires before the client receives a DHCPACK, the client moves to INIT state, MUST
// immediately stop any other network processing and requests network initialization parameters as if the client were
// uninitialized."
//
// RFC 2131 sec 4.4.5: "If the client then receives a DHCPACK allocating that client its previous network address, the
// client SHOULD continue network processing."
void test_the_end_of_a_lease_takes_its_address(void)
{
#if IDEMIP_ENABLE_UDP
    lease_up();
    g_serves = EMBED_FALSE;
    run_for(970000u);
    TEST_ASSERT_TRUE(has(LEASE));
    TEST_ASSERT_TRUE(dhcp_count((embed_u8)IDEMIP_DHCP4_REQUEST) >= 3u);
    run_for(40000u);
    TEST_ASSERT_FALSE(has(LEASE));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP4_CONFIG_EV_REMOVED, events());
    TEST_ASSERT_TRUE(dhcp_count((embed_u8)IDEMIP_DHCP4_DISCOVER) >= 2u);
    g_serves = EMBED_TRUE;
    run_for(100000u);
    TEST_ASSERT_TRUE(has(LEASE));
#endif
}

// RFC 2131 sec 4.4.5: "If the client receives a DHCPNAK message, it cannot reuse its remembered network address." The
// address of the lease goes at once.
//
// RFC 2131 sec 4.4.5: "If the client is given a new network address, it MUST NOT continue using the previous network
// address and SHOULD notify the local users of the problem."
void test_a_refused_renewal_takes_the_address(void)
{
#if IDEMIP_ENABLE_UDP
    lease_up();
    g_refuses = EMBED_TRUE;
    run_for(540000u);
    TEST_ASSERT_FALSE(has(LEASE));
    TEST_ASSERT_TRUE((events() & IDEMIP_IP4_CONFIG_EV_REMOVED) != 0u);
    g_refuses = EMBED_FALSE;
    g_offer = OTHER_LEASE;
    run_for(100000u);
    TEST_ASSERT_TRUE(has(OTHER_LEASE));
#endif
}

// RFC 2131 sec 4.4.2: "The client begins in INIT-REBOOT state and sends a DHCPREQUEST message. The client MUST insert
// its known network address as a 'requested IP address' option."
//
// RFC 2131 sec 3.7: "A client SHOULD use DHCP to reacquire or verify its IP address and network parameters whenever the
// local network parameters may have changed"
void test_a_link_that_comes_back_asks_for_the_same_address(void)
{
#if IDEMIP_ENABLE_UDP
    host_up(EMBED_TRUE, EMBED_FALSE);
    link_goes(EMBED_TRUE);
    run_for(1000u);
    link_goes(EMBED_FALSE);
    run_for(1000u);
    g_serves = EMBED_TRUE;
    link_goes(EMBED_TRUE);
    run_for(20000u);
    TEST_ASSERT_TRUE_MESSAGE(has(LEASE), "a link that goes before the lease comes has no address to ask for");
    link_goes(EMBED_FALSE);
    run_for(1000u);
    TEST_ASSERT_FALSE(has(LEASE));
    link_goes(EMBED_TRUE);
    run_for(20000u);
    TEST_ASSERT_TRUE(has(LEASE));
    TEST_ASSERT_EQUAL_UINT(1u, dhcp_count((embed_u8)IDEMIP_DHCP4_DISCOVER));
    const Packet *const request = dhcp_sent((embed_u8)IDEMIP_DHCP4_REQUEST, 1u);
    TEST_ASSERT_NOT_NULL(request);
    TEST_ASSERT_EQUAL_HEX32(LEASE, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                         .src = option(dhcp_of(request), IDEMIP_DHCP4_OPT_REQUESTED_IP),
                                                         .width = MMGR_ENDIAN_32));
    TEST_ASSERT_NULL(option(dhcp_of(request), IDEMIP_DHCP4_OPT_SERVER_ID));
    TEST_ASSERT_EQUAL_UINT(2u * IDEMIP_ACD_PROBE_NUM, arp_count(0u, LEASE));
#endif
}

// RFC 8925 sec 3.2: "If the client is in the INIT-REBOOT state, it SHOULD stop the DHCPv4 configuration process or
// disable the IPv4 stack completely for V6ONLY_WAIT seconds or until the network attachment event, whichever happens
// first."
void test_a_link_for_ipv6_alone_gives_no_lease(void)
{
#if IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_DHCP4_V6ONLY
    host_up(EMBED_TRUE, EMBED_FALSE);
    g_dhcp_cfg.v6only = EMBED_TRUE;
    Dhcp4.bind(u.dhcp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(u.dhcp)->status);
    g_serves = EMBED_TRUE;
    link_goes(EMBED_TRUE);
    run_for(20000u);
    TEST_ASSERT_TRUE(has(LEASE));
    link_goes(EMBED_FALSE);
    run_for(1000u);
    (void)events();
    g_v6only = 1800u;
    link_goes(EMBED_TRUE);
    run_for(1799000u);
    TEST_ASSERT_FALSE(has(LEASE));
    TEST_ASSERT_EQUAL_HEX8(0u, events());
    TEST_ASSERT_EQUAL_UINT(2u, dhcp_count((embed_u8)IDEMIP_DHCP4_REQUEST));
    TEST_ASSERT_EQUAL_UINT(1u, dhcp_count((embed_u8)IDEMIP_DHCP4_DISCOVER));
    g_v6only = 0u;
    run_for(30000u);
    TEST_ASSERT_TRUE(has(LEASE));
#endif
}

// RFC 7844 sec 3.3: an anonymous client starts with a DHCPDISCOVER, because an old address shows the last place.
//
// RFC 7844 sec 3.2: "DHCP clients SHOULD ensure that the field is cleared when they know that the network attachment
// has changed,"
// RFC 7844 sec 3.2: "MUST NOT include in the message a Client IP address that has been obtained with a different
// link-layer address."
// RFC 7844 sec 3.3: "SHOULD perform a complete four-way handshake, starting with a DHCPDISCOVER, to obtain a new
// address lease."
void test_an_anonymous_client_does_not_ask_for_the_same_address(void)
{
#if IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_DHCP_ANONYMITY
    host_up(EMBED_TRUE, EMBED_FALSE);
    g_dhcp_cfg.anonymous = EMBED_TRUE;
    Dhcp4.bind(u.dhcp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(u.dhcp)->status);
    g_serves = EMBED_TRUE;
    link_goes(EMBED_TRUE);
    run_for(20000u);
    TEST_ASSERT_TRUE(has(LEASE));
    link_goes(EMBED_FALSE);
    run_for(1000u);
    link_goes(EMBED_TRUE);
    run_for(20000u);
    TEST_ASSERT_TRUE(has(LEASE));
    TEST_ASSERT_EQUAL_UINT(2u, dhcp_count((embed_u8)IDEMIP_DHCP4_DISCOVER));
#endif
}

// RFC 3442: "DHCP clients that support this option MUST install the routes specified in the option, except as specified
// in the Local Subnet Routes section." They go with the lease that has them.
void test_the_routes_of_a_lease_are_in_the_table(void)
{
#if IDEMIP_ENABLE_UDP
    // The default route, 198.51.100.0/24 through 192.0.2.7, and 203.0.113.0/24 on the link.
    static const embed_u8 both[] = {0u, 192u, 0u,  2u,   1u, 24u,  198u, 51u, 100u, 192u, 0u,
                                    2u, 7u,   24u, 203u, 0u, 113u, 0u,   0u,  0u,   0u};
    static const embed_u8 one[] = {0u, 192u, 0u, 2u, 1u};
    Ip4RouteIo *const table = IDEMIP_IP4_ROUTE_IO(u.route);
    g_routes = both;
    g_routes_len = EMBED_SIZEOF(both);
    lease_up();
    table->lookup_args = (Ip4RouteLookupArgs){.dst = SECOND};
    Ip4Route.lookup(u.route);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table->status);
    TEST_ASSERT_EQUAL_HEX32(NET + 7u, table->path.next_hop);
    TEST_ASSERT_EQUAL_UINT8(0u, table->add_args.netif);
    table->lookup_args = (Ip4RouteLookupArgs){.dst = THIRD};
    Ip4Route.lookup(u.route);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table->status);
    TEST_ASSERT_EQUAL_HEX32(THIRD, table->path.next_hop);
    TEST_ASSERT_EQUAL_HEX32(GATEWAY, first()->gw);
    // The next DHCPACK has the default route alone.
    g_routes = one;
    g_routes_len = EMBED_SIZEOF(one);
    run_for(540000u);
    table->lookup_args = (Ip4RouteLookupArgs){.dst = SECOND};
    Ip4Route.lookup(u.route);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, table->status);
    TEST_ASSERT_EQUAL_HEX32(GATEWAY, first()->gw);
    // The routes of an address leave with it.
    g_routes = both;
    g_routes_len = EMBED_SIZEOF(both);
    run_for(540000u);
    table->lookup_args = (Ip4RouteLookupArgs){.dst = SECOND};
    Ip4Route.lookup(u.route);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table->status);
    link_goes(EMBED_FALSE);
    run_for(1000u);
    table->lookup_args = (Ip4RouteLookupArgs){.dst = SECOND};
    Ip4Route.lookup(u.route);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, table->status);
#endif
}

// A caller with no routing table has the gateway of the interface alone.
void test_a_lease_with_no_routing_table(void)
{
#if IDEMIP_ENABLE_UDP
    static const embed_u8 both[] = {0u, 192u, 0u, 2u, 1u, 24u, 198u, 51u, 100u, 192u, 0u, 2u, 7u};
    host_up(EMBED_TRUE, EMBED_FALSE);
    conf()->bind_args.ip4_route = EMBED_NULL;
    Ip4Config.bind(u.conf);
    g_routes = both;
    g_routes_len = EMBED_SIZEOF(both);
    g_serves = EMBED_TRUE;
    link_goes(EMBED_TRUE);
    run_for(20000u);
    TEST_ASSERT_TRUE(has(LEASE));
    TEST_ASSERT_EQUAL_HEX32(GATEWAY, first()->gw);
#endif
}

// RFC 791 sec 3.2 has the network number of each class, for a server that gives no mask.
void test_a_lease_with_no_mask_has_the_mask_of_its_class(void)
{
#if IDEMIP_ENABLE_UDP
    // A mask with a gap is no mask that a host installs (RFC 1122 sec 3.2.2.9).
    static const embed_u32 row[4][3] = {{0x0A010203u, 0xFF000000u, 0u},
                                        {0xAC100203u, 0xFFFF0000u, 0u},
                                        {LEASE, 0xFFFFFF00u, 0u},
                                        {LEASE, 0xFFFFFF00u, 0xFF00FF00u}};
    for (unsigned i = 0u; i < 4u; i++)
    {
        g_mask = row[i][2];
        g_offer = row[i][0];
        g_logged = 0u;
        lease_up();
        TEST_ASSERT_EQUAL_HEX32(row[i][1], first()->netmask);
    }
#endif
}

// RFC 2131 sec 4.4.6: "If the client no longer requires use of its assigned network address (e.g., the client is
// gracefully shut down), the client sends a DHCPRELEASE message to the server."
void test_a_release_gives_the_lease_back(void)
{
#if IDEMIP_ENABLE_UDP
    lease_up();
    // The renewal has the hardware address of the server.
    run_for(540000u);
    (void)events();
    conf()->tick_args = (Ip4ConfigTickArgs){.now_ms = g_now, .rand = draw()};
    Ip4Config.release(u.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, conf()->status);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP4_CONFIG_EV_REMOVED, events());
    TEST_ASSERT_FALSE(has(LEASE));
    run_for(100000u);
    const Packet *const release = dhcp_sent((embed_u8)IDEMIP_DHCP4_RELEASE, 0u);
    TEST_ASSERT_NOT_NULL(release);
    TEST_ASSERT_EQUAL_HEX32(LEASE, from(release));
    TEST_ASSERT_EQUAL_HEX32(SERVER_IP, to(release));
    TEST_ASSERT_EQUAL_UINT_MESSAGE(1u, dhcp_count((embed_u8)IDEMIP_DHCP4_DISCOVER), "the client is off");
    // A message to a client that is off goes nowhere, and a second release has no lease.
    server_says((embed_u8)IDEMIP_DHCP4_ACK, 0u, LEASE, BROADCAST);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NO_PCB, IDEMIP_DISPATCH_IO(u.dispatch)->drop);
    Ip4Config.release(u.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, conf()->status);
    TEST_ASSERT_EQUAL_UINT(1u, dhcp_count((embed_u8)IDEMIP_DHCP4_RELEASE));
    Ip4Config.request(u.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, conf()->status);
    run_for(20000u);
    TEST_ASSERT_TRUE(has(LEASE));
#endif
}

#if IDEMIP_ENABLE_UDP
// What becomes of one datagram to LEASE, which has @p len octets behind its IP header.
static IdemIpDispatchDrop foreign(embed_u8 proto, embed_u16 port, embed_u16 len, embed_bool more)
{
    embed_u8 frame[IDEMIP_ETH_FRAME_MIN] = {0u};
    embed_u8 *const ip = frame + IDEMIP_ETH_HDR_LEN;
    idemip_eth_build(frame, g_mac[HOST], g_mac[SERVER], (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    const IdemIpIp4Fields fields = {.total_len = (embed_u16)(IDEMIP_IPV4_HDR_LEN + len),
                                    .flags_frag = more ? IDEMIP_IP4_FLAG_MF : 0u,
                                    .ttl = 64u,
                                    .proto = proto,
                                    .src = SERVER_IP,
                                    .dst = LEASE};
    idemip_ip4_build(ip, &fields);
    idemip_udp_build(ip + IDEMIP_IPV4_HDR_LEN, 67u, port, 8u);
    take_frame(frame, EMBED_SIZEOF(frame));
    return IDEMIP_DISPATCH_IO(u.dispatch)->drop;
}
#endif

// The server sends each answer to the address in 'yiaddr', which the host does not have yet. The host takes nothing
// else that is for that address: RFC 1122 sec 3.2.1.3 has it discard what is for another host.
//
// RFC 2131 sec 2: "The TCP/IP software SHOULD accept and forward to the IP layer any IP packets delivered to the
// client's hardware address before the IP address is configured;"
void test_an_offer_by_unicast_comes_to_a_host_with_no_address(void)
{
#if IDEMIP_ENABLE_UDP
    host_up(EMBED_TRUE, EMBED_FALSE);
    link_goes(EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_ADDRESS, foreign(IDEMIP_IP4_PROTO_UDP, 68u, 8u, EMBED_FALSE));
    run_for(12000u);
    TEST_ASSERT_TRUE(dhcp_count((embed_u8)IDEMIP_DHCP4_DISCOVER) != 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NO_PCB, foreign(IDEMIP_IP4_PROTO_UDP, 68u, 8u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_ADDRESS, foreign(IDEMIP_IP4_PROTO_TCP, 68u, 8u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_ADDRESS, foreign(IDEMIP_IP4_PROTO_UDP, 67u, 8u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_ADDRESS, foreign(IDEMIP_IP4_PROTO_UDP, 68u, 7u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_ADDRESS, foreign(IDEMIP_IP4_PROTO_UDP, 68u, 8u, EMBED_TRUE));
    g_serves = EMBED_TRUE;
    g_direct = EMBED_TRUE;
    run_for(60000u);
    TEST_ASSERT_TRUE(has(LEASE));
    TEST_ASSERT_EQUAL_UINT(1u, dhcp_count((embed_u8)IDEMIP_DHCP4_REQUEST));
    // The answer in REBOOTING is one more, and a host with its address takes nothing for the address of another.
    link_goes(EMBED_FALSE);
    run_for(1000u);
    link_goes(EMBED_TRUE);
    run_for(20000u);
    TEST_ASSERT_TRUE(has(LEASE));
    TEST_ASSERT_EQUAL_UINT(2u, dhcp_count((embed_u8)IDEMIP_DHCP4_REQUEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(STATIC, GATEWAY, EMBED_TRUE));
    run_for(20000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_ADDRESS, foreign(IDEMIP_IP4_PROTO_UDP, 68u, 8u, EMBED_FALSE));
#endif
}

// RFC 2131 sec 3.4: "If a client has obtained a network address through some other means (e.g., manual configuration),
// it may use a DHCPINFORM request message to obtain other local configuration parameters." It asks for each start of
// the link, because the values can be others then (sec 3.7).
//
// RFC 2131 sec 3.7: "A client SHOULD use DHCP to reacquire or verify its IP address and network parameters whenever the
// local network parameters may have changed"
// RFC 2131 sec 4.1: "A DHCP client MUST choose 'xid's in such a way as to minimize the chance of using an 'xid'
// identical to one used by another client."
void test_a_static_address_gets_the_other_values_of_its_network(void)
{
#if IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_DHCP4_INFORM
    // The default route, and 198.51.100.0/24 through 192.0.2.7.
    // Explicit cast narrows the read to its width.
    static const embed_u8 routes[] = {0u, 192u, 0u, 2u, 1u, 24u, 198u, 51u, 100u, 192u, 0u, 2u, 7u};
    Ip4RouteIo *const table = IDEMIP_IP4_ROUTE_IO(u.route);
    g_routes = routes;
    g_routes_len = EMBED_SIZEOF(routes);
    host_up(EMBED_TRUE, EMBED_FALSE);
    g_serves = EMBED_TRUE;
    link_goes(EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(STATIC, GATEWAY + 3u, EMBED_TRUE));
    run_for(20000u);
    TEST_ASSERT_TRUE(has(STATIC));
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, dhcp_count((embed_u8)IDEMIP_DHCP4_INFORM), "a host asks where its user says so");
    (void)events();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, inform());
    run_for(1000u);
    const Packet *const sent = dhcp_sent((embed_u8)IDEMIP_DHCP4_INFORM, 0u);
    TEST_ASSERT_NOT_NULL(sent);
    TEST_ASSERT_EQUAL_HEX32(STATIC, from(sent));
    TEST_ASSERT_EQUAL_HEX32(BROADCAST, to(sent));
    TEST_ASSERT_EQUAL_HEX32(STATIC, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                          .src = dhcp_of(sent) + IDEMIP_DHCP4_MSG_OFF_CIADDR,
                                                          .width = MMGR_ENDIAN_32));
    TEST_ASSERT_NULL(option(dhcp_of(sent), IDEMIP_DHCP4_OPT_LEASE_TIME));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP4_CONFIG_EV_LEASE, events());
    // Explicit cast narrows the read to its width.
    table->lookup_args = (Ip4RouteLookupArgs){.dst = SECOND};
    Ip4Route.lookup(u.route);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table->status);
    TEST_ASSERT_EQUAL_HEX32(NET + 7u, table->path.next_hop);
    // What the user gave stays: the address, its mask and its router.
    TEST_ASSERT_EQUAL_HEX32(STATIC, first()->addr);
    TEST_ASSERT_EQUAL_HEX32(MASK, first()->netmask);
    TEST_ASSERT_EQUAL_HEX32(GATEWAY + 3u, first()->gw);
    run_for(1000000u);
    TEST_ASSERT_EQUAL_UINT(1u, dhcp_count((embed_u8)IDEMIP_DHCP4_INFORM));
    TEST_ASSERT_EQUAL_UINT(0u, dhcp_count((embed_u8)IDEMIP_DHCP4_DISCOVER));
    TEST_ASSERT_EQUAL_HEX8(0u, events());
    // The values go with the link, and those of the next network come.
    // Explicit cast narrows the read to its width.
    const embed_u32 before = (embed_u32)EMBED_CALL(
        magna_extremitas.rd, EndianCfg, .src = dhcp_of(sent) + IDEMIP_DHCP4_MSG_OFF_XID, .width = MMGR_ENDIAN_32);
    link_goes(EMBED_FALSE);
    run_for(1000u);
    g_serves = EMBED_FALSE;
    link_goes(EMBED_TRUE);
    run_for(9000u);
    TEST_ASSERT_TRUE(has(STATIC));
    Ip4Route.lookup(u.route);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, table->status);
    g_serves = EMBED_TRUE;
    run_for(20000u);
    const Packet *const again = dhcp_sent((embed_u8)IDEMIP_DHCP4_INFORM, 1u);
    TEST_ASSERT_NOT_NULL(again);
    TEST_ASSERT_TRUE(before != (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                     .src = dhcp_of(again) + IDEMIP_DHCP4_MSG_OFF_XID,
                                                     .width = MMGR_ENDIAN_32));
    Ip4Route.lookup(u.route);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table->status);
    // With no static address, the client asks for a lease.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, take_out(STATIC));
    run_for(20000u);
    TEST_ASSERT_TRUE(has(LEASE));
#endif
}

#if IDEMIP_ENABLE_UDP && IDEMIP_RUNS_SIXRD_IF
static embed_u8 *g_tunnel;
// 2001:db8::/32 for the addresses of 192.0.2.0/24, with 192.0.2.1 as the relay.
static const embed_u8 g_option_212[22] = {24u, 32u, 0x20u, 0x01u, 0x0Du, 0xB8u, [18] = 192u, 0u, 2u, 1u};

static SixrdIfIo *tunnel(void)
{
    return IDEMIP_SIXRD_IF_IO(g_tunnel);
}

// The host is a 6rd router at its link.
static void tunnel_host(void)
{
    static embed_u8 *caches;
    host_up(EMBED_TRUE, EMBED_FALSE);
    idemip_test_borrow(&g_tunnel, IDEMIP_SIXRD_IF_BORROW, idemip_owner_sixrd_if);
    idemip_test_borrow(&caches, IDEMIP_ND6_BORROW, idemip_owner_nd6);
    Nd6.clear(caches);
    SixrdIf.clear(g_tunnel);
    tunnel()->bind_args = (SixrdIfBindArgs){.netif = u.netif, .nd6 = caches, .index = 1u, .link = 0u};
    SixrdIf.bind(g_tunnel);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tunnel()->status);
    g_dhcp_cfg.sixrd = EMBED_TRUE;
    conf()->bind_args.sixrd = g_tunnel;
    Ip4Config.bind(u.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, conf()->status);
    g_serves = EMBED_TRUE;
    g_domain = g_option_212;
}
#endif

// RFC 5969 sec 7.1.1: "By default, receipt of a valid 6rd DHCP option by a 6rd-capable CE results in configuration of
// the 6rd virtual interface and associated delegated prefix for use on the CE's LAN side." The tunnel has its address
// when the interface has it, and it ends with the lease.
//
// RFC 5969 sec 4: "The prefix lifetimes advertised in Router Advertisements or used by DHCP on the CE LAN side MUST be
// equal to or shorter than the IPv4 address lease time."
// RFC 7084 sec 4.4.1: "The IPv6 CE router MUST support 6rd configuration via the 6rd DHCPv4 Option 212."
// RFC 5969 sec 7.1: "A CE that allows IPv4 configuration by DHCP SHOULD implement this option."
void test_a_lease_with_a_6rd_domain_brings_the_tunnel_up(void)
{
#if IDEMIP_ENABLE_UDP && IDEMIP_RUNS_SIXRD_IF
    static const embed_u8 prefix[16] = {0x20u, 0x01u, 0x0Du, 0xB8u, 51u};
    tunnel_host();
    link_goes(EMBED_TRUE);
    while (!has(LEASE))
    {
        TEST_ASSERT_EQUAL_HEX32_MESSAGE(0u, tunnel()->site, "the address is in its test");
        run_for(10u);
    }
    TEST_ASSERT_EQUAL_HEX32(LEASE, tunnel()->site);
    TEST_ASSERT_EQUAL_UINT8(40u, tunnel()->prefix_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(prefix, tunnel()->prefix, 16u);
    TEST_ASSERT_EQUAL_HEX32(GATEWAY, tunnel()->up_args.domain.relay);
    TEST_ASSERT_UINT32_WITHIN_MESSAGE(10u, g_now, tunnel()->up_args.now_ms, "the prefix has the clock of the call");
    TEST_ASSERT_LESS_THAN_UINT32_MESSAGE(1000u, tunnel()->up_args.lease_s, "the test took a part of the lease");
    TEST_ASSERT_GREATER_THAN_UINT32(980u, tunnel()->up_args.lease_s);
    // A renewal has the whole lease again. The next one has no option, so the service is gone.
    tunnel()->up_args.lease_s = 0u;
    run_for(540000u);
    TEST_ASSERT_EQUAL_UINT32(1000u, tunnel()->up_args.lease_s);
    TEST_ASSERT_EQUAL_HEX32(LEASE, tunnel()->site);
    g_domain = EMBED_NULL;
    run_for(540000u);
    TEST_ASSERT_TRUE(has(LEASE));
    TEST_ASSERT_EQUAL_HEX32(0u, tunnel()->site);
    // It comes back with the option, and it goes with the link.
    g_domain = g_option_212;
    g_lease_s = 0xFFFFFFFFu;
    run_for(540000u);
    TEST_ASSERT_EQUAL_HEX32(LEASE, tunnel()->site);
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFFu, tunnel()->up_args.lease_s);
    link_goes(EMBED_FALSE);
    run_for(1000u);
    TEST_ASSERT_EQUAL_HEX32(0u, tunnel()->site);
#else
    TEST_IGNORE_MESSAGE("the build has no 6rd tunnel");
#endif
}

// A node that sleeps past the end of its lease wakes with the last step of the test of the address due. The lease has
// no second left, so the tunnel does not come up for it.
void test_a_lease_that_is_over_brings_no_tunnel_up(void)
{
#if IDEMIP_ENABLE_UDP && IDEMIP_RUNS_SIXRD_IF
    tunnel_host();
    link_goes(EMBED_TRUE);
    while (arp_count(0u, LEASE) < IDEMIP_ACD_PROBE_NUM)
    {
        run_for(10u);
    }
    g_now += 2000000u;
    tunnel()->up_args.site = 0u;
    for (unsigned i = 0u; i < 20u; i++)
    {
        conf()->tick_args = (Ip4ConfigTickArgs){.now_ms = g_now, .rand = 3u};
        Ip4Config.tick(u.conf);
    }
    TEST_ASSERT_EQUAL_HEX32(0u, tunnel()->up_args.site);
    TEST_ASSERT_EQUAL_HEX32(0u, tunnel()->site);
    TEST_ASSERT_EQUAL_UINT32(g_now, tunnel()->down_args.now_ms);
#else
    TEST_IGNORE_MESSAGE("the build has no 6rd tunnel");
#endif
}

// RFC 7084 sec 4.4.1: "If the CE router has obtained an IPv4 network address through some other means such as PPP, it
// SHOULD use the DHCPINFORM request message [RFC2131] to request the 6rd DHCPv4 Option." No lease is known then, so the
// tunnel gets none.
void test_an_inform_brings_the_tunnel_up_too(void)
{
#if IDEMIP_ENABLE_UDP && IDEMIP_RUNS_SIXRD_IF && IDEMIP_ENABLE_DHCP4_INFORM
    tunnel_host();
    link_goes(EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(STATIC, GATEWAY, EMBED_TRUE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, inform());
    tunnel()->up_args.lease_s = 7u;
    run_for(20000u);
    TEST_ASSERT_EQUAL_UINT(1u, dhcp_count((embed_u8)IDEMIP_DHCP4_INFORM));
    TEST_ASSERT_EQUAL_HEX32(STATIC, tunnel()->site);
    TEST_ASSERT_EQUAL_UINT32(0u, tunnel()->up_args.lease_s);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, take_out(STATIC));
    TEST_ASSERT_EQUAL_HEX32(0u, tunnel()->site);
#else
    TEST_IGNORE_MESSAGE("the build has no 6rd tunnel or no DHCPINFORM");
#endif
}

// RFC 2131 sec 4.4.3: "If the client does not receive a DHCPACK within a reasonable period of time (60 seconds or 4
// tries if using timeout suggested in section 4.1), then it SHOULD display a message informing the user of the problem,
// and then SHOULD begin network processing using suitable defaults as per Appendix A."
//
// RFC 2131 sec 4.4.3: "then it SHOULD display a message informing the user of the problem, and then SHOULD begin
// network processing using suitable defaults as per Appendix A."
void test_an_inform_with_no_answer_is_reported(void)
{
#if IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_DHCP4_INFORM
    host_up(EMBED_TRUE, EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(STATIC, GATEWAY, EMBED_TRUE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, inform());
    link_goes(EMBED_TRUE);
    run_for(25000u);
    TEST_ASSERT_TRUE(has(STATIC));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP4_CONFIG_EV_ADDRESS, events());
    run_for(200000u);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_DHCP4_INFORM_TRIES, dhcp_count((embed_u8)IDEMIP_DHCP4_INFORM));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP4_CONFIG_EV_NO_ANSWER, events());
    TEST_ASSERT_TRUE(has(STATIC));
    // The user can ask again, and a release ends the questions.
    g_serves = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, inform());
    run_for(1000u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP4_CONFIG_EV_LEASE, events());
    conf()->tick_args = (Ip4ConfigTickArgs){.now_ms = g_now, .rand = draw()};
    Ip4Config.release(u.conf);
    const unsigned asked = dhcp_count((embed_u8)IDEMIP_DHCP4_INFORM);
    link_goes(EMBED_FALSE);
    run_for(1000u);
    link_goes(EMBED_TRUE);
    run_for(20000u);
    TEST_ASSERT_TRUE(has(STATIC));
    TEST_ASSERT_EQUAL_UINT(asked, dhcp_count((embed_u8)IDEMIP_DHCP4_INFORM));
#endif
}

#if IDEMIP_ENABLE_UDP
// A server that offers an address, and says no more.
static void falls_silent(const Packet *p)
{
    const embed_u8 *const msg = dhcp_of(p);
    if (msg != EMBED_NULL && option(msg, IDEMIP_DHCP4_OPT_MSG_TYPE)[0] == (embed_u8)IDEMIP_DHCP4_REQUEST)
    {
        g_serves = EMBED_FALSE;
    }
}
#endif

// RFC 2131 sec 3.1: "If the client receives neither a DHCPACK or a DHCPNAK message after employing the retransmission
// algorithm, the client reverts to INIT state and restarts the initialization process. The client SHOULD notify the
// user that the initialization process has failed and is restarting."
//
// RFC 2131 sec 3.1: "The client SHOULD notify the user that the initialization process has failed and is restarting."
void test_a_request_with_no_answer_is_reported(void)
{
#if IDEMIP_ENABLE_UDP
    host_up(EMBED_TRUE, EMBED_FALSE);
    g_serves = EMBED_TRUE;
    g_station = falls_silent;
    link_goes(EMBED_TRUE);
    run_for(20000u);
    TEST_ASSERT_EQUAL_UINT(1u, dhcp_count((embed_u8)IDEMIP_DHCP4_DISCOVER));
    TEST_ASSERT_EQUAL_HEX8(0u, events());
    run_for(200000u);
    TEST_ASSERT_TRUE(dhcp_count((embed_u8)IDEMIP_DHCP4_DISCOVER) > 1u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP4_CONFIG_EV_NO_ANSWER, events());
    g_station = EMBED_NULL;
    g_serves = EMBED_TRUE;
    run_for(100000u);
    TEST_ASSERT_TRUE(has(LEASE));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP4_CONFIG_EV_LEASE | IDEMIP_IP4_CONFIG_EV_ADDRESS, events());
#endif
}

// RFC 2131 sec 3.2 has the client ask for its last address first. A link that comes back to no server gives an event
// too.
void test_a_reboot_with_no_answer_is_reported(void)
{
#if IDEMIP_ENABLE_UDP
    lease_up();
    g_serves = EMBED_FALSE;
    link_goes(EMBED_FALSE);
    run_for(1000u);
    link_goes(EMBED_TRUE);
    (void)events();
    embed_u8 seen = 0u;
    unsigned turns = 0u;
    while (turns < 200u && (seen & IDEMIP_IP4_CONFIG_EV_NO_ANSWER) == 0u)
    {
        turns++;
        run_for(1000u);
        seen |= events();
    }
    TEST_ASSERT_NOT_EQUAL_UINT8(0u, seen & IDEMIP_IP4_CONFIG_EV_NO_ANSWER);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(1u, dhcp_count((embed_u8)IDEMIP_DHCP4_DISCOVER),
                                   "the client did not ask for its address");
#endif
}

// A static first address has the place of the lease, so the client stops while the address is there.
void test_a_static_first_address_stops_the_client(void)
{
#if IDEMIP_ENABLE_UDP
    lease_up();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(STATIC, GATEWAY, EMBED_TRUE));
    TEST_ASSERT_FALSE(has(LEASE));
    run_for(1000000u);
    TEST_ASSERT_TRUE(has(STATIC));
    TEST_ASSERT_EQUAL_UINT(1u, dhcp_count((embed_u8)IDEMIP_DHCP4_REQUEST));
    conf()->tick_args = (Ip4ConfigTickArgs){.now_ms = g_now, .rand = draw()};
    Ip4Config.release(u.conf);
    TEST_ASSERT_TRUE_MESSAGE(has(STATIC), "a release is about a lease alone");
    Ip4Config.request(u.conf);
    // A link that comes back has the static address again, and no DHCP.
    link_goes(EMBED_FALSE);
    run_for(1000u);
    link_goes(EMBED_TRUE);
    run_for(20000u);
    TEST_ASSERT_TRUE(has(STATIC));
    TEST_ASSERT_EQUAL_UINT(1u, dhcp_count((embed_u8)IDEMIP_DHCP4_REQUEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, take_out(STATIC));
    run_for(20000u);
    TEST_ASSERT_TRUE(has(LEASE));
#endif
}

// RFC 5227 sec 2.4 has the end of the use. A client that renews its lease cannot decline it, so it starts again.
void test_a_conflict_in_a_renewal_starts_the_client_again(void)
{
#if IDEMIP_ENABLE_UDP
    lease_up();
    g_serves = EMBED_FALSE;
    run_for(600000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_RENEWING, IDEMIP_DHCP4_IO(u.dhcp)->state);
    say_arp(PEER, IDEMIP_ARP_OP_REQUEST, LEASE, LEASE);
    TEST_ASSERT_TRUE(has(LEASE));
    say_arp(PEER, IDEMIP_ARP_OP_REQUEST, LEASE, LEASE);
    TEST_ASSERT_FALSE(has(LEASE));
    TEST_ASSERT_EQUAL_UINT(0u, dhcp_count((embed_u8)IDEMIP_DHCP4_DECLINE));
    g_serves = EMBED_TRUE;
    g_offer = OTHER_LEASE;
    run_for(20000u);
    TEST_ASSERT_TRUE(has(OTHER_LEASE));
#endif
}

// A DHCP message that finds no room in the send path goes when there is room, and no newer one takes its place.
void test_a_dhcp_message_waits_for_room(void)
{
#if IDEMIP_ENABLE_UDP
    host_up(EMBED_TRUE, EMBED_FALSE);
    g_serves = EMBED_TRUE;
    g_room = 0u;
    link_goes(EMBED_TRUE);
    run_for(200000u);
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    g_room = 1000u;
    run_for(100000u);
    TEST_ASSERT_TRUE(has(LEASE));
#endif
}

// RFC 2131 sec 4.1 has the 'xid' of the client in each message to it, and one with another is not for this client.
void test_a_message_of_another_transaction_is_dropped(void)
{
#if IDEMIP_ENABLE_UDP
    host_up(EMBED_TRUE, EMBED_FALSE);
    link_goes(EMBED_TRUE);
    server_says((embed_u8)IDEMIP_DHCP4_OFFER, 1u, LEASE, BROADCAST);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_NO_PCB, IDEMIP_DISPATCH_IO(u.dispatch)->drop,
                                  "the unit does not know yet that the link is up");
    run_for(20000u);
    // Explicit cast narrows the read to its width.
    const embed_u32 xid = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                .src = dhcp_of(dhcp_sent((embed_u8)IDEMIP_DHCP4_DISCOVER, 0u)) + 4u,
                                                .width = MMGR_ENDIAN_32);
    server_says((embed_u8)IDEMIP_DHCP4_OFFER, xid + 1u, LEASE, BROADCAST);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NO_PCB, IDEMIP_DISPATCH_IO(u.dispatch)->drop);
    TEST_ASSERT_EQUAL_UINT(0u, dhcp_count((embed_u8)IDEMIP_DHCP4_REQUEST));
    server_says((embed_u8)IDEMIP_DHCP4_OFFER, xid, LEASE, BROADCAST);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(u.dispatch)->drop);
    run_for(10u);
    TEST_ASSERT_EQUAL_UINT(1u, dhcp_count((embed_u8)IDEMIP_DHCP4_REQUEST));
    // Another port is for the bindings of UDP.
    g_client_port = 69u;
    server_says((embed_u8)IDEMIP_DHCP4_OFFER, xid, LEASE, BROADCAST);
    // A host with a resolver has the ports of its questions, and this is not one. Without it, no unit has a port.
    const int unread = IDEMIP_RUNS_RESOLVER ? IDEMIP_DISPATCH_DROP_NO_PCB : IDEMIP_DISPATCH_DROP_UNBOUND;
    TEST_ASSERT_EQUAL_INT(unread, IDEMIP_DISPATCH_IO(u.dispatch)->drop);
    g_client_port = 68u;
    // An interface with no client has no reader for that port.
    conf()->bind_args.dhcp4 = EMBED_NULL;
    server_says((embed_u8)IDEMIP_DHCP4_OFFER, xid, LEASE, BROADCAST);
    TEST_ASSERT_EQUAL_INT(unread, IDEMIP_DISPATCH_IO(u.dispatch)->drop);
#endif
}

// --- the link-local address -------------------------------------------------------

// RFC 3927 sec 2.1 has the range, and RFC 3927 sec 2.6.1 the use with no other address.
//
// RFC 3927 sec 2.2: "a host MUST perform the probing test described below to achieve better confidence that using the
// IPv4 Link-Local address will not cause disruption."
// RFC 3927 sec 2.4: "the host MUST then announce its claimed address by broadcasting ANNOUNCE_NUM ARP announcements,
// spaced ANNOUNCE_INTERVAL seconds apart."
// RFC 3927 sec 6.1: "Vendors producing IPv4 implementations supporting IPv4 Link-Local address configuration SHOULD
// expose address change events to applications."
void test_a_link_with_no_other_configuration_has_a_link_local_address(void)
{
    host_up(EMBED_FALSE, EMBED_TRUE);
    link_goes(EMBED_TRUE);
    run_for(20000u);
    const embed_u32 addr = local();
    TEST_ASSERT_TRUE(addr >= 0xA9FE0100u && addr <= 0xA9FEFEFFu);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ACD_PROBE_NUM, arp_count(0u, addr));
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ACD_ANNOUNCE_NUM, arp_count(addr, addr));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP4_CONFIG_EV_ADDRESS, events());
    // RFC 3927 sec 2.1: the same address is the first candidate after the link comes back.
    link_goes(EMBED_FALSE);
    run_for(1000u);
    TEST_ASSERT_EQUAL_HEX32(0u, local());
    link_goes(EMBED_TRUE);
    run_for(20000u);
    TEST_ASSERT_EQUAL_HEX32(addr, local());
}

// The claim of an address is a step of its own, so the caller calls again. A borrow with a clear still has the report
// of its last use, and that report starts nothing.
void test_the_claim_of_an_address_is_a_step(void)
{
    IDEMIP_AUTOIP_IO(u.autoip)->state = IDEMIP_AUTOIP_STATE_BOUND;
    host_up(EMBED_FALSE, EMBED_TRUE);
    link_goes(EMBED_TRUE);
    const AutoIpIo *const machine = IDEMIP_AUTOIP_IO(u.autoip);
    unsigned turns = 0u;
    do
    {
        g_now++;
        conf()->tick_args = (Ip4ConfigTickArgs){.now_ms = g_now, .rand = draw()};
        Ip4Config.tick(u.conf);
        turns++;
        TEST_ASSERT_LESS_THAN_UINT(60000u, turns);
    } while (machine->state == IDEMIP_AUTOIP_STATE_OFF);
    TEST_ASSERT_TRUE(machine->claim);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, conf()->status);
}

// A borrow with no clear has no state, so the bind of it is refused.
void test_a_link_local_unit_with_no_clear_is_refused(void)
{
    host_up(EMBED_FALSE, EMBED_TRUE);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = u.autoip, .val = 0, .bytes = IDEMIP_AUTOIP_BORROW);
    Ip4Config.bind(u.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, conf()->status);
}

// RFC 3927 sec 2.2.1: the host "MUST select a new pseudo-random address and repeat the process", and past MAX_CONFLICTS
// it "MUST limit the rate at which it probes for new addresses to no more than one new address per
// RATE_LIMIT_INTERVAL."
//
// RFC 3927 sec 2.2.1: "then the host MUST treat this address as being in use by some other host, and MUST select a new
// pseudo-random address and repeat the process."
// RFC 3927 sec 1.5: "Implementations of IPv4 Link-Local address autoconfiguration MUST expect address conflicts,"
// RFC 3927 sec 1.5: "and MUST be prepared to handle them gracefully by automatically selecting a new address whenever a
// conflict is detected, as described in Section 2."
void test_a_link_local_address_of_another_host_is_not_in_use(void)
{
    host_up(EMBED_FALSE, EMBED_TRUE);
    g_all_taken = EMBED_TRUE;
    link_goes(EMBED_TRUE);
    run_for(30000u);
    const unsigned fast = arp_count(0u, 0u);
    TEST_ASSERT_TRUE(fast >= IDEMIP_ACD_MAX_CONFLICTS);
    run_for(600000u);
    const unsigned slow = arp_count(0u, 0u) - fast;
    TEST_ASSERT_TRUE_MESSAGE(slow >= 8u && slow <= 11u, "one address goes out in each minute");
    TEST_ASSERT_EQUAL_HEX32(0u, local());
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP4_CONFIG_EV_CONFLICT, events());
    TEST_ASSERT_TRUE(IS_LINK_LOCAL(conf()->conflict));
    TEST_ASSERT_TRUE(idemip_arp_tpa(arp_of(arp_sent(0u, 0u, 0u))) != idemip_arp_tpa(arp_of(arp_sent(0u, 0u, 1u))));
    g_all_taken = EMBED_FALSE;
    run_for(200000u);
    TEST_ASSERT_TRUE(IS_LINK_LOCAL(local()));
}

// RFC 3927 sec 2.11 keeps DHCP as it is, and RFC 3927 sec 1.9: "a host SHOULD NOT have both an operable routable
// address and an IPv4 Link-Local address configured on the same interface."
//
// RFC 3927 sec 1.9: "When an operable routable address is available on an interface, the host SHOULD NOT also assign an
// IPv4 Link-Local address on that interface."
// RFC 3927 sec 1.9: "A host MUST NOT alter its behavior and use of other protocols such as DHCP because the host has
// assigned an IPv4 Link-Local address to an interface."
// RFC 3927 sec 1.9: "the host MUST use the routable address when initiating new communications,"
// RFC 3927 sec 1.9: "and MUST cease advertising the availability of the IPv4 Link-Local address through whatever
// mechanisms that address had been made known to others."
// RFC 3927 sec 1.9: "The host SHOULD continue to use the IPv4 Link-Local address for communications already underway,"
// RFC 3927 sec 2.6.2: "then the host SHOULD use an appropriate routable IPv4 source address, if it can."
void test_a_link_local_address_goes_when_a_lease_comes(void)
{
#if IDEMIP_ENABLE_UDP
    host_up(EMBED_TRUE, EMBED_TRUE);
    link_goes(EMBED_TRUE);
    run_for(IDEMIP_IP4_CONFIG_LOCAL_WAIT_MS - 1u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, arp_count(0u, 0u), "the server has its time");
    run_for(20000u);
    const embed_u32 addr = local();
    TEST_ASSERT_TRUE(IS_LINK_LOCAL(addr));
    const unsigned before = dhcp_count((embed_u8)IDEMIP_DHCP4_DISCOVER);
    run_for(100000u);
    const Packet *const discover = dhcp_sent((embed_u8)IDEMIP_DHCP4_DISCOVER, before);
    TEST_ASSERT_NOT_NULL_MESSAGE(discover, "the client goes on");
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(0u, from(discover), "the source is no link-local address");
    TEST_ASSERT_TRUE(idemip_udp_cksum_valid(discover->bytes + IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN,
                                            idemip_udp_len(discover->bytes + IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN),
                                            0u, BROADCAST));
    g_serves = EMBED_TRUE;
    (void)events();
    for (unsigned i = 0u; i < 100000u && !has(LEASE); i++)
    {
        run_for(10u);
    }
    TEST_ASSERT_TRUE(has(LEASE));
#if IDEMIP_IP4_ADDRESSES > 1u
    TEST_ASSERT_TRUE_MESSAGE(has(addr), "a connection of the link-local address goes on");
    run_for(IDEMIP_IP4_CONFIG_LOCAL_KEEP_MS - 100u);
    TEST_ASSERT_TRUE(has(addr));
    run_for(200u);
#endif
    TEST_ASSERT_FALSE(has(addr));
    TEST_ASSERT_TRUE(has(LEASE));
    TEST_ASSERT_TRUE((events() & IDEMIP_IP4_CONFIG_EV_REMOVED) != 0u);
    // The end of the lease has the wait for a server again.
    g_serves = EMBED_FALSE;
    g_logged = 0u;
    run_for(1100000u);
    TEST_ASSERT_FALSE(has(LEASE));
    TEST_ASSERT_EQUAL_HEX32(addr, local());
#endif
}

// A lease that goes while the link-local address stays leaves that address in its use.
void test_a_link_local_address_that_stays_is_in_use_again(void)
{
#if IDEMIP_ENABLE_UDP && IDEMIP_IP4_ADDRESSES > 1u
    host_up(EMBED_TRUE, EMBED_TRUE);
    link_goes(EMBED_TRUE);
    run_for(60000u);
    const embed_u32 addr = local();
    TEST_ASSERT_TRUE(IS_LINK_LOCAL(addr));
    g_serves = EMBED_TRUE;
    run_for(100000u);
    TEST_ASSERT_TRUE(has(LEASE) && has(addr));
    g_serves = EMBED_FALSE;
    conf()->tick_args = (Ip4ConfigTickArgs){.now_ms = g_now, .rand = draw()};
    Ip4Config.release(u.conf);
    TEST_ASSERT_FALSE(has(LEASE));
    run_for(2u * IDEMIP_IP4_CONFIG_LOCAL_KEEP_MS);
    TEST_ASSERT_TRUE(has(addr));
    // A conflict with a static first address takes the link-local one at once.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(STATIC, GATEWAY, EMBED_TRUE));
    run_for(20000u);
    TEST_ASSERT_TRUE(has(STATIC) && has(addr));
    say_arp(PEER, IDEMIP_ARP_OP_REQUEST, addr, addr);
    say_arp(PEER, IDEMIP_ARP_OP_REQUEST, addr, addr);
    TEST_ASSERT_FALSE(has(addr));
    const unsigned probes = arp_count(0u, 0u);
    run_for(60000u);
    TEST_ASSERT_EQUAL_HEX32(0u, local());
    TEST_ASSERT_EQUAL_UINT_MESSAGE(probes, arp_count(0u, 0u), "no other link-local address gets its test");
#endif
}

// RFC 3927 sec 2.11: a link-local address in its test is of no use after a routable one is there.
void test_a_link_local_address_in_its_test_goes_when_a_lease_comes(void)
{
#if IDEMIP_ENABLE_UDP
    host_up(EMBED_FALSE, EMBED_TRUE);
    link_goes(EMBED_TRUE);
    g_all_taken = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(STATIC, GATEWAY, EMBED_TRUE));
    // The first address cannot be in use, so the interface has the time of a wait.
    run_for(1000u);
    TEST_ASSERT_TRUE(arp_count(0u, STATIC) >= 1u);
    run_for(20000u);
    TEST_ASSERT_TRUE(has(STATIC));
    TEST_ASSERT_EQUAL_HEX32(0u, local());
    const unsigned probes = arp_count(0u, 0u);
    run_for(200000u);
    TEST_ASSERT_EQUAL_UINT(probes, arp_count(0u, 0u));
#endif
}

// A static first address that is of another host leaves the interface with a link-local one, after the time of a wait.
void test_a_static_address_that_fails_leaves_the_link_local_one(void)
{
    host_up(EMBED_FALSE, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(STATIC, GATEWAY, EMBED_TRUE));
    g_taken[0] = STATIC;
    link_goes(EMBED_TRUE);
    run_for(IDEMIP_IP4_CONFIG_LOCAL_WAIT_MS - 1000u);
    TEST_ASSERT_EQUAL_HEX32(0u, local());
    TEST_ASSERT_EQUAL_UINT(1u, arp_count(0u, 0u));
    run_for(20000u);
    TEST_ASSERT_TRUE(IS_LINK_LOCAL(local()));
}

// An interface whose places all have an address has none for a link-local one.
void test_a_link_local_address_waits_for_a_place(void)
{
#if IDEMIP_IP4_ADDRESSES == 3u
    host_up(EMBED_FALSE, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(SECOND, 0u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(THIRD, 0u, EMBED_FALSE));
    link_goes(EMBED_TRUE);
    run_for(20000u);
    TEST_ASSERT_TRUE(has(SECOND) && has(THIRD));
    TEST_ASSERT_EQUAL_HEX32(0u, local());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, take_out(SECOND));
    run_for(20000u);
    TEST_ASSERT_TRUE(IS_LINK_LOCAL(local()));
#endif
}

// --- the routers of the link --------------------------------------------------------

#if IDEMIP_ENABLE_IRDP_HOST

#define ALL_ROUTERS 0xE0000002u
#define ROUTER (NET + 3u)

// The host with the router discovery on.
static void discovery_up(embed_bool dhcp, embed_bool link_local, embed_bool broadcast)
{
    host_up(dhcp, link_local);
    conf()->bind_args.irdp_host = u.irdp;
    conf()->bind_args.irdp_broadcast = broadcast;
    Ip4Config.bind(u.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, conf()->status);
}

// The @p nth Router Solicitation, or null.
static const Packet *solicited(unsigned nth)
{
    for (unsigned i = 0u; i < g_logged; i++)
    {
        const embed_u8 *const ip = g_log[i].bytes + IDEMIP_ETH_HDR_LEN;
        if (idemip_eth_type(g_log[i].bytes) != IDEMIP_ETHERTYPE_IPV4 || idemip_ip4_proto(ip) != IDEMIP_IP4_PROTO_ICMP ||
            ip[IDEMIP_IPV4_HDR_LEN] != IDEMIP_IRDP_SOLICITATION)
        {
            continue;
        }
        if (nth == 0u)
        {
            return &g_log[i];
        }
        nth--;
    }
    return EMBED_NULL;
}

static unsigned solicitations(void)
{
    unsigned found = 0u;
    while (solicited(found) != EMBED_NULL)
    {
        found++;
    }
    return found;
}

// A Router Advertisement with one router. @p type is the one of the message.
static void advertise(embed_u8 type, embed_u32 router, embed_u16 lifetime_s)
{
    embed_u8 frame[IDEMIP_ETH_FRAME_MIN] = {0u};
    embed_u8 *const ip = frame + IDEMIP_ETH_HDR_LEN;
    embed_u8 *const msg = ip + IDEMIP_IPV4_HDR_LEN;
    idemip_eth_build(frame, g_everyone, g_mac[PEER], (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    const IdemIpIp4Fields fields = {.total_len = IDEMIP_IPV4_HDR_LEN + 16u,
                                    .ttl = 1u,
                                    .proto = IDEMIP_IP4_PROTO_ICMP,
                                    .src = router,
                                    .dst = BROADCAST};
    idemip_ip4_build(ip, &fields);
    msg[0] = type;
    msg[4] = 1u;
    msg[5] = 2u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 6u, .val = lifetime_s, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 8u, .val = router, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 2u, .val = idemip_cksum(msg, 16u), .width = MMGR_ENDIAN_16);
    take_frame(frame, EMBED_SIZEOF(frame));
}

// The router of a datagram to another network, or 0.
static embed_u32 way_out(void)
{
    Ip4RouteIo *const table = IDEMIP_IP4_ROUTE_IO(u.route);
    table->now_ms = g_now;
    table->lookup_args = (Ip4RouteLookupArgs){.dst = SECOND};
    Ip4Route.lookup(u.route);
    return (table->status == IDEMIP_OK) ? table->path.next_hop : 0u;
}

#endif

// RFC 1256 sec 5.3: "A host is permitted (but not required) to transmit up to MAX_SOLICITATIONS Router Solicitation
// messages from any of its multicast interfaces after any of the following events".
void test_a_host_asks_for_the_routers_of_its_link(void)
{
#if IDEMIP_ENABLE_IRDP_HOST
    discovery_up(EMBED_FALSE, EMBED_FALSE, EMBED_FALSE);
    link_goes(EMBED_TRUE);
    run_for(10000u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, solicitations(), "the host has no address yet");
    (void)assign(STATIC, 0u, EMBED_TRUE);
    for (unsigned i = 0u; i < 20000u && solicitations() == 0u; i++)
    {
        run_for(1u);
    }
    run_for(5u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(1u, solicitations(), "one solicitation goes one time");
    run_for(30000u);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_IRDP_SOLICITATIONS, solicitations());
    const embed_u8 *const ip = solicited(0u)->bytes + IDEMIP_ETH_HDR_LEN;
    TEST_ASSERT_EQUAL_HEX32(STATIC, idemip_ip4_src(ip));
    TEST_ASSERT_EQUAL_HEX32(ALL_ROUTERS, idemip_ip4_dst(ip));
    TEST_ASSERT_EQUAL_UINT8(1u, idemip_ip4_ttl(ip));
    TEST_ASSERT_TRUE(idemip_cksum_valid(ip + IDEMIP_IPV4_HDR_LEN, IDEMIP_IRDP_HDR_LEN));
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_IRDP_SOLICITATION_INTERVAL_MS, solicited(1u)->at - solicited(0u)->at);
    // A link with no multicast has a broadcast.
    host_reset();
    discovery_up(EMBED_FALSE, EMBED_FALSE, EMBED_TRUE);
    (void)assign(STATIC, 0u, EMBED_TRUE);
    link_goes(EMBED_TRUE);
    run_for(30000u);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_IRDP_SOLICITATIONS, solicitations());
    TEST_ASSERT_EQUAL_HEX32(BROADCAST, idemip_ip4_dst(solicited(0u)->bytes + IDEMIP_ETH_HDR_LEN));
    TEST_ASSERT_EQUAL_UINT8(1u, idemip_ip4_ttl(solicited(0u)->bytes + IDEMIP_ETH_HDR_LEN));
    wire_audit_looked(WIRE_ICMP4_RETIRED);
#endif
}

// RFC 1256 sec 5.3 has a neighbor of an advertisement in the default router list for its Lifetime.
//
// RFC 1256 sec 2: "it must discover the address of at least one operational router on that subnet."
void test_a_router_of_an_advertisement_is_a_default_route(void)
{
#if IDEMIP_ENABLE_IRDP_HOST
    discovery_up(EMBED_FALSE, EMBED_FALSE, EMBED_FALSE);
    advertise(IDEMIP_IRDP_ADVERTISEMENT, ROUTER, 600u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_NO_PCB, IDEMIP_DISPATCH_IO(u.dispatch)->drop,
                                  "the link is down");
    (void)assign(STATIC, 0u, EMBED_TRUE);
    link_goes(EMBED_TRUE);
    run_for(IDEMIP_ACD_PROBE_WAIT_MS);
    advertise(IDEMIP_IRDP_ADVERTISEMENT, ROUTER, 600u);
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(0u, way_out(), "the host has no address that the router is a neighbor of");
    run_for(20000u);
    TEST_ASSERT_TRUE(has(STATIC));
    advertise(IDEMIP_IRDP_ADVERTISEMENT, ROUTER, 600u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(u.dispatch)->drop);
    TEST_ASSERT_EQUAL_HEX32(ROUTER, way_out());
    const Ip4RouteAddArgs *const row = &IDEMIP_IP4_ROUTE_IO(u.route)->add_args;
    TEST_ASSERT_EQUAL_HEX32(ROUTER, row->gw);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, row->metric, "the only router is the best one");
    TEST_ASSERT_EQUAL_UINT8(0u, row->netif);
    const unsigned asked = solicitations();
    run_for(599999u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(asked, solicitations(), "the host has its answer");
    TEST_ASSERT_EQUAL_HEX32(ROUTER, way_out());
    run_for(1u);
    TEST_ASSERT_EQUAL_HEX32(0u, way_out());
    // A solicitation is for a router, and an advertisement with no router is not a message of RFC 1256.
    advertise(IDEMIP_IRDP_SOLICITATION, ROUTER, 600u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NO_PCB, IDEMIP_DISPATCH_IO(u.dispatch)->drop);
    // The router goes with the link, and with the address that it is a neighbor of.
    advertise(IDEMIP_IRDP_ADVERTISEMENT, ROUTER, 600u);
    TEST_ASSERT_EQUAL_HEX32(ROUTER, way_out());
    link_goes(EMBED_FALSE);
    run_for(1000u);
    link_goes(EMBED_TRUE);
    run_for(20000u);
    TEST_ASSERT_EQUAL_HEX32(0u, way_out());
    advertise(IDEMIP_IRDP_ADVERTISEMENT, ROUTER, 600u);
    TEST_ASSERT_EQUAL_HEX32(ROUTER, way_out());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, take_out(STATIC));
    TEST_ASSERT_EQUAL_HEX32(0u, way_out());
    // An interface with no list has no reader of the message.
    conf()->bind_args.irdp_host = EMBED_NULL;
    advertise(IDEMIP_IRDP_ADVERTISEMENT, ROUTER, 600u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NO_PCB, IDEMIP_DISPATCH_IO(u.dispatch)->drop);
#endif
}

#if IDEMIP_ENABLE_IRDP_HOST
// A Router Advertisement with each router that the list has room for, from @p first on.
static void advertise_many(embed_u32 first, embed_i32 preference)
{
    embed_u8 frame[IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN + 8u + (8u * IDEMIP_IRDP_HOST_ROUTERS)] = {0u};
    embed_u8 *const ip = frame + IDEMIP_ETH_HDR_LEN;
    embed_u8 *const msg = ip + IDEMIP_IPV4_HDR_LEN;
    const embed_word len = 8u + (8u * (embed_word)IDEMIP_IRDP_HOST_ROUTERS);
    idemip_eth_build(frame, g_everyone, g_mac[PEER], (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    // Explicit cast narrows a length of the suite.
    const IdemIpIp4Fields fields = {.total_len = (embed_u16)(IDEMIP_IPV4_HDR_LEN + len),
                                    .ttl = 1u,
                                    .proto = IDEMIP_IP4_PROTO_ICMP,
                                    .src = first,
                                    .dst = BROADCAST};
    idemip_ip4_build(ip, &fields);
    msg[0] = IDEMIP_IRDP_ADVERTISEMENT;
    msg[4] = IDEMIP_IRDP_HOST_ROUTERS;
    msg[5] = 2u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 6u, .val = 600u, .width = MMGR_ENDIAN_16);
    for (embed_u32 i = 0u; i < IDEMIP_IRDP_HOST_ROUTERS; i++)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 8u + (8u * i), .val = first + i,
                   .width = MMGR_ENDIAN_32);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 12u + (8u * i), .val = (embed_u32)preference,
                   .width = MMGR_ENDIAN_32);
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 2u, .val = idemip_cksum(msg, len), .width = MMGR_ENDIAN_16);
    take_frame(frame, EMBED_SIZEOF(frame));
}
#endif

// RFC 1256 sec 5.3 keeps the routers with the highest preference levels. One message can change each place of the list,
// and each route goes with it.
void test_a_message_changes_each_router_of_the_list(void)
{
#if IDEMIP_ENABLE_IRDP_HOST
    discovery_up(EMBED_FALSE, EMBED_FALSE, EMBED_FALSE);
    (void)assign(STATIC, 0u, EMBED_TRUE);
    link_goes(EMBED_TRUE);
    run_for(20000u);
    // The routers of one message have one preference level, so each of them is a good way out.
    advertise_many(NET + 100u, 1);
    TEST_ASSERT_UINT32_WITHIN(IDEMIP_IRDP_HOST_ROUTERS - 1u, NET + 100u, way_out());
    advertise_many(NET + 120u, 2);
    TEST_ASSERT_UINT32_WITHIN(IDEMIP_IRDP_HOST_ROUTERS - 1u, NET + 120u, way_out());
    Ip4RouteIo *const table = IDEMIP_IP4_ROUTE_IO(u.route);
    for (embed_u32 i = 0u; i < IDEMIP_IRDP_HOST_ROUTERS; i++)
    {
        table->remove_args = (Ip4RouteRemoveArgs){.gw = NET + 100u + i};
        Ip4Route.remove(u.route);
        TEST_ASSERT_NOT_EQUAL_INT_MESSAGE(IDEMIP_OK, table->status, "the route of a router that went");
        table->remove_args = (Ip4RouteRemoveArgs){.gw = NET + 120u + i};
        Ip4Route.remove(u.route);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, table->status, "a router of the list has no route");
    }
#endif
}

// One more address of the interface makes no new start of the router discovery, and the router stays the way out.
void test_one_more_address_keeps_the_router(void)
{
#if IDEMIP_ENABLE_IRDP_HOST && IDEMIP_IP4_ADDRESSES > 1u
    discovery_up(EMBED_FALSE, EMBED_FALSE, EMBED_FALSE);
    (void)assign(STATIC, 0u, EMBED_TRUE);
    link_goes(EMBED_TRUE);
    run_for(20000u);
    advertise(IDEMIP_IRDP_ADVERTISEMENT, ROUTER, 600u);
    TEST_ASSERT_EQUAL_HEX32(ROUTER, way_out());
    const unsigned asked = solicitations();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(THIRD, 0u, EMBED_FALSE));
    run_for(20000u);
    TEST_ASSERT_TRUE(has(THIRD));
    TEST_ASSERT_EQUAL_HEX32(ROUTER, way_out());
    TEST_ASSERT_EQUAL_UINT(asked, solicitations());
#endif
}

// RFC 3927 sec 2.6.2 has no router for a link-local address, so the host does not ask for one from it.
void test_a_link_local_address_has_no_router(void)
{
#if IDEMIP_ENABLE_IRDP_HOST
    discovery_up(EMBED_FALSE, EMBED_TRUE, EMBED_FALSE);
    link_goes(EMBED_TRUE);
    run_for(30000u);
    TEST_ASSERT_TRUE(IS_LINK_LOCAL(local()));
    TEST_ASSERT_EQUAL_UINT(0u, solicitations());
#endif
}

// A solicitation that finds no room in the send path goes when there is room.
void test_a_solicitation_waits_for_room(void)
{
#if IDEMIP_ENABLE_IRDP_HOST
    discovery_up(EMBED_FALSE, EMBED_FALSE, EMBED_FALSE);
    (void)assign(STATIC, 0u, EMBED_TRUE);
    link_goes(EMBED_TRUE);
    for (unsigned i = 0u; i < 20000u && !has(STATIC); i++)
    {
        run_for(1u);
    }
    g_room = 0u;
    run_for(20000u);
    TEST_ASSERT_EQUAL_UINT(0u, solicitations());
    g_room = 1000u;
    run_for(20000u);
    TEST_ASSERT_TRUE(solicitations() >= 1u);
#endif
}

// --- the interface of a router ---------------------------------------------------

#if IDEMIP_ENABLE_IRDP_ROUTER

#define GROUP_OF_ROUTERS 0xE0000002u
#define GROUP_OF_HOSTS 0xE0000001u
#define ASKER (NET + 3u)
#define FIRST_MS IDEMIP_IRDP_INITIAL_INTERVAL_MS

static void router_up(const IrdpRouterCfg *cfg)
{
    host_up(EMBED_FALSE, EMBED_FALSE);
    conf()->bind_args.irdp_router = u.router;
    conf()->bind_args.irdp_cfg = cfg;
    conf()->bind_args.igmp = u.igmp;
    Ip4Config.bind(u.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, conf()->status);
}

static IdemIpStatus told(void (*entry)(embed_u8 *))
{
    conf()->tick_args = (Ip4ConfigTickArgs){.now_ms = g_now, .rand = draw()};
    entry(u.conf);
    return conf()->status;
}

// The ICMP message of the @p nth Router Advertisement, or null.
static const embed_u8 *advert(unsigned nth)
{
    for (unsigned i = 0u; i < g_logged; i++)
    {
        const embed_u8 *const ip = g_log[i].bytes + IDEMIP_ETH_HDR_LEN;
        if (idemip_eth_type(g_log[i].bytes) != IDEMIP_ETHERTYPE_IPV4 || idemip_ip4_proto(ip) != IDEMIP_IP4_PROTO_ICMP ||
            ip[IDEMIP_IPV4_HDR_LEN] != IDEMIP_IRDP_ADVERTISEMENT)
        {
            continue;
        }
        if (nth == 0u)
        {
            return ip + IDEMIP_IPV4_HDR_LEN;
        }
        nth--;
    }
    return EMBED_NULL;
}

static unsigned adverts(void)
{
    unsigned found = 0u;
    while (advert(found) != EMBED_NULL)
    {
        found++;
    }
    return found;
}

static const embed_u8 *newest(void)
{
    TEST_ASSERT_GREATER_THAN_UINT(0u, adverts());
    return advert(adverts() - 1u);
}

static embed_u32 source(const embed_u8 *msg)
{
    return idemip_ip4_src(msg - IDEMIP_IPV4_HDR_LEN);
}

static embed_u32 destination(const embed_u8 *msg)
{
    return idemip_ip4_dst(msg - IDEMIP_IPV4_HDR_LEN);
}

static embed_u32 entry_at(const embed_u8 *msg, unsigned at)
{
    // Explicit cast narrows the read to its width.
    return (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                 .src = msg + IDEMIP_IRDP_HDR_LEN + ((embed_word)at * IDEMIP_IRDP_ENTRY_BYTES),
                                 .width = MMGR_ENDIAN_32);
}

static embed_u32 level_at(const embed_u8 *msg, unsigned at)
{
    // Explicit cast narrows the read to its width.
    return (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                 .src = msg + IDEMIP_IRDP_HDR_LEN + 4u + ((embed_word)at * IDEMIP_IRDP_ENTRY_BYTES),
                                 .width = MMGR_ENDIAN_32);
}

static embed_u16 lifetime(const embed_u8 *msg)
{
    // Explicit cast narrows the read to its width.
    return (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + IDEMIP_IRDP_OFF_LIFETIME,
                                 .width = MMGR_ENDIAN_16);
}

static embed_bool hears_group(void)
{
    IDEMIP_IGMP_IO(u.igmp)->group_args = (IgmpGroupArgs){.group = GROUP_OF_ROUTERS, .source = ASKER, .netif = 0u};
    Igmp.find(u.igmp);
    return (embed_bool)(IDEMIP_IGMP_IO(u.igmp)->status == IDEMIP_OK);
}

static void ask(embed_u32 src, embed_u32 dst)
{
    embed_u8 frame[IDEMIP_ETH_FRAME_MIN] = {0u};
    embed_u8 *const ip = frame + IDEMIP_ETH_HDR_LEN;
    embed_u8 *const msg = ip + IDEMIP_IPV4_HDR_LEN;
    idemip_eth_build(frame, g_everyone, g_mac[PEER], (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    const IdemIpIp4Fields fields = {.total_len = IDEMIP_IPV4_HDR_LEN + IDEMIP_IRDP_HDR_LEN,
                                    .ttl = 1u,
                                    .proto = IDEMIP_IP4_PROTO_ICMP,
                                    .src = src,
                                    .dst = dst};
    idemip_ip4_build(ip, &fields);
    msg[0] = IDEMIP_IRDP_SOLICITATION;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 2u, .val = idemip_cksum(msg, IDEMIP_IRDP_HDR_LEN),
               .width = MMGR_ENDIAN_16);
    take_frame(frame, EMBED_SIZEOF(frame));
}

// A router with its address in use and its three first messages out.
static void advertiser_up(const IrdpRouterCfg *cfg)
{
    router_up(cfg);
    (void)assign(STATIC, 0u, EMBED_TRUE);
    link_goes(EMBED_TRUE);
    run_for(20000u);
    TEST_ASSERT_TRUE(has(STATIC));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, told(Ip4Config.advertise));
    run_for(IDEMIP_IRDP_INITIAL_COUNT * FIRST_MS);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_IRDP_INITIAL_COUNT, adverts());
    (void)events();
}

#endif

// RFC 1256 sec 4.3: "From each advertising interface, the router transmits periodic, multicast Router Advertisements".
// RFC 1256 sec 4.3 also has: "The router joins the all-routers IP multicast group (224.0.0.2) on all interfaces on
// which the router supports IP multicast."
//
// RFC 1812 sec 4.3.3.10: "An IP router MUST support the router part of the ICMP Router Discovery Protocol [INTERNET:13]
// on all connected networks on which the router supports either IP multicast or IP broadcast addressing."
void test_a_router_advertises_its_addresses(void)
{
#if IDEMIP_ENABLE_IRDP_ROUTER
    static const IrdpRouterAddress wish[] = {{.addr = THIRD, .hidden = EMBED_TRUE}, {.addr = STATIC, .preference = -5}};
    static const IrdpRouterCfg cfg = {.addresses = wish, .count = 2u};
    router_up(&cfg);
    (void)assign(STATIC, 0u, EMBED_TRUE);
#if IDEMIP_IP4_ADDRESSES == 3u
    (void)assign(SECOND, 0u, EMBED_FALSE);
    (void)assign(THIRD, 0u, EMBED_FALSE);
#endif
    TEST_ASSERT_FALSE_MESSAGE(hears_group(), "the interface is down");
    link_goes(EMBED_TRUE);
    run_for(20000u);
    TEST_ASSERT_TRUE(has(STATIC));
    TEST_ASSERT_TRUE(hears_group());
    run_for(2000000u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, adverts(), "no caller started them");

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, told(Ip4Config.advertise));
    run_for(FIRST_MS - 1u);
    TEST_ASSERT_EQUAL_UINT(0u, adverts());
    run_for(1u);
    TEST_ASSERT_EQUAL_UINT(1u, adverts());
    const embed_u8 *const msg = advert(0u);
    TEST_ASSERT_EQUAL_HEX32(STATIC, source(msg));
    TEST_ASSERT_EQUAL_HEX32(GROUP_OF_HOSTS, destination(msg));
    TEST_ASSERT_EQUAL_UINT8(1u, idemip_ip4_ttl(msg - IDEMIP_IPV4_HDR_LEN));
    TEST_ASSERT_EQUAL_UINT16(1800u, lifetime(msg));
    TEST_ASSERT_EQUAL_HEX32(STATIC, entry_at(msg, 0u));
    TEST_ASSERT_EQUAL_HEX32((embed_u32)-5, level_at(msg, 0u));
#if IDEMIP_IP4_ADDRESSES == 3u
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(2u, msg[IDEMIP_IRDP_OFF_COUNT], "a hidden address is not in the message");
    TEST_ASSERT_EQUAL_HEX32(SECOND, entry_at(msg, 1u));
    TEST_ASSERT_EQUAL_HEX32(0u, level_at(msg, 1u));
#endif
    TEST_ASSERT_TRUE(idemip_cksum_valid(
        msg, (embed_word)(IDEMIP_IRDP_HDR_LEN + (msg[IDEMIP_IRDP_OFF_COUNT] * IDEMIP_IRDP_ENTRY_BYTES))));

    // Three messages have the short interval, and then each one is from 450 to 600 seconds after the last one.
    run_for(2u * FIRST_MS);
    TEST_ASSERT_EQUAL_UINT(3u, adverts());
    run_for(449999u);
    TEST_ASSERT_EQUAL_UINT(3u, adverts());
    run_for(150001u);
    TEST_ASSERT_EQUAL_UINT(4u, adverts());
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, told(Ip4Config.advertise), "they run already");
#endif
}

// RFC 1256 sec 4.2 has the tests of a solicitation, and sec 4.3 has one answer after "a small random interval not
// greater than MAX_RESPONSE_DELAY". One "sent to an IP broadcast address" to a router that has a multicast "indicates a
// configuration inconsistency".
//
// RFC 1812 sec 4.3.3.10: "An IP router MUST support the router part of the ICMP Router Discovery Protocol [INTERNET:13]
// on all connected networks on which the router supports either IP multicast or IP broadcast addressing."
void test_a_router_answers_a_solicitation(void)
{
#if IDEMIP_ENABLE_IRDP_ROUTER
    const DispatchIo *const in = IDEMIP_DISPATCH_IO(u.dispatch);
    router_up(EMBED_NULL);
    (void)assign(STATIC, 0u, EMBED_TRUE);
    link_goes(EMBED_TRUE);
    run_for(20000u);
    ask(ASKER, GROUP_OF_ROUTERS);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_NO_PCB, in->drop, "the interface does not advertise");

    host_reset();
    advertiser_up(EMBED_NULL);
    ask(ASKER, GROUP_OF_ROUTERS);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, in->drop);
    ask(0u, GROUP_OF_ROUTERS);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, in->drop);
    run_for(IDEMIP_IRDP_RESPONSE_DELAY_MS);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(4u, adverts(), "one message answers the two");
    TEST_ASSERT_EQUAL_HEX32(GROUP_OF_HOSTS, destination(newest()));
    TEST_ASSERT_EQUAL_HEX8(0u, events());

    ask(0x0A000001u, GROUP_OF_ROUTERS);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_NO_PCB, in->drop, "the sender is not a neighbor");
    run_for(IDEMIP_IRDP_RESPONSE_DELAY_MS);
    TEST_ASSERT_EQUAL_UINT(4u, adverts());

    ask(ASKER, BROADCAST);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP4_CONFIG_EV_MISMATCH, events());
    run_for(IDEMIP_IRDP_RESPONSE_DELAY_MS);
    TEST_ASSERT_EQUAL_UINT(5u, adverts());
    TEST_ASSERT_EQUAL_HEX32(BROADCAST, destination(newest()));
#endif
}

// RFC 1256 sec 4.3 has a message with a Lifetime of zero for the addresses that go, and it has those alone. The last
// address of the interface has one too, because it goes out before that address leaves.
void test_an_address_that_goes_is_withdrawn(void)
{
#if IDEMIP_ENABLE_IRDP_ROUTER
    static const IrdpRouterAddress wish[] = {{.addr = THIRD, .hidden = EMBED_TRUE}};
    static const IrdpRouterCfg cfg = {.addresses = wish, .count = 1u};
    advertiser_up(&cfg);
    unsigned count = adverts();
#if IDEMIP_IP4_ADDRESSES == 3u
    (void)assign(SECOND, 0u, EMBED_FALSE);
    (void)assign(THIRD, 0u, EMBED_FALSE);
    run_for(20000u);
    TEST_ASSERT_TRUE(has(SECOND) && has(THIRD));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, take_out(SECOND));
    run_for(1u);
    count++;
    TEST_ASSERT_EQUAL_UINT(count, adverts());
    TEST_ASSERT_EQUAL_UINT16(0u, lifetime(newest()));
    TEST_ASSERT_EQUAL_UINT8(1u, newest()[IDEMIP_IRDP_OFF_COUNT]);
    TEST_ASSERT_EQUAL_HEX32(SECOND, entry_at(newest(), 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, take_out(THIRD));
    run_for(1u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(count, adverts(), "no host knows a hidden address");
#endif
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, take_out(STATIC));
    run_for(1u);
    count++;
    TEST_ASSERT_EQUAL_UINT(count, adverts());
    TEST_ASSERT_EQUAL_UINT16(0u, lifetime(newest()));
    TEST_ASSERT_EQUAL_UINT8(1u, newest()[IDEMIP_IRDP_OFF_COUNT]);
    TEST_ASSERT_EQUAL_HEX32(STATIC, entry_at(newest(), 0u));
    TEST_ASSERT_EQUAL_HEX32(STATIC, source(newest()));
    run_for(2000000u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(count, adverts(), "the interface has no address");

    // sec 4.3 has the short intervals again for the first address that comes.
    (void)assign(STATIC, 0u, EMBED_TRUE);
    for (unsigned i = 0u; i < 20000u && !has(STATIC); i++)
    {
        run_for(1u);
    }
    run_for(FIRST_MS - 1u);
    TEST_ASSERT_EQUAL_UINT(count, adverts());
    run_for(1u + (2u * FIRST_MS));
    TEST_ASSERT_EQUAL_UINT(count + 3u, adverts());
#endif
}

// RFC 1256 sec 4.3: "it is recommended (but not required) that the router transmit a final multicast advertisement on
// the interface, identical to its previous transmission but with a Lifetime field of zero."
void test_a_router_that_ceases_sends_a_final_message(void)
{
#if IDEMIP_ENABLE_IRDP_ROUTER
    advertiser_up(EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, told(Ip4Config.cease));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, told(Ip4Config.advertise), "the final message waits");
    run_for(1u);
    TEST_ASSERT_EQUAL_UINT(4u, adverts());
    TEST_ASSERT_EQUAL_UINT16(0u, lifetime(newest()));
    TEST_ASSERT_EQUAL_HEX32(STATIC, entry_at(newest(), 0u));
    run_for(2000000u);
    TEST_ASSERT_EQUAL_UINT(4u, adverts());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, take_out(STATIC));
    run_for(1u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(4u, adverts(), "the hosts know no address of this router");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, told(Ip4Config.advertise));
    (void)assign(STATIC, 0u, EMBED_TRUE);
    run_for(20000u + FIRST_MS);
    TEST_ASSERT_GREATER_THAN_UINT(4u, adverts());
    TEST_ASSERT_EQUAL_UINT16(1800u, lifetime(newest()));

    // An address that goes at the same time is in the final message.
    const unsigned count = adverts();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, told(Ip4Config.cease));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, take_out(STATIC));
    run_for(1u);
    TEST_ASSERT_EQUAL_UINT(count + 1u, adverts());
    TEST_ASSERT_EQUAL_UINT16(0u, lifetime(newest()));
    TEST_ASSERT_EQUAL_HEX32(STATIC, entry_at(newest(), 0u));
#endif
}

// RFC 1256 sec 4.3 has an interface that comes back commence its messages as a new one.
//
// RFC 1256 sec 4.3: "the system must also join the all-routers IP multicast group on all interfaces on which the router
// supports IP multicast"
void test_a_router_starts_again_with_its_link(void)
{
#if IDEMIP_ENABLE_IRDP_ROUTER
    advertiser_up(EMBED_NULL);
    link_goes(EMBED_FALSE);
    run_for(2000000u);
    TEST_ASSERT_EQUAL_UINT(3u, adverts());
    TEST_ASSERT_FALSE(hears_group());
    link_goes(EMBED_TRUE);
    for (unsigned i = 0u; i < 20000u && !has(STATIC); i++)
    {
        run_for(1u);
    }
    TEST_ASSERT_TRUE(hears_group());
    run_for(FIRST_MS - 1u);
    TEST_ASSERT_EQUAL_UINT(3u, adverts());
    run_for(1u + (2u * FIRST_MS));
    TEST_ASSERT_EQUAL_UINT(6u, adverts());

    // A final message has no way out of an interface that is down.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, told(Ip4Config.cease));
    link_goes(EMBED_FALSE);
    run_for(1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, told(Ip4Config.advertise));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, told(Ip4Config.cease));
    link_goes(EMBED_TRUE);
    run_for(2000000u);
    TEST_ASSERT_EQUAL_UINT(6u, adverts());
#endif
}

// A message that finds no room in the send path goes when there is room. Each address that goes in that time is in one
// message.
void test_an_advertisement_waits_for_room(void)
{
#if IDEMIP_ENABLE_IRDP_ROUTER && IDEMIP_IP4_ADDRESSES == 3u
    router_up(EMBED_NULL);
    (void)assign(STATIC, 0u, EMBED_TRUE);
    (void)assign(SECOND, 0u, EMBED_FALSE);
    (void)assign(THIRD, 0u, EMBED_FALSE);
    link_goes(EMBED_TRUE);
    run_for(20000u);
    TEST_ASSERT_TRUE(has(STATIC) && has(SECOND) && has(THIRD));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, told(Ip4Config.advertise));
    g_room = 0u;
    run_for((IDEMIP_IRDP_INITIAL_COUNT * FIRST_MS) + 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, take_out(SECOND));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, take_out(THIRD));
    run_for(100u);
    TEST_ASSERT_EQUAL_UINT(0u, adverts());
    g_room = 1000u;
    run_for(100u);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_OUTPUT_DATAGRAMS + 1u, adverts());
    TEST_ASSERT_EQUAL_UINT16(0u, lifetime(newest()));
    TEST_ASSERT_EQUAL_UINT8(2u, newest()[IDEMIP_IRDP_OFF_COUNT]);
    TEST_ASSERT_EQUAL_HEX32(SECOND, entry_at(newest(), 0u));
    TEST_ASSERT_EQUAL_HEX32(THIRD, entry_at(newest(), 1u));
    // The next one has its own list.
    (void)assign(SECOND, 0u, EMBED_FALSE);
    run_for(20000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, take_out(SECOND));
    run_for(1u);
    TEST_ASSERT_EQUAL_UINT8(1u, newest()[IDEMIP_IRDP_OFF_COUNT]);
    TEST_ASSERT_EQUAL_HEX32(SECOND, entry_at(newest(), 0u));
#endif
}

// The caller binds the interface again, with no unit for the advertisements and then with it. The address stays.
//
// RFC 1256 sec 4.3: "the system must also depart from the all-routers IP multicast group on all interfaces on which the
// router supports IP multicast"
void test_a_router_that_becomes_a_host_leaves_the_group(void)
{
#if IDEMIP_ENABLE_IRDP_ROUTER
    advertiser_up(EMBED_NULL);
    embed_u8 *const router = conf()->bind_args.irdp_router;
    TEST_ASSERT_TRUE(hears_group());
    conf()->bind_args.irdp_router = EMBED_NULL;
    Ip4Config.bind(u.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, conf()->status);
    run_for(100u);
    TEST_ASSERT_FALSE(hears_group());
    TEST_ASSERT_TRUE(has(STATIC));
    conf()->bind_args.irdp_router = router;
    Ip4Config.bind(u.conf);
    run_for(100u);
    TEST_ASSERT_TRUE(hears_group());
#endif
}

// RFC 1256 sec 4.1 has the limited broadcast address for a link that has no IP multicast, and such a link has no group.
void test_a_link_with_no_multicast_has_a_broadcast(void)
{
#if IDEMIP_ENABLE_IRDP_ROUTER
    static const IrdpRouterCfg cfg = {.broadcast = EMBED_TRUE, .max_interval_s = 100u};
    advertiser_up(&cfg);
    TEST_ASSERT_FALSE(hears_group());
    TEST_ASSERT_EQUAL_HEX32(BROADCAST, destination(newest()));
    TEST_ASSERT_EQUAL_UINT16(300u, lifetime(newest()));
    ask(ASKER, BROADCAST);
    TEST_ASSERT_EQUAL_HEX8(0u, events());
#endif
}

// sec 4.1 has a range for each variable, and an interface with no router has no message.
void test_a_router_with_a_wrong_variable_is_refused(void)
{
#if IDEMIP_ENABLE_IRDP_ROUTER
    static const IrdpRouterCfg cfg = {.max_interval_s = IDEMIP_IRDP_MAX_INTERVAL_LEAST_S - 1u};
    router_up(EMBED_NULL);
    conf()->bind_args.irdp_cfg = &cfg;
    Ip4Config.bind(u.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, conf()->status);
    host_up(EMBED_FALSE, EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, told(Ip4Config.advertise));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, told(Ip4Config.cease));
    // The messages of a router with no group table go out, and it hears the solicitations of a broadcast.
    host_reset();
    router_up(EMBED_NULL);
    conf()->bind_args.igmp = EMBED_NULL;
    Ip4Config.bind(u.conf);
    (void)assign(STATIC, 0u, EMBED_TRUE);
    link_goes(EMBED_TRUE);
    run_for(20000u);
    TEST_ASSERT_FALSE(hears_group());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, told(Ip4Config.advertise));
    run_for(FIRST_MS);
    TEST_ASSERT_EQUAL_UINT(1u, adverts());
#endif
}

// The group table can have no place for the join. The router asks again, and its wait is over until the table takes it.
void test_a_join_waits_for_the_group_table(void)
{
#if IDEMIP_ENABLE_IRDP_ROUTER
    router_up(EMBED_NULL);
    link_goes(EMBED_TRUE);
    IgmpIo *const table = IDEMIP_IGMP_IO(u.igmp);
    do
    {
        table->group_args = (IgmpGroupArgs){.group = GROUP_OF_ROUTERS, .now_ms = g_now, .netif = 0u};
        Igmp.join(u.igmp);
    } while (table->status == IDEMIP_OK);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, table->status);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, told(Ip4Config.tick), "the link came");
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, told(Ip4Config.tick));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, told(Ip4Config.wait));
    TEST_ASSERT_EQUAL_UINT32(0u, conf()->until_ms);
    Igmp.leave(u.igmp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, told(Ip4Config.tick));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, told(Ip4Config.wait));
    TEST_ASSERT_NOT_EQUAL_UINT32(0u, conf()->until_ms);
#endif
}

// Each message of RFC 1256 has one reader. A host reads an advertisement, and a router reads a solicitation.
//
// RFC 1256 sec 5.2: "A host must silently discard any received Router Solicitation messages."
void test_a_message_with_no_reader_is_refused(void)
{
#if IDEMIP_ENABLE_IRDP_ROUTER && IDEMIP_ENABLE_IRDP_HOST
    static embed_u8 msg[IDEMIP_IRDP_HDR_LEN + IDEMIP_IRDP_ENTRY_BYTES];
    static const struct
    {
        const embed_u8 *given;
        embed_word len;
        embed_u8 type;
        embed_bool router;
    } rows[] = {{EMBED_NULL, EMBED_SIZEOF(msg), IDEMIP_IRDP_SOLICITATION, EMBED_TRUE},
                {msg, IDEMIP_IRDP_HDR_LEN - 1u, IDEMIP_IRDP_SOLICITATION, EMBED_TRUE},
                {msg, EMBED_SIZEOF(msg), IDEMIP_IRDP_ADVERTISEMENT, EMBED_TRUE},
                {msg, EMBED_SIZEOF(msg), IDEMIP_IRDP_SOLICITATION, EMBED_FALSE}};
    for (embed_word i = 0u; i < EMBED_SIZEOF(rows) / EMBED_SIZEOF(rows[0]); i++)
    {
        host_reset();
        if (rows[i].router)
        {
            router_up(EMBED_NULL);
        }
        else
        {
            discovery_up(EMBED_FALSE, EMBED_FALSE, EMBED_FALSE);
        }
        msg[0] = rows[i].type;
        conf()->router_args = (Ip4ConfigRouterArgs){.msg = rows[i].given, .len = rows[i].len, .now_ms = g_now};
        Ip4Config.router_in(u.conf);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, conf()->status);
    }
    // An ICMP message of another type is not of RFC 1256.
    advertise(200u, ROUTER, 600u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NO_PCB, IDEMIP_DISPATCH_IO(u.dispatch)->drop);
#endif
}

// RFC 3927 sec 2.6.2 has no router for a link-local address, so a router advertises none and withdraws none.
void test_a_router_does_not_advertise_a_link_local_address(void)
{
#if IDEMIP_ENABLE_IRDP_ROUTER
    host_up(EMBED_FALSE, EMBED_TRUE);
    conf()->bind_args.irdp_router = u.router;
    Ip4Config.bind(u.conf);
    link_goes(EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, told(Ip4Config.advertise));
    run_for(20000u);
    TEST_ASSERT_TRUE(IS_LINK_LOCAL(local()));
    (void)assign(STATIC, 0u, EMBED_TRUE);
    run_for(IDEMIP_IP4_CONFIG_LOCAL_KEEP_MS + 20000u);
    TEST_ASSERT_EQUAL_HEX32(0u, local());
    for (unsigned i = 0u; i < adverts(); i++)
    {
        TEST_ASSERT_EQUAL_UINT8(1u, advert(i)[IDEMIP_IRDP_OFF_COUNT]);
        TEST_ASSERT_EQUAL_HEX32(STATIC, entry_at(advert(i), 0u));
        TEST_ASSERT_EQUAL_UINT16(1800u, lifetime(advert(i)));
    }
#endif
}

// The mask has the neighbors of an address, so a new mask changes which routers a host knows. A mask that the interface
// refuses changes nothing.
void test_a_new_mask_changes_the_neighbors(void)
{
#if IDEMIP_ENABLE_IRDP_HOST
    discovery_up(EMBED_FALSE, EMBED_FALSE, EMBED_FALSE);
    (void)assign(STATIC, 0u, EMBED_TRUE);
    link_goes(EMBED_TRUE);
    run_for(20000u);
    advertise(IDEMIP_IRDP_ADVERTISEMENT, ROUTER, 600u);
    TEST_ASSERT_EQUAL_HEX32(ROUTER, way_out());
    conf()->addr_args.netmask = ~(STATIC & 0xFFu);
    Ip4Config.assign(u.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, conf()->status);
    TEST_ASSERT_EQUAL_HEX32(ROUTER, way_out());
    conf()->addr_args.netmask = 0xFFFFFFF8u;
    Ip4Config.assign(u.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, conf()->status);
    TEST_ASSERT_EQUAL_HEX32(0u, way_out());
#endif
}

// --- the entries -----------------------------------------------------------------

typedef void (*Entry)(embed_u8 *work);

static const Entry g_entry[] = {idemip_ip4_config_assign,    idemip_ip4_config_remove,  idemip_ip4_config_arp_in,
#if IDEMIP_ENABLE_UDP
                                idemip_ip4_config_release,   idemip_ip4_config_request, idemip_ip4_config_dhcp_in,
#if IDEMIP_ENABLE_DHCP4_INFORM
                                idemip_ip4_config_inform,
#endif
#endif
#if IDEMIP_ENABLE_IRDP_HOST || IDEMIP_ENABLE_IRDP_ROUTER
                                idemip_ip4_config_router_in,
#endif
#if IDEMIP_ENABLE_IRDP_ROUTER
                                idemip_ip4_config_advertise, idemip_ip4_config_cease,
#endif
                                idemip_ip4_config_tick,      idemip_ip4_config_wait};

void test_an_entry_refuses_a_borrow_that_is_not_ready(void)
{
    static embed_u8 arp[IDEMIP_ARP_LEN];
    Ip4Config.clear(EMBED_NULL);
    Ip4Config.bind(EMBED_NULL);
    host_up(EMBED_FALSE, EMBED_FALSE);
    for (unsigned pass = 0u; pass < 2u; pass++)
    {
        // First a borrow that no clear ran on, and then one that no bind ran on.
        EMBED_CALL(memor.set, MemoriaCfg, .dst = u.conf, .val = 0, .bytes = IDEMIP_IP4_CONFIG_BORROW);
        if (pass == 1u)
        {
            Ip4Config.clear(u.conf);
        }
        else
        {
            conf()->bind_args = (Ip4ConfigBindArgs){.netif = u.netif, .output = u.output};
            Ip4Config.bind(u.conf);
            TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, conf()->status);
        }
        conf()->addr_args.addr = STATIC;
        conf()->arp_args.packet = arp;
        for (unsigned i = 0u; i < EMBED_SIZEOF(g_entry) / EMBED_SIZEOF(g_entry[0]); i++)
        {
            g_entry[i](EMBED_NULL);
            conf()->status = IDEMIP_OK;
            g_entry[i](u.conf);
            TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, conf()->status);
        }
    }
}

void test_an_entry_refuses_what_it_cannot_use(void)
{
    static embed_u8 arp[IDEMIP_ARP_LEN];
    host_up(EMBED_FALSE, EMBED_FALSE);
    const Ip4ConfigBindArgs good = conf()->bind_args;
    for (unsigned i = 0u; i < 3u; i++)
    {
        conf()->bind_args = good;
        conf()->bind_args.netif = (i == 0u) ? EMBED_NULL : good.netif;
        conf()->bind_args.output = (i == 1u) ? EMBED_NULL : good.output;
        conf()->bind_args.index = (i == 2u) ? IDEMIP_NETIF_COUNT : 0u;
        Ip4Config.bind(u.conf);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, conf()->status);
    }
#if IDEMIP_ENABLE_IRDP_HOST
    Ip4Config.router_in(u.conf);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, conf()->status, "a host with no list");
    // The routers have to go to a routing table.
    conf()->bind_args = good;
    conf()->bind_args.irdp_host = u.irdp;
    conf()->bind_args.ip4_route = EMBED_NULL;
    Ip4Config.bind(u.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, conf()->status);
#endif
#if IDEMIP_ENABLE_TCP
    // The send unit of TCP goes with its TCBs.
    conf()->bind_args = good;
    conf()->bind_args.tcp_pcb = EMBED_NULL;
    Ip4Config.bind(u.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, conf()->status);
#endif
#if IDEMIP_ENABLE_UDP
    // RFC 2131 sec 4.1 has the BROADCAST bit of a client that hears no unicast.
    conf()->bind_args = good;
    conf()->bind_args.dhcp4 = u.dhcp;
    g_dhcp_cfg.broadcast = EMBED_FALSE;
    Ip4Config.bind(u.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, conf()->status);
    g_dhcp_cfg.broadcast = EMBED_TRUE;
    g_dhcp_cfg.netif = 1u;
    Ip4Config.bind(u.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, conf()->status);
    IDEMIP_DHCP4_IO(u.dhcp)->bind_args.cfg = EMBED_NULL;
    Ip4Config.bind(u.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, conf()->status);
    // With no client there is no lease to give back or to ask for.
    Ip4Config.release(u.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, conf()->status);
    Ip4Config.request(u.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, conf()->status);
#if IDEMIP_ENABLE_DHCP4_INFORM
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, inform());
#endif
#endif
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, assign(0u, 0u, EMBED_TRUE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, take_out(0u));
    conf()->arp_args.packet = EMBED_NULL;
    Ip4Config.arp_in(u.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, conf()->status);
    // A packet of another protocol than IPv4 is for no address.
    link_goes(EMBED_TRUE);
    (void)assign(STATIC, 0u, EMBED_TRUE);
    run_for(20000u);
    conf()->arp_args.packet = arp;
    Ip4Config.arp_in(u.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, conf()->status);
    TEST_ASSERT_TRUE(has(STATIC));
}
