// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Two hosts on one link, and a router that the suite plays. Each host is a whole receive path, send path, Neighbor
// Discovery and tick. The suite moves frames and reads the clock. It takes no decision of Neighbor Discovery.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/udp/udp.h"
#include "src/udp/udp_defines.h"
#include "src/udp/udp_out.h"
#include "src/udp/udp_pcb.h"
#include "test/support/nd_host.h"

void setUp(void)
{
    hosts_reset();
}

void tearDown(void)
{
    // Each borrow goes back with the pool of the case.
}

// --- the link-local address --------------------------------------------------

// RFC 4862 sec 5.4.2: "Before sending a Neighbor Solicitation, an interface MUST join the all-nodes multicast address
// and the solicited-node multicast address of the tentative address." The Report of the join goes first.
//
// RFC 4861 sec 4.3: "MUST NOT be included when the source IP address is the unspecified address."
// RFC 8504 sec 6.3: "All nodes MUST implement Duplicate Address Detection."
// RFC 3971 sec 5.3.2: "MUST be selected so that the length of the nonce option is a multiple of 8 octets."
void test_an_interface_that_comes_up_tests_its_link_local_address(void)
{
    hosts_up(1u);
    const Packet *const p = next_test(0u);
    const embed_u8 *const msg = icmp_of(p);
    const embed_u8 *const target = msg + IDEMIP_ICMP6_OFF_NS_TARGET;
    Addr6 group;
    idemip_ip6_addr_solicited(group, target);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_unspecified, idemip_ip6_src(ip_of(p)), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(group, idemip_ip6_dst(ip_of(p)), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT8(255u, idemip_ip6_hop_limit(ip_of(p)));
    TEST_ASSERT_EQUAL_HEX8(0xFEu, target[0]);
    TEST_ASSERT_EQUAL_HEX8(0x80u, target[1]);
    TEST_ASSERT_TRUE(p->at - START <= IDEMIP_ND6_MAX_RTR_SOLICITATION_DELAY_MS);
    const Packet *const report = sent(0u, 143u, 0u);
    TEST_ASSERT_NOT_NULL_MESSAGE(report, "no Report of the group came");
    TEST_ASSERT_TRUE_MESSAGE(report < p, "the solicitation came before the Report");
    TEST_ASSERT_TRUE(in_group(0u, target));
#if IDEMIP_ENABLE_ND6_ENHANCED_DAD
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_ND_OPT_NONCE, msg[IDEMIP_ICMP6_NS_HDR_LEN]);
    TEST_ASSERT_EQUAL_UINT8(1u, msg[IDEMIP_ICMP6_NS_HDR_LEN + 1u]);
#endif
    // The address is tentative for RetransTimer after the solicitation, and then it is the one of the interface.
    const embed_u32 at = p->at;
    run_for(at + IDEMIP_ND6_RETRANS_TIMER_MS - 1u - g_now);
    TEST_ASSERT_NULL(link_local(0u));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(target, address(0u, 0xFEu, IDEMIP_NETIF_ADDR6_TENTATIVE, 0u), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8(0u, events(0u));
    run_for(1u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(target, link_local(0u), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_NDP_EV_ADDRESS, events(0u));
    TEST_ASSERT_EQUAL_UINT(1u, count(0u, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT));
}

// RFC 4861 sec 6.3.7 has the Router Solicitation go to all routers from an address of the interface or from the
// unspecified one, and sec 4.1 has no Source Link-Layer Address with the second.
//
// RFC 4861 sec 4.1: "MUST NOT be included if the Source Address is the unspecified address."
// RFC 4861 sec 4.1: "Otherwise, it SHOULD be included on link layers that have addresses."
// RFC 4861 sec 6.3.7: "The Source Link-Layer Address option SHOULD be set to the host's link-layer address, if the IP
// source address is not the unspecified address."
// RFC 8504 sec 5.4: "Hosts MUST support the sending of Router Solicitations and the receiving of Router Advertisements
// (RAs)."
// RFC 7084 sec 4.2: "The IPv6 CE router MUST generate a link-local address and finish Duplicate Address Detection
// according to [RFC4862] prior to sending any Router Solicitations on the interface."
// RFC 7084 sec 4.2: "The source address used in the subsequent Router Solicitation MUST be the link-local address on
// the WAN interface."
// RFC 4429 sec 3.2: "A node MUST NOT send a Router Solicitation with a SLLAO from an Optimistic Address."
// RFC 4429 sec 3.2: "Router Solicitations SHOULD be sent from a non-Optimistic or the Unspecified Address".
void test_a_host_asks_for_a_router(void)
{
    hosts_up(1u);
    run_for(20000u);
    unsigned named = 0u;
    const unsigned asked = count(0u, (embed_u8)IDEMIP_ICMP6_ROUTER_SOLICIT);
    TEST_ASSERT_GREATER_OR_EQUAL_UINT(2u, asked);
    for (unsigned i = 0u; i < asked; i++)
    {
        const Packet *const p = sent(0u, (embed_u8)IDEMIP_ICMP6_ROUTER_SOLICIT, i);
        const embed_u8 *const ip = ip_of(p);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_all_routers, idemip_ip6_dst(ip), IDEMIP_IP6_ADDR_LEN);
        TEST_ASSERT_EQUAL_UINT8(255u, idemip_ip6_hop_limit(ip));
        if (idemip_bytes_eq(idemip_ip6_src(ip), g_unspecified, IDEMIP_IP6_ADDR_LEN))
        {
            TEST_ASSERT_EQUAL_UINT16(IDEMIP_ICMP6_RS_HDR_LEN, idemip_ip6_payload_len(ip));
            continue;
        }
        named++;
        const embed_u8 *const option = icmp_of(p) + IDEMIP_ICMP6_RS_HDR_LEN;
        TEST_ASSERT_EQUAL_HEX8_ARRAY(link_local(0u), idemip_ip6_src(ip), IDEMIP_IP6_ADDR_LEN);
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_ND_OPT_SLLA, option[0]);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_mac[0], option + 2, IDEMIP_MAC_LEN);
    }
    TEST_ASSERT_NOT_EQUAL_UINT(0u, named);
}

// A link that gives a host its own solicitations back has the nonce of RFC 7527 to tell them from those of another one.
//
// RFC 8504 sec 6.3: "Nodes SHOULD implement this behavior where such detection is beneficial."
void test_a_solicitation_that_comes_back_is_no_duplicate(void)
{
#if IDEMIP_ENABLE_ND6_ENHANCED_DAD
    g_echo = EMBED_TRUE;
    hosts_up(1u);
    const embed_u8 *const target = icmp_of(next_test(0u)) + IDEMIP_ICMP6_OFF_NS_TARGET;
    run_for(3000u);
    // sec 4.1 sends more of them while they come back.
    TEST_ASSERT_GREATER_THAN_UINT(1u, count(0u, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT));
    TEST_ASSERT_NULL(link_local(0u));
    g_echo = EMBED_FALSE;
    run_for(10000u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(target, link_local(0u), IDEMIP_IP6_ADDR_LEN);
#else
    TEST_IGNORE_MESSAGE("the build has no Enhanced Duplicate Address Detection");
#endif
}

// RFC 7217 sec 6: a duplicate gets a new identifier, and the number of tries has a limit.
//
// RFC 4861 sec 7.2.1: "When a multicast-capable interface becomes enabled, the node MUST join the all-nodes multicast
// address on that interface, as well as the solicited-node multicast address corresponding to each of the IP addresses
// assigned to the interface."
// RFC 8504 sec 6.3: "nodes follow the procedure in [RFC7217] to generate SLAAC-based addresses, rather than use
// [RFC4862]."
//
// RFC 4862 sec 5.4.5: "the node SHOULD log a system management error."
// RFC 7217 sec 5: "IPv6 implementations conforming to this specification MUST generate Interface Identifiers using the
// algorithm specified in this section". RFC 7217 sec 5: "The method specified in this document MUST be employed for
// generating the Interface Identifiers with SLAAC for all the stable addresses, including IPv6 global, link-local, and
// unique-local addresses." RFC 7217 sec 5: "It MUST be initialized to 0, and incremented by 1 for each new tentative
// address that is configured as a result of a DAD conflict." RFC 7217 sec 6: "it SHOULD resolve the address conflict by
// trying a new tentative address". RFC 7217 sec 6: "Hosts SHOULD try at least IDGEN_RETRIES (see Section 7) tentative
// addresses if DAD fails for successive generated addresses". RFC 7217 sec 6: "hosts MUST NOT automatically fall back
// to employing other algorithms for generating Interface Identifiers."
void test_a_duplicate_address_gets_a_new_identifier(void)
{
    hosts_up(1u);
    Addr6 seen[IDEMIP_IID_IDGEN_RETRIES + 1u];
    const unsigned tries = IDEMIP_IID_IDGEN_RETRIES + 1u;
    for (unsigned i = 0u; i < tries; i++)
    {
        const embed_u8 *const target = icmp_of(next_test(i)) + IDEMIP_ICMP6_OFF_NS_TARGET;
        keep(seen[i], target);
        for (unsigned j = 0u; j < i; j++)
        {
            TEST_ASSERT_FALSE(idemip_bytes_eq(seen[j], seen[i], IDEMIP_IP6_ADDR_LEN));
        }
        TEST_ASSERT_TRUE(in_group(0u, seen[i]));
        // Another node has the address, and says so.
        answer(seen[i], IDEMIP_ICMP6_NA_FLAG_O, g_mac[ROUTER]);
        tell(seen[i], g_all_nodes);
        run_for(1u);
        TEST_ASSERT_NULL(address(0u, 0xFEu, IDEMIP_NETIF_ADDR6_TENTATIVE, 0u));
        const embed_u8 end = (i + 1u == tries) ? IDEMIP_NDP_EV_FAILED : 0u;
        TEST_ASSERT_EQUAL_HEX8(IDEMIP_NDP_EV_DUPLICATE | end, events(0u));
        run_for(20u);
        TEST_ASSERT_FALSE_MESSAGE(in_group(0u, seen[i]), "the group of the duplicate is still there");
    }
    run_for(9000u);
    TEST_ASSERT_EQUAL_UINT(tries, count(0u, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT));
    TEST_ASSERT_NULL(link_local(0u));
}

// RFC 4862 sec 5.4.3: a solicitation of another node that tests the same address makes it a duplicate for both.
//
// RFC 4890 sec 4.1: "Node implementations must accept these messages delivered locally on a link"
void test_a_test_of_the_same_address_by_another_node_is_a_duplicate(void)
{
    hosts_up(1u);
    Addr6 target;
    keep(target, icmp_of(next_test(0u)) + IDEMIP_ICMP6_OFF_NS_TARGET);
    Addr6 group;
    idemip_ip6_addr_solicited(group, target);
    // One that asks for the hardware address of a tentative address gets no answer and changes nothing.
    solicitation(target, g_mac[ROUTER]);
    tell(g_router, group);
    run_for(1u);
    TEST_ASSERT_EQUAL_UINT(0u, count(0u, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_ADVERT));
    TEST_ASSERT_NOT_NULL(address(0u, 0xFEu, IDEMIP_NETIF_ADDR6_TENTATIVE, 0u));
    solicitation(target, EMBED_NULL);
    tell(g_unspecified, group);
    run_for(1u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_NDP_EV_DUPLICATE, events(0u));
    TEST_ASSERT_EQUAL_UINT(0u, count(0u, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_ADVERT));
    run_for(6000u);
    TEST_ASSERT_NOT_NULL(link_local(0u));
    TEST_ASSERT_FALSE(idemip_bytes_eq(target, link_local(0u), IDEMIP_IP6_ADDR_LEN));
}

// RFC 4862 sec 5.4.5: a duplicate that comes from the hardware address turns IPv6 off on the interface.
// RFC 7217 sec 5: "SHOULD provide the means for a system administrator to enable or disable the use of this algorithm
// for generating Interface Identifiers."
void test_a_duplicate_hardware_address_turns_the_interface_off(void)
{
    g_config[0].iid = g_msg;
    hosts_up(1u);
    static const Addr6 eui = {0xFEu, 0x80u, [8] = 0u, [11] = 0xFFu, [12] = 0xFEu, [15] = 0x0Au};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(eui, icmp_of(next_test(0u)) + IDEMIP_ICMP6_OFF_NS_TARGET, IDEMIP_IP6_ADDR_LEN);
    answer(eui, IDEMIP_ICMP6_NA_FLAG_O, g_mac[ROUTER]);
    tell(eui, g_all_nodes);
    run_for(1u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_NDP_EV_DUPLICATE | IDEMIP_NDP_EV_DISABLED, events(0u));
    run_for(100u);
    const unsigned frames = g_logged;
    advertise_prefix(1000u, 1000u);
    run_for(9000u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(frames + 1u, g_logged, "the interface still sends");
    TEST_ASSERT_NULL(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_TENTATIVE, 0u));
    TEST_ASSERT_NULL(global(0u));
}

// The probe is the only test of an address, so a ring with no room delays it and does not lose it.
void test_a_full_ring_does_not_lose_the_test(void)
{
    hosts_up(1u);
    g_host[0].room = 0u;
    run_for(4000u);
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    TEST_ASSERT_NULL_MESSAGE(link_local(0u), "an address that no node heard of is in use");
    g_host[0].room = 1000u;
    const embed_u32 at = next_test(0u)->at;
    run_for(IDEMIP_ND6_RETRANS_TIMER_MS + 100u);
    TEST_ASSERT_TRUE(at - START >= 4000u);
    TEST_ASSERT_NOT_NULL(link_local(0u));
}

// --- two neighbors -----------------------------------------------------------

// RFC 4861 sec 7.2: the sender asks, the target answers, and the packet that waited goes.
//
// RFC 4861 sec 4.4: "This option MUST be included on link layers that have addresses when responding to multicast
// solicitations."
// RFC 4861 sec 4.4: "The option MUST be included for multicast solicitations in order to avoid infinite Neighbor
// Solicitation 'recursion' when the peer node does not have a cache entry to return a Neighbor Advertisements message."
// RFC 4861 sec 7.2.3: "the recipient SHOULD create or update the Neighbor Cache entry for the IP Source Address of the
// solicitation."
// RFC 4861 sec 7.2.4: "If the solicitation's IP Destination Address is a multicast address, the Target Link-Layer
// option MUST be included in the advertisement."
// RFC 4861 sec 7.2.4: "Otherwise, the Override flag SHOULD be set to one."
// RFC 4861 sec 7.2.4: "Otherwise, the node MUST set the Solicited flag to one and unicast the advertisement to the
// Source Address of the solicitation."
// RFC 8504 sec 5.1: "All conformant IPv6 implementations MUST be capable of sending and receiving IPv6 packets;
// forwarding functionality MAY be supported."
// RFC 8504 sec 5.4: "Neighbor Discovery MUST be supported with the noted exceptions below."
// RFC 8504 sec 5.4: "All nodes MUST support the sending and receiving of Neighbor Solicitation (NS) and Neighbor
// Advertisement (NA) messages."
void test_two_hosts_find_each_other(void)
{
    hosts_up(2u);
    run_for(4000u);
    Addr6 peer;
    Addr6 own;
    keep(peer, link_local(1u));
    keep(own, link_local(0u));
    TEST_ASSERT_FALSE(idemip_bytes_eq(peer, own, IDEMIP_IP6_ADDR_LEN));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_data(0u, peer, own));
    run_for(5u);
    TEST_ASSERT_EQUAL_UINT(1u, g_host[1].got);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(own, g_host[1].from, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, neighbor(0u, peer)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_REACHABLE, neighbor(0u, peer)->state);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_mac[1], neighbor(0u, peer)->lladdr, IDEMIP_MAC_LEN);
    // sec 7.2.3: the target learns of the one that asks, as STALE.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, neighbor(1u, own)->status);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_mac[0], neighbor(1u, own)->lladdr, IDEMIP_MAC_LEN);
    // sec 7.2.4: the answer to a solicitation of a group has the option and the flags S and O.
    const Packet *const p = sent(1u, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_ADVERT, 0u);
    TEST_ASSERT_NOT_NULL(p);
    const embed_u8 *const msg = icmp_of(p);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_ICMP6_NA_FLAG_S | IDEMIP_ICMP6_NA_FLAG_O, msg[IDEMIP_ICMP6_OFF_NA_FLAGS]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(own, idemip_ip6_dst(ip_of(p)), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(peer, idemip_ip6_src(ip_of(p)), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT8(255u, idemip_ip6_hop_limit(ip_of(p)));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_ND_OPT_TLLA, msg[IDEMIP_ICMP6_NA_HDR_LEN]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_mac[1], msg + IDEMIP_ICMP6_NA_HDR_LEN + 2u, IDEMIP_MAC_LEN);
}

// RFC 4861 sec 7.2.4: "If the source of the solicitation is the unspecified address, the node MUST set the Solicited
// flag to zero and multicast the advertisement to the all-nodes address."
//
// RFC 4861 sec 4.4: "It MUST NOT be set in multicast advertisements or in unsolicited unicast advertisements."
// RFC 4861 sec 7.2.3: "If the Source Address is the unspecified address, the node MUST NOT create or update the
// Neighbor Cache entry."
// RFC 8504 sec 5.4: "all nodes MUST respond to unicast Neighbor Solicitation (NS) messages."
void test_the_owner_defends_its_address(void)
{
    hosts_up(1u);
    run_for(4000u);
    Addr6 group;
    idemip_ip6_addr_solicited(group, link_local(0u));
    solicitation(link_local(0u), EMBED_NULL);
    tell(g_unspecified, group);
    run_for(2u);
    const Packet *const p = sent(0u, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_ADVERT, 0u);
    TEST_ASSERT_NOT_NULL(p);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_ICMP6_NA_FLAG_O, icmp_of(p)[IDEMIP_ICMP6_OFF_NA_FLAGS]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_all_nodes, idemip_ip6_dst(ip_of(p)), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, neighbor(0u, g_unspecified)->status);
    // RFC 4862 sec 5.4.4 (2): an advertisement for an address that the interface has says that another node has it too.
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_NDP_EV_ADDRESS, events(0u));
    answer(link_local(0u), IDEMIP_ICMP6_NA_FLAG_O, g_mac[ROUTER]);
    tell(link_local(0u), g_all_nodes);
    run_for(1u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_NDP_EV_DUPLICATE, events(0u));
    TEST_ASSERT_NOT_NULL(link_local(0u));
}

// RFC 4861 sec 7.1.1 and sec 7.1.2 have a node discard each of these. The good one of each pair is the control.
// RFC 4861 sec 7.1.2: "A node MUST silently discard any received Neighbor Advertisement messages that do not satisfy
// all of the following validity checks".
//
// RFC 4861 sec 4.3: "It MUST NOT be a multicast address."
// RFC 4861 sec 4.4: "The Target Address MUST NOT be a multicast address."
// RFC 4861 sec 7.2.3: "A valid Neighbor Solicitation that does not meet any of the following requirements MUST be
// silently discarded:"
// RFC 4861 sec 7.2.3: "If an entry does not already exist, the node SHOULD create a new one and set its reachability
// state to STALE as specified in Section 7.3.3."
//
// RFC 4862 sec 5.4.1: "A node MUST silently discard any Neighbor Solicitation or Advertisement message that does not
// pass the validity checks specified in [RFC4861]."
void test_a_message_that_is_not_valid_changes_nothing(void)
{
    static const Addr6 peer = {0xFEu, 0x80u, [15] = 0x77u};
    static const Addr6 other = {0xFEu, 0x80u, [15] = 0x78u};
    hosts_up(1u);
    run_for(4000u);
    Addr6 own;
    Addr6 group;
    keep(own, link_local(0u));
    idemip_ip6_addr_solicited(group, own);
    const embed_u8 na = (embed_u8)IDEMIP_ICMP6_NEIGHBOR_ADVERT;
    // A solicitation from the unspecified address that goes to the target itself, and one with the option.
    solicitation(own, EMBED_NULL);
    tell(g_unspecified, own);
    solicitation(own, g_mac[ROUTER]);
    tell(g_unspecified, group);
    // A target that is a group.
    solicitation(g_all_nodes, g_mac[ROUTER]);
    tell(peer, own);
    deliver_wire();
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_HEADER, IDEMIP_DISPATCH_IO(g_host[0].u.dispatch)->drop);
    // One that a router forwarded.
    solicitation(own, g_mac[ROUTER]);
    tell_from(peer, own, 254u);
    // One about an address that this host does not have.
    solicitation(other, g_mac[ROUTER]);
    tell(peer, own);
    run_for(3u);
    TEST_ASSERT_EQUAL_UINT(0u, count(0u, na));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, neighbor(0u, peer)->status);
    solicitation(own, g_mac[ROUTER]);
    tell(peer, own);
    run_for(3u);
    TEST_ASSERT_EQUAL_UINT(1u, count(0u, na));
    // RFC 4861 sec 7.3.3: the answer went to a STALE neighbor, so its state is DELAY.
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_DELAY, neighbor(0u, peer)->state);
    // An advertisement to a group with the Solicited flag, and one about a group.
    answer(peer, (embed_u8)(IDEMIP_ICMP6_NA_FLAG_S | IDEMIP_ICMP6_NA_FLAG_O), g_mac[1]);
    tell(peer, g_all_nodes);
    answer(g_all_nodes, IDEMIP_ICMP6_NA_FLAG_O, g_mac[1]);
    tell(peer, own);
    // One that a router forwarded, which would change the hardware address.
    answer(peer, IDEMIP_ICMP6_NA_FLAG_O, g_mac[1]);
    tell_from(peer, own, 254u);
    // sec 7.2.5: "If no entry exists, the advertisement SHOULD be silently discarded."
    answer(other, IDEMIP_ICMP6_NA_FLAG_O, g_mac[1]);
    tell(other, own);
    run_for(1u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_mac[ROUTER], neighbor(0u, peer)->lladdr, IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, neighbor(0u, other)->status);
    answer(peer, (embed_u8)(IDEMIP_ICMP6_NA_FLAG_S | IDEMIP_ICMP6_NA_FLAG_O), g_mac[1]);
    tell(peer, own);
    run_for(1u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_mac[1], neighbor(0u, peer)->lladdr, IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_REACHABLE, neighbor(0u, peer)->state);
}

// --- a router ----------------------------------------------------------------

// RFC 4861 sec 6.3.4 and RFC 4862 sec 5.5.3: the advertisement gives the router, the parameters and the address.
//
// RFC 4861 sec 7.2.1: "When a multicast-capable interface becomes enabled, the node MUST join the all-nodes multicast
// address on that interface, as well as the solicited-node multicast address corresponding to each of the IP addresses
// assigned to the interface."
// RFC 4861 sec 7.2.6: "The Solicited flag MUST be set to zero, in order to avoid confusing the Neighbor Unreachability
// Detection algorithm."
// RFC 4861 sec 7.2.6: "If the node is a router, it MUST set the Router flag to one; otherwise, it MUST set it to zero."
// RFC 8504 sec 5.4: "Hosts MUST support Router Discovery functionality."
// RFC 8504 sec 5.4: "Hosts MUST support Prefix Discovery."
// RFC 8504 sec 6.3: "Hosts MUST support IPv6 Stateless Address Autoconfiguration."
// RFC 8504 sec 5.4: "Hosts MUST support the sending of Router Solicitations and the receiving of Router Advertisements
// (RAs)."
// RFC 7084 sec 4.2: "the IPv6 CE router MUST use Router Discovery as specified in [RFC4861] to discover a default
// router(s) and install a default route(s) in its routing table with the discovered router's address as the next hop."
void test_a_router_advertisement_configures_a_host(void)
{
    hosts_up(1u);
    run_for(4000u);
    (void)events(0u);
    advertisement(1800u, 0u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + IDEMIP_ICMP6_OFF_RA_RETRANS, .val = 500u,
               .width = MMGR_ENDIAN_32);
    option_prefix(g_net, PREFIX_LA, 86400u, 14400u);
    g_msg[g_msg_len] = IDEMIP_ICMP6_ND_OPT_MTU;
    g_msg[g_msg_len + 1u] = 1u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = &g_msg[g_msg_len + 4u], .val = 1400u, .width = MMGR_ENDIAN_32);
    g_msg_len += 8u;
    tell(g_router, g_all_nodes);
    const embed_u32 told = g_now;
    run_for(1u);
    Addr6 own;
    keep(own, address(0u, 0x20u, IDEMIP_NETIF_ADDR6_TENTATIVE, 0u));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_net, own, 8u);
    run_for(2000u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(own, global(0u), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_NDP_EV_ADDRESS, events(0u));
    // RFC 4862 sec 5.4.2: a delay, since the advertisement went to a group.
    const Packet *const p = sent(0u, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT, 1u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(own, icmp_of(p) + IDEMIP_ICMP6_OFF_NS_TARGET, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_TRUE(p->at - told > 1u && p->at - told <= IDEMIP_ND6_MAX_RTR_SOLICITATION_DELAY_MS);
#if IDEMIP_ENABLE_ND6_GRATUITOUS_NA
    // RFC 9131 sec 6.1.2: the routers hear of the new address, with the Override flag at zero.
    const Packet *const na = sent(0u, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_ADVERT, 0u);
    TEST_ASSERT_NOT_NULL(na);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_all_routers, idemip_ip6_dst(ip_of(na)), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(own, idemip_ip6_src(ip_of(na)), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8(0u, icmp_of(na)[IDEMIP_ICMP6_OFF_NA_FLAGS]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_mac[0], icmp_of(na) + IDEMIP_ICMP6_NA_HDR_LEN + 2u, IDEMIP_MAC_LEN);
#endif
    (void)path_to(0u, g_far);
    const OutputIo *const out = IDEMIP_OUTPUT_IO(g_host[0].u.output);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_router, out->path.next_hop6, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(own, out->path.src6, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT8(33u, out->path.hop_limit);
    TEST_ASSERT_EQUAL_UINT16(1400u, out->path.mtu);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_mac[ROUTER], neighbor(0u, g_router)->lladdr, IDEMIP_MAC_LEN);
    TEST_ASSERT_TRUE(neighbor(0u, g_router)->is_router);
    // sec 6.3.7: with a router there, the host stops asking.
    const unsigned asked = count(0u, (embed_u8)IDEMIP_ICMP6_ROUTER_SOLICIT);
    run_for(60000u);
    TEST_ASSERT_EQUAL_UINT(asked, count(0u, (embed_u8)IDEMIP_ICMP6_ROUTER_SOLICIT));
    // A lifetime of zero takes the router away.
    advertisement(0u, 0u);
    tell(g_router, g_all_nodes);
    run_for(1u);
    (void)path_to(0u, g_far);
    TEST_ASSERT_FALSE(idemip_bytes_eq(g_router, out->path.next_hop6, IDEMIP_IP6_ADDR_LEN) && out->status == IDEMIP_OK);
}

// RFC 4861 sec 6.1.2 has a host discard an advertisement from an address that is not link-local, and one that a router
// forwarded.
void test_an_advertisement_that_is_not_valid_configures_nothing(void)
{
    hosts_up(1u);
    run_for(4000u);
    advertisement(1800u, 0u);
    option_prefix(g_net, PREFIX_LA, 1000u, 1000u);
    tell(g_far, g_all_nodes);
    tell_from(g_router, g_all_nodes, 64u);
    run_for(3000u);
    TEST_ASSERT_NULL(global(0u));
    tell(g_router, g_all_nodes);
    run_for(3000u);
    TEST_ASSERT_NOT_NULL(global(0u));
}

// RFC 4862 sec 5.5.4: an address goes from preferred to deprecated and then away.
//
// RFC 4861 sec 7.2.1: "In such cases the node MUST join and leave the solicited-node multicast address corresponding to
// the new and old addresses, respectively."
void test_the_lifetimes_of_an_address_end(void)
{
    hosts_up(1u);
    run_for(4000u);
    advertise_prefix(9000u, 60u);
    run_for(3000u);
    TEST_ASSERT_NOT_NULL(global(0u));
    Addr6 own;
    keep(own, global(0u));
    run_for(56000u);
    TEST_ASSERT_NOT_NULL(global(0u));
    run_for(2000u);
    TEST_ASSERT_NULL(global(0u));
    TEST_ASSERT_NOT_NULL(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_DEPRECATED, 0u));
    // A new advertisement makes the same address preferred again.
    advertise_prefix(9000u, 60u);
    run_for(1u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(own, global(0u), IDEMIP_IP6_ADDR_LEN);
    (void)events(0u);
    run_for(8998000u);
    TEST_ASSERT_TRUE(in_group(0u, own));
    TEST_ASSERT_EQUAL_HEX8(0u, events(0u));
    run_for(3000u);
    TEST_ASSERT_NULL(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_DEPRECATED, 0u));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_NDP_EV_REMOVED, events(0u));
    TEST_ASSERT_FALSE(in_group(0u, own));
}

// RFC 8981 sec 3.6: "existing temporary addresses for the corresponding interface MUST be removed, and new temporary
// addresses MUST be generated for use on the new link,"
//
// The host cannot tell another link from the same one, so each link that comes back is a new one. The stable address
// stays.
void test_a_link_that_comes_back_has_new_temporary_addresses(void)
{
    static const embed_u16 flags[2] = {(embed_u16)IDEMIP_NETIF_FLAG_LINK_UP, (embed_u16)IDEMIP_NETIF_FLAG_UP};
    g_config[0].flag.temporary = EMBED_TRUE;
    hosts_up(1u);
    run_for(4000u);
    advertise_prefix(90000u, 90000u);
    run_for(4000u);
    for (unsigned i = 0u; i < 2u; i++)
    {
        Addr6 stable;
        Addr6 before;
        Addr6 after;
        keep(stable, address(0u, 0x20u, IDEMIP_NETIF_ADDR6_PREFERRED, 0u));
        (void)path_to(0u, g_far);
        keep(before, IDEMIP_OUTPUT_IO(g_host[0].u.output)->path.src6);
        TEST_ASSERT_FALSE(idemip_bytes_eq(stable, before, IDEMIP_IP6_ADDR_LEN));
        set_flags(0u, 0u, flags[i]);
        run_for(1000u);
        g_logged = 0u;
        set_flags(0u, flags[i], 0u);
        run_for(3000u);
        advertise_prefix(90000u, 90000u);
        run_for(4000u);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(stable, address(0u, 0x20u, IDEMIP_NETIF_ADDR6_PREFERRED, 0u), IDEMIP_IP6_ADDR_LEN);
        TEST_ASSERT_NULL_MESSAGE(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_PREFERRED, 2u), "the old address is there too");
        (void)path_to(0u, g_far);
        keep(after, IDEMIP_OUTPUT_IO(g_host[0].u.output)->path.src6);
        TEST_ASSERT_FALSE(idemip_bytes_eq(stable, after, IDEMIP_IP6_ADDR_LEN));
        TEST_ASSERT_FALSE_MESSAGE(idemip_bytes_eq(before, after, IDEMIP_IP6_ADDR_LEN),
                                  "the two links have the same temporary address");
    }
}

// RFC 8981 sec 3.4: a temporary address with a random identifier stands beside the stable one, and a new one comes
// before the old one is deprecated.
//
// RFC 8504 sec 6.4: "RFC 4941 SHOULD be supported."
// RFC 8504 sec 6.4: "devices implementing this specification MUST provide a way for the end user to explicitly enable
// or disable the use of such temporary addresses."
// RFC 8981 sec 3.4: "the host SHOULD create a new temporary address for such prefix."
// RFC 8981 sec 3.6: "Hosts following this specification SHOULD generate new temporary addresses over time."
// RFC 8981 sec 3.6: "When the preferred lifetime expires, a new temporary address MUST be generated using the algorithm
// specified in Section 3.4"
void test_a_temporary_address_has_a_successor(void)
{
    g_config[0].flag.temporary = EMBED_TRUE;
    hosts_up(1u);
    run_for(4000u);
    advertise_prefix(2592000u, 604800u);
    run_for(4000u);
    Addr6 first;
    Addr6 second;
    keep(first, address(0u, 0x20u, IDEMIP_NETIF_ADDR6_PREFERRED, 0u));
    const embed_u8 *const found = address(0u, 0x20u, IDEMIP_NETIF_ADDR6_PREFERRED, 1u);
    TEST_ASSERT_NOT_NULL_MESSAGE(found, "there is one address of the prefix");
    keep(second, found);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(first, second, 8u);
    TEST_ASSERT_FALSE(idemip_bytes_eq(first, second, IDEMIP_IP6_ADDR_LEN));
    TEST_ASSERT_NULL(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_PREFERRED, 2u));
    // RFC 6724 rule 7 has the temporary one as the source.
    (void)path_to(0u, g_far);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(second, IDEMIP_OUTPUT_IO(g_host[0].u.output)->path.src6, IDEMIP_IP6_ADDR_LEN);
    // The preferred lifetime is a day at most.
    g_logged = 0u;
    for (unsigned hour = 0u; hour < 25u; hour++)
    {
        run_for(3600000u);
        g_logged = 0u;
        TEST_ASSERT_NOT_NULL_MESSAGE(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_PREFERRED, 1u), "no temporary address");
    }
    (void)path_to(0u, g_far);
    TEST_ASSERT_FALSE(idemip_bytes_eq(second, IDEMIP_OUTPUT_IO(g_host[0].u.output)->path.src6, IDEMIP_IP6_ADDR_LEN));
}

// RFC 4862 sec 5.5: "Creation of global addresses as described in this section SHOULD be locally configurable."
// RFC 4862 sec 5.5: "However, the processing described below MUST be enabled by default."
void test_a_host_can_make_no_address_of_a_prefix(void)
{
    for (unsigned off = 0u; off < 2u; off++)
    {
        setUp();
        // The bind arguments that a caller leaves at zero have the creation on.
        g_config[0].flag.no_autoconf = (embed_bool)(off != 0u);
        hosts_up(1u);
        run_for(4000u);
        advertise_prefix(2592000u, 604800u);
        run_for(4000u);
        TEST_ASSERT_EQUAL((embed_bool)(off == 0u), global(0u) != EMBED_NULL);
        TEST_ASSERT_NOT_NULL_MESSAGE(link_local(0u), "the link-local address does not come from a prefix");
        // The prefix is still one of the link (RFC 4861 sec 6.3.4), so a host of it is its own next hop.
        Addr6 peer;
        keep(peer, g_net);
        peer[15] = 0x99u;
        (void)path_to(0u, peer);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(peer, IDEMIP_OUTPUT_IO(g_host[0].u.output)->path.next_hop6, IDEMIP_IP6_ADDR_LEN);
    }
}

// The link-local address and the one of the prefix have the same identifier here, and each has its own test.
//
// RFC 4862 sec 5.4: "Each individual unicast address SHOULD be tested for uniqueness."
// RFC 4862 sec 5.4: "this kind of 'optimization' is NOT RECOMMENDED, and new implementations MUST NOT do that
// optimization."
void test_two_addresses_of_one_identifier_have_a_test_each(void)
{
    g_config[0].iid = g_msg;
    hosts_up(1u);
    Addr6 first;
    keep(first, icmp_of(next_test(0u)) + IDEMIP_ICMP6_OFF_NS_TARGET);
    run_for(4000u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(first, link_local(0u), IDEMIP_IP6_ADDR_LEN);
    advertise_prefix(2592000u, 604800u);
    Addr6 second;
    keep(second, icmp_of(next_test(1u)) + IDEMIP_ICMP6_OFF_NS_TARGET);
    TEST_ASSERT_NULL_MESSAGE(global(0u), "the address is in use before its test ends");
    run_for(4000u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(second, global(0u), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_FALSE(idemip_bytes_eq(first, second, 8u));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(first + 8, second + 8, 8u);
}

// The delay of the first solicitation runs, and the host hears both groups of the address.
//
// RFC 4862 sec 5.4.2: "an interface MUST receive and process datagrams sent to the all-nodes multicast address or
// solicited-node multicast address of the tentative address during the delay period."
void test_a_tentative_address_hears_its_groups_before_its_first_solicitation(void)
{
    for (unsigned i = 0u; i < 2u; i++)
    {
        setUp();
        hosts_up(1u);
        run_for(1u);
        const embed_u8 *const tentative = address(0u, 0xFEu, IDEMIP_NETIF_ADDR6_TENTATIVE, 0u);
        TEST_ASSERT_NOT_NULL(tentative);
        TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, count(0u, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT), "the delay is over");
        Addr6 target;
        Addr6 group;
        keep(target, tentative);
        // The group of another address is none of this host, so the same message there says nothing.
        idemip_ip6_addr_solicited(group, target);
        group[15] ^= 0xFFu;
        solicitation(target, EMBED_NULL);
        tell(g_unspecified, group);
        run_for(1u);
        TEST_ASSERT_EQUAL_HEX8(0u, events(0u));
        group[15] ^= 0xFFu;
        if (i == 0u)
        {
            solicitation(target, EMBED_NULL);
            tell(g_unspecified, group);
        }
        else
        {
            answer(target, IDEMIP_ICMP6_NA_FLAG_O, g_mac[ROUTER]);
            tell(target, g_all_nodes);
        }
        run_for(1u);
        TEST_ASSERT_EQUAL_HEX8(IDEMIP_NDP_EV_DUPLICATE, events(0u));
        TEST_ASSERT_EQUAL_UINT(0u, count(0u, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT));
    }
}

// RFC 6724 sec 5: "Implementations MUST provide a mechanism allowing an application to reverse the sense of this
// preference and prefer public addresses over temporary addresses"
void test_a_datagram_can_prefer_the_public_address(void)
{
#if IDEMIP_ENABLE_IP6_SOURCE_PREFERENCE && IDEMIP_RUNS_UDP_OUTPUT
    static embed_u8 octets[64];
    static embed_u8 *udp_pcb;
    static embed_u8 *udp_out;
    idemip_test_borrow(&udp_pcb, IDEMIP_UDP_PCB_BORROW, idemip_owner_udp_pcb);
    idemip_test_borrow(&udp_out, IDEMIP_UDP_OUT_BORROW, idemip_owner_udp_out);
    g_config[0].flag.temporary = EMBED_TRUE;
    hosts_up(1u);
    run_for(4000u);
    advertise_prefix(2592000u, 604800u);
    run_for(4000u);
    Addr6 stable;
    Addr6 temporary;
    keep(stable, address(0u, 0x20u, IDEMIP_NETIF_ADDR6_PREFERRED, 0u));
    keep(temporary, address(0u, 0x20u, IDEMIP_NETIF_ADDR6_PREFERRED, 1u));
    UdpPcb.clear(udp_pcb);
    UdpOut.clear(udp_out);
    IDEMIP_UDP_OUT_IO(udp_out)->bind_args = (UdpOutBindArgs){.output = g_host[0].u.output, .udp_pcb = udp_pcb};
    UdpOut.bind(udp_out);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_UDP_OUT_IO(udp_out)->status);
    UdpPcbIo *const up = IDEMIP_UDP_PCB_IO(udp_pcb);
    static const Addr6 any = {0u};
    up->open_args = (UdpPcbOpenArgs){.ip_version = 6u};
    UdpPcb.open(udp_pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
    const embed_u16 pcb = up->index;
    up->bind_args = (UdpPcbAddrArgs){.ip = any, .index = pcb, .port = 5000u};
    UdpPcb.bind(udp_pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
    static const IdemIpIp6Prefer asks[] = {IDEMIP_IP6_PREFER_PUBLIC, IDEMIP_IP6_PREFER_DEFAULT};
    for (unsigned i = 0u; i < 2u; i++)
    {
        UdpOutIo *const out = IDEMIP_UDP_OUT_IO(udp_out);
        g_at = 0u;
        out->now_ms = g_now;
        out->send_args = (UdpOutSendArgs){.buf = octets,
                                          .dst = g_far,
                                          .cap = EMBED_SIZEOF(octets),
                                          .len = 8u,
                                          .pcb = pcb,
                                          .port = 6000u,
                                          .prefer = asks[i]};
        UdpOut.send(udp_out);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
        TEST_ASSERT_EQUAL_HEX8_ARRAY((i == 0u) ? stable : temporary, IDEMIP_OUTPUT_IO(g_host[0].u.output)->path.src6,
                                     IDEMIP_IP6_ADDR_LEN);
    }
#else
    TEST_IGNORE_MESSAGE("the build has no preference for a datagram");
#endif
}

// RFC 4429 has an address in use while its test runs, and its answers have the Override flag at zero.
// RFC 4429 sec 3.1: "Optimistic DAD SHOULD only be used when the implementation is aware that the address is based on a
// most likely unique interface identifier". RFC 4429 sec 3.3: "The address MUST be flagged as 'Optimistic'." RFC 4429
// sec 3.3: "The node MUST reply to a Neighbor Solicitation for an Optimistic Address from a unicast address, but the
// reply MUST have the Override flag cleared (O=0)."
void test_an_optimistic_address_is_in_use_at_once(void)
{
#if IDEMIP_ENABLE_ND6_OPTIMISTIC_DAD
    g_config[0].flag.optimistic = EMBED_TRUE;
    hosts_up(1u);
    run_for(4000u);
    advertise_prefix(9000u, 9000u);
    run_for(2u);
    const embed_u8 *const own = address(0u, 0x20u, IDEMIP_NETIF_ADDR6_OPTIMISTIC, 0u);
    TEST_ASSERT_NOT_NULL(own);
    Addr6 group;
    idemip_ip6_addr_solicited(group, own);
    solicitation(own, g_mac[ROUTER]);
    tell(g_router, group);
    run_for(2u);
    const unsigned last = count(0u, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_ADVERT) - 1u;
    const Packet *const p = sent(0u, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_ADVERT, last);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_router, idemip_ip6_dst(ip_of(p)), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_ICMP6_NA_FLAG_S, icmp_of(p)[IDEMIP_ICMP6_OFF_NA_FLAGS]);
    run_for(1100u);
    TEST_ASSERT_NOT_NULL(global(0u));
#else
    TEST_IGNORE_MESSAGE("the build has no Optimistic Duplicate Address Detection");
#endif
}

#if IDEMIP_RUNS_RESOLVER
static unsigned g_questions;
static embed_bool g_no_sum; // the answer has no checksum
static embed_bool g_cut;    // each answer over UDP is truncated

// The answer to the question at @p question: 2001:db8::77:0:0:0:9 for a minute. It reports its length.
static embed_word write_answer(embed_u8 *msg, const embed_u8 *question, embed_bool cut)
{
    // The question has the header, "\4host\7example\0" of 14 octets, and 4 for its type and class.
    const embed_word len = (embed_word)IDEMIP_DNS_HDR_LEN + 14u + 4u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg, .src = question, .bytes = len);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 2u, .val = cut ? 0x8380u : 0x8180u,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 6u, .val = (embed_u16)(cut ? 0u : 1u),
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 10u, .val = 0u, .width = MMGR_ENDIAN_16);
    if (cut)
    {
        return len;
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + len, .val = 0xC00Cu, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + len + 2u, .val = IDEMIP_DNS_TYPE_AAAA,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + len + 4u, .val = 1u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + len + 6u, .val = 60u, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + len + 10u, .val = IDEMIP_IP6_ADDR_LEN,
               .width = MMGR_ENDIAN_16);
    keep(msg + len + 12u, g_far);
    return len + 12u + (embed_word)IDEMIP_IP6_ADDR_LEN;
}

#if IDEMIP_ENABLE_TCP
static unsigned g_segments;

// The router speaks TCP too: it takes the connection, answers the one question, and closes after the host.
static void tcp_server(const embed_u8 *ip)
{
    static embed_u8 reply[FRAME];
    const embed_u8 *const seg = ip + IDEMIP_IPV6_HDR_LEN;
    const embed_word len = (embed_word)idemip_ip6_payload_len(ip) - idemip_tcp_hdr_len(seg);
    const embed_u8 flags = idemip_tcp_flags(seg);
    const embed_u8 *const data = seg + idemip_tcp_hdr_len(seg);
    const embed_bool opens = (embed_bool)((flags & IDEMIP_TCP_SYN) != 0u);
    const embed_bool closes = (embed_bool)((flags & IDEMIP_TCP_FIN) != 0u);
    TEST_ASSERT_EQUAL_UINT16(53u, idemip_tcp_dst_port(seg));
    g_segments++;
    if (!opens && !closes && len == 0u)
    {
        return;
    }
    embed_u8 *const ip2 = reply + IDEMIP_ETH_HDR_LEN;
    embed_u8 *const seg2 = ip2 + IDEMIP_IPV6_HDR_LEN;
    embed_u8 *const out = seg2 + IDEMIP_TCP_HDR_LEN;
    embed_word text = 0u;
    if (len != 0u)
    {
        // Explicit cast narrows the read to its width.
        TEST_ASSERT_EQUAL_UINT16(
            len - 2u, (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = data, .width = MMGR_ENDIAN_16));
        text = write_answer(out + 2u, data + 2u, EMBED_FALSE);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out, .val = (embed_u16)text, .width = MMGR_ENDIAN_16);
        text += 2u;
    }
    const embed_u16 seg_len = (embed_u16)(IDEMIP_TCP_HDR_LEN + text);
    idemip_eth_build(reply, g_mac[0], g_mac[ROUTER], (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    const IdemIpIp6BuildArgs header = {.src = g_router,
                                       .dst = idemip_ip6_src(ip),
                                       .payload_len = seg_len,
                                       .next_hdr = IDEMIP_IP6_NH_TCP,
                                       .hop_limit = 64u};
    idemip_ip6_build(ip2, &header);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg2, .val = 53u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg2 + 2u, .val = idemip_tcp_src_port(seg),
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg2 + 4u, .val = opens ? 100u : idemip_tcp_ack(seg),
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg2 + 8u,
               .val = idemip_tcp_seq(seg) + (embed_u32)len + ((opens || closes) ? 1u : 0u), .width = MMGR_ENDIAN_32);
    seg2[12] = 0x50u;
    seg2[13] = (embed_u8)(IDEMIP_TCP_ACK | (opens ? IDEMIP_TCP_SYN : 0u) | (closes ? IDEMIP_TCP_FIN : 0u));
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg2 + 14u, .val = 4096u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg2 + 16u, .val = 0u, .width = MMGR_ENDIAN_32);
    const embed_u32 part = idemip_ip6_pseudo_accum(0u, g_router, idemip_ip6_src(ip), seg_len, IDEMIP_IP6_NH_TCP);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg2 + 16u,
               .val = idemip_cksum_final(idemip_cksum_accum(part, seg2, seg_len)), .width = MMGR_ENDIAN_16);
    put_on_wire(ROUTER, reply, (embed_word)IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN + seg_len);
}
#endif

// The router is a name server too. It answers each question with 2001:db8::77:0:0:0:9.
static void name_server(const embed_u8 *frame)
{
    static embed_u8 reply[FRAME];
    const embed_u8 *const ip = frame + IDEMIP_ETH_HDR_LEN;
    const embed_u8 *const udp = ip + IDEMIP_IPV6_HDR_LEN;
#if IDEMIP_ENABLE_TCP
    if (idemip_eth_type(frame) == IDEMIP_ETHERTYPE_IPV6 && idemip_ip6_next_hdr(ip) == IDEMIP_IP6_NH_TCP)
    {
        tcp_server(ip);
        return;
    }
#endif
    if (idemip_eth_type(frame) != IDEMIP_ETHERTYPE_IPV6 || idemip_ip6_next_hdr(ip) != IDEMIP_UDP_PROTO ||
        idemip_udp_dst_port(udp) != 53u)
    {
        return;
    }
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_mac[ROUTER], frame, IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_router, idemip_ip6_dst(ip), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(link_local(0u), idemip_ip6_src(ip), IDEMIP_IP6_ADDR_LEN);
    const embed_u32 part =
        idemip_ip6_pseudo_accum(0u, idemip_ip6_src(ip), g_router, idemip_udp_len(udp), IDEMIP_UDP_PROTO);
    TEST_ASSERT_EQUAL_HEX16(0u, idemip_cksum_final(idemip_cksum_accum(part, udp, idemip_udp_len(udp))));
    g_questions++;
    embed_u8 *const ip2 = reply + IDEMIP_ETH_HDR_LEN;
    embed_u8 *const udp2 = ip2 + IDEMIP_IPV6_HDR_LEN;
    embed_u8 *const msg = udp2 + IDEMIP_UDP_HDR_LEN;
    const embed_word len = write_answer(msg, udp + IDEMIP_UDP_HDR_LEN, g_cut) + IDEMIP_UDP_HDR_LEN;
    idemip_eth_build(reply, g_mac[0], g_mac[ROUTER], (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    const IdemIpIp6BuildArgs header = {.src = g_router,
                                       .dst = idemip_ip6_src(ip),
                                       .payload_len = (embed_u16)len,
                                       .next_hdr = IDEMIP_UDP_PROTO,
                                       .hop_limit = 64u};
    idemip_ip6_build(ip2, &header);
    udp_write.build(udp2, 53u, idemip_udp_src_port(udp), (embed_u16)len);
    if (!g_no_sum)
    {
        const embed_u32 back =
            idemip_ip6_pseudo_accum(0u, g_router, idemip_ip6_src(ip), (embed_u32)len, IDEMIP_UDP_PROTO);
        idemip_udp_set_cksum(udp2, idemip_cksum_final(idemip_cksum_accum(back, udp2, len)));
    }
    put_on_wire(ROUTER, reply, (embed_word)IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN + len);
}
#endif

// RFC 8106 sec 5.1 has an RDNSS address in a Router Advertisement, and a link-local one has the zone of the interface.
//
// RFC 8504 sec 8.3: "Implementations MUST include support for the DNS RA option [RFC8106]."
void test_a_question_goes_to_the_name_server_of_a_router(void)
{
#if IDEMIP_RUNS_RESOLVER
    g_questions = 0u;
    g_station = name_server;
#if IDEMIP_RUNS_NAT64_DNS
    g_config[0].flag.no_nat64_query = EMBED_TRUE; // the case counts the questions of the application
#endif
    hosts_up(1u);
    run_for(4000u);
    advertisement(1800u, 0u);
    option_mac(IDEMIP_ICMP6_ND_OPT_SLLA, g_mac[ROUTER]);
    embed_u8 *const o = &g_msg[g_msg_len];
    o[0] = IDEMIP_RDNSS_OPT_TYPE;
    o[1] = 3u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = o + IDEMIP_RDNSS_OPT_OFF_LIFETIME, .val = 1000u,
               .width = MMGR_ENDIAN_32);
    keep(o + IDEMIP_RDNSS_OPT_OFF_ADDRS, g_router);
    g_msg_len += 24u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, asks("host.example")->status);
    tell(g_router, g_all_nodes);
    // RFC 8200 sec 8.1: "IPv6 receivers must discard UDP packets containing a zero checksum".
    g_no_sum = EMBED_TRUE;
    run_for(100u);
    TEST_ASSERT_EQUAL_UINT(1u, g_questions);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, asks("host.example")->status);
    g_no_sum = EMBED_FALSE;
    run_for(IDEMIP_DNS_RETRY_MS);
    TEST_ASSERT_EQUAL_UINT(2u, g_questions);
    const ResolverIo *const io = asks("host.example");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_TRUE(io->ipv6);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_far, io->addr, IDEMIP_IP6_ADDR_LEN);
#if IDEMIP_ENABLE_TCP
    // The record leaves the cache after its minute, and the next answer has no room in a datagram (RFC 7766 sec 5).
    g_segments = 0u;
    g_cut = EMBED_TRUE;
    run_for(61000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, asks("host.example")->status);
    run_for(200u);
    g_cut = EMBED_FALSE;
    TEST_ASSERT_NOT_EQUAL_UINT(0u, g_segments);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, asks("host.example")->status);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_far, io->addr, IDEMIP_IP6_ADDR_LEN);
#endif
#else
    TEST_IGNORE_MESSAGE("the build has no resolver");
#endif
}

// A caller that gives the servers itself binds the unit with no resolver.
void test_an_interface_with_no_resolver_keeps_its_list(void)
{
    static const Addr6 server = {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 0x35u};
    g_alone = EMBED_TRUE;
    hosts_up(1u);
    run_for(4000u);
    (void)events(0u);
    advertisement(1800u, 0u);
    embed_u8 *const o = &g_msg[g_msg_len];
    o[0] = IDEMIP_RDNSS_OPT_TYPE;
    o[1] = 3u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = o + IDEMIP_RDNSS_OPT_OFF_LIFETIME, .val = 100u,
               .width = MMGR_ENDIAN_32);
    keep(o + IDEMIP_RDNSS_OPT_OFF_ADDRS, server);
    g_msg_len += 24u;
    tell(g_router, g_all_nodes);
    run_for(1u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_NDP_EV_SERVERS, events(0u));
#if IDEMIP_RUNS_RESOLVER
    TEST_ASSERT_EQUAL_UINT8(0u, servers_known());
#endif
}

// RFC 4861 sec 4.2 has the M flag and the O flag for DHCPv6, and RFC 8106 and RFC 8781 have an option each.
//
// RFC 8106 sec 1.2: "Hosts conforming to this specification MUST extract DNS information from RA messages, unless
// static DNS configuration has been specified by the user."
// RFC 8106 sec 6.1: "For DNS repository management, the following two data structures SHOULD be synchronized with the
// Resolver Repository:"
void test_the_application_hears_of_the_servers_and_the_flags(void)
{
    static const Addr6 server = {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 0x35u};
    hosts_up(1u);
    run_for(4000u);
    (void)events(0u);
    advertisement(1800u, IDEMIP_ICMP6_RA_FLAG_O);
    embed_u8 *const o = &g_msg[g_msg_len];
    o[0] = IDEMIP_RDNSS_OPT_TYPE;
    o[1] = 3u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = o + IDEMIP_RDNSS_OPT_OFF_LIFETIME, .val = 100u,
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = o + IDEMIP_RDNSS_OPT_OFF_ADDRS, .src = server,
               .bytes = IDEMIP_IP6_ADDR_LEN);
    g_msg_len += 24u;
    tell(g_router, g_all_nodes);
    run_for(1u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_NDP_EV_CONFIG | IDEMIP_NDP_EV_SERVERS, events(0u));
    RdnssIo *const dns = IDEMIP_RDNSS_IO(g_host[0].u.near.rdnss);
    dns->addr_args.addr = server;
    Rdnss.find(g_host[0].u.near.rdnss);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, dns->status);
#if IDEMIP_RUNS_RESOLVER
    TEST_ASSERT_EQUAL_UINT8(1u, servers_known());
#endif
    // The same advertisement again has no news.
    tell(g_router, g_all_nodes);
    run_for(1u);
    TEST_ASSERT_EQUAL_HEX8(0u, events(0u));
    // The server goes at the end of its lifetime.
    run_for(101000u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_NDP_EV_SERVERS, events(0u));
#if IDEMIP_RUNS_RESOLVER
    TEST_ASSERT_EQUAL_UINT8(0u, servers_known());
#endif
#if IDEMIP_ENABLE_DNSSL
    // The search list of a router has its own lifetime.
    static const embed_u8 names[24] = {31u, 3u,  [7] = 50u, [8] = 3u, 'l', 'a', 'n', 7u,
                                       'e', 'x', 'a',       'm',      'p', 'l', 'e'};
    advertisement(1800u, IDEMIP_ICMP6_RA_FLAG_O);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &g_msg[g_msg_len], .src = names, .bytes = EMBED_SIZEOF(names));
    g_msg_len += EMBED_SIZEOF(names);
    tell(g_router, g_all_nodes);
    run_for(1u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_NDP_EV_SERVERS, events(0u));
    Dnssl.get(g_host[0].u.near.dnssl);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNSSL_IO(g_host[0].u.near.dnssl)->status);
    TEST_ASSERT_EQUAL_UINT8(13u, IDEMIP_DNSSL_IO(g_host[0].u.near.dnssl)->name_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(names + 8, IDEMIP_DNSSL_IO(g_host[0].u.near.dnssl)->name, 13u);
    tell(g_router, g_all_nodes);
    run_for(1u);
    TEST_ASSERT_EQUAL_HEX8(0u, events(0u));
    run_for(51000u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_NDP_EV_SERVERS, events(0u));
#endif
#if IDEMIP_ENABLE_NAT64
    // RFC 8781 sec 4: 64:ff9b::/96 for 80 seconds. The lifetime is in units of eight seconds.
    advertisement(1800u, IDEMIP_ICMP6_RA_FLAG_O);
    embed_u8 *const p = &g_msg[g_msg_len];
    p[0] = IDEMIP_NAT64_OPT_TYPE;
    p[1] = IDEMIP_NAT64_OPT_LEN;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = p + IDEMIP_NAT64_OPT_OFF_LIFETIME, .val = (embed_u16)(10u << 3),
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = p + IDEMIP_NAT64_OPT_OFF_PREFIX, .val = 0x0064FF9Bu,
               .width = MMGR_ENDIAN_32);
    g_msg_len += IDEMIP_NAT64_OPT_BYTES;
    tell(g_router, g_all_nodes);
    run_for(1u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_NDP_EV_SERVERS, events(0u));
    run_for(81000u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_NDP_EV_SERVERS, events(0u));
#endif
}

// RFC 9762 sec 7.1: a node that uses prefix delegation makes no address of a prefix with the P flag. One that does not
// ignores the flag.
//
// RFC 9762 sec 7.1: "Clients that do not support DHCPv6 prefix delegation MUST ignore the P flag."
// RFC 9762 sec 7.1: "the client SHOULD prefer to form addresses from the delegated prefix instead of using individual
// addresses in the on-link prefix(es)."
// RFC 9762 sec 7.1: "the client SHOULD NOT use SLAAC to obtain IPv6 addresses from PIOs with the P and A bits set."
void test_a_prefix_for_delegation_gives_no_address(void)
{
#if IDEMIP_ENABLE_PD_PREFERRED
    for (unsigned uses = 0u; uses < 2u; uses++)
    {
        g_logged = 0u;
        g_config[0].pd_preferred = (uses != 0u) ? g_msg : EMBED_NULL;
        hosts_up(1u);
        run_for(4000u);
        (void)events(0u);
        advertisement(1800u, 0u);
        option_prefix(g_net, (embed_u8)(PREFIX_LA | IDEMIP_ICMP6_ND_PREFIX_FLAG_P), 9000u, 9000u);
        tell(g_router, g_all_nodes);
        run_for(3000u);
        TEST_ASSERT_EQUAL_INT(uses != 0u, global(0u) == EMBED_NULL);
        TEST_ASSERT_EQUAL_HEX8((uses != 0u) ? IDEMIP_NDP_EV_DELEGATE : IDEMIP_NDP_EV_ADDRESS, events(0u));
    }
#else
    TEST_IGNORE_MESSAGE("the build has no P flag");
#endif
}

// One Redirect of the first hop about @p better for the packets to g_far, from @p from.
static void redirect(const embed_u8 *better, const embed_u8 *from)
{
    message((embed_u8)IDEMIP_ICMP6_REDIRECT, IDEMIP_ICMP6_RD_HDR_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_msg + IDEMIP_ICMP6_OFF_RD_TARGET, .src = better,
               .bytes = IDEMIP_IP6_ADDR_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_msg + IDEMIP_ICMP6_OFF_RD_DEST, .src = g_far,
               .bytes = IDEMIP_IP6_ADDR_LEN);
    option_mac(IDEMIP_ICMP6_ND_OPT_TLLA, g_mac[1]);
    // RFC 4861 sec 4.6.3: the packet that it is about, from its IP header.
    embed_u8 *const o = &g_msg[g_msg_len];
    o[0] = IDEMIP_ICMP6_ND_OPT_RD_HDR;
    o[1] = 7u;
    const IdemIpIp6BuildArgs about = {
        .src = global(0u), .dst = g_far, .payload_len = 8u, .next_hdr = DATA, .hop_limit = 33u};
    idemip_ip6_build(o + IDEMIP_ICMP6_ND_OPT_OFF_RD_DATA, &about);
    g_msg_len += 56u;
    tell(from, global(0u));
    run_for(1u);
    (void)path_to(0u, g_far);
}

// RFC 4861 sec 8.3: a Redirect of the first hop changes the next hop of its destination.
//
// RFC 8504 sec 5.4: "Hosts SHOULD support the processing of Redirect functionality."
// RFC 9762 sec 7.4: "hosts supporting the P flag SHOULD process redirects unless configured otherwise."
void test_a_redirect_changes_the_next_hop(void)
{
    static const Addr6 better = {0xFEu, 0x80u, [15] = 0xA1u};
    hosts_up(1u);
    run_for(4000u);
    advertise_prefix(9000u, 9000u);
    run_for(3000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_data(0u, g_far, EMBED_NULL));
    // From a node that is not the first hop it says nothing.
    redirect(better, better);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_router, IDEMIP_OUTPUT_IO(g_host[0].u.output)->path.next_hop6, IDEMIP_IP6_ADDR_LEN);
    redirect(better, g_router);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(better, IDEMIP_OUTPUT_IO(g_host[0].u.output)->path.next_hop6, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_mac[1], neighbor(0u, better)->lladdr, IDEMIP_MAC_LEN);
    TEST_ASSERT_TRUE(neighbor(0u, better)->is_router);
}

// RFC 4890 sec 4.4.4 has a control for what a node does with a Redirect. With it, the next hop stays, and the Neighbor
// Cache learns nothing of the target.
//
// RFC 4890 sec 4.4.4: "Conformant nodes must provide configuration controls that allow nodes to control their behavior
// with respect to Redirect messages"
void test_a_host_can_take_no_redirect(void)
{
    static const Addr6 better = {0xFEu, 0x80u, [15] = 0xA1u};
    for (unsigned off = 0u; off < 2u; off++)
    {
        setUp();
        g_config[0].flag.no_redirect = (embed_bool)(off != 0u);
        hosts_up(1u);
        run_for(4000u);
        advertise_prefix(9000u, 9000u);
        run_for(3000u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_data(0u, g_far, EMBED_NULL));
        redirect(better, g_router);
        TEST_ASSERT_EQUAL_HEX8_ARRAY((off != 0u) ? g_router : better,
                                     IDEMIP_OUTPUT_IO(g_host[0].u.output)->path.next_hop6, IDEMIP_IP6_ADDR_LEN);
        TEST_ASSERT_EQUAL_INT(off != 0u, neighbor(0u, better)->neighbor == IDEMIP_ND6_NONE);
    }
}

#if IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_UDP_ZERO_CKSUM
// A Packet Too Big about a datagram of @p octets from port @p from, with the Checksum @p sum. The return is the MTU
// that the path has then.
static embed_u16 too_big(embed_u16 mtu, embed_u16 from, embed_u16 sum, embed_u16 octets)
{
    message((embed_u8)IDEMIP_ICMP6_PACKET_TOO_BIG, IDEMIP_ICMP6_ERR_HDR_LEN);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + 4u, .val = mtu, .width = MMGR_ENDIAN_32);
    const IdemIpIp6BuildArgs about = {
        .src = global(0u), .dst = g_far, .payload_len = 1400u, .next_hdr = IDEMIP_UDP_PROTO, .hop_limit = 33u};
    embed_u8 *const quote = g_msg + IDEMIP_ICMP6_ERR_HDR_LEN;
    idemip_ip6_build(quote, &about);
    udp_write.build(quote + IDEMIP_IPV6_HDR_LEN, from, 6000u, 1400u);
    idemip_udp_set_cksum(quote + IDEMIP_IPV6_HDR_LEN, sum);
    g_msg_len = IDEMIP_ICMP6_ERR_HDR_LEN + IDEMIP_IPV6_HDR_LEN + (embed_word)octets;
    tell_from(g_router, global(0u), 64u);
    run_for(1u);
    (void)path_to(0u, g_far);
    return IDEMIP_OUTPUT_IO(g_host[0].u.output)->path.mtu;
}
#endif

// RFC 4443 sec 4.2 has a reply to a request that goes to a group. A host with no path to the sender has no address for
// it.
void test_a_request_to_a_group_from_a_host_with_no_path_has_no_reply(void)
{
    hosts_up(1u);
    run_for(4000u);
    for (unsigned turn = 0u; turn < 2u; turn++)
    {
        const unsigned replies = count(0u, (embed_u8)IDEMIP_ICMP6_ECHO_REPLY);
        message((embed_u8)IDEMIP_ICMP6_ECHO_REQUEST, IDEMIP_ICMP6_ECHO_HDR_LEN);
        tell_from((turn == 0u) ? g_far : g_router, g_all_nodes, 64u);
        deliver_wire();
        run_for(20u);
        TEST_ASSERT_EQUAL_UINT32(g_now, IDEMIP_OUTPUT_IO(g_host[0].u.output)->now_ms);
        TEST_ASSERT_EQUAL_UINT(replies, count(0u, (embed_u8)IDEMIP_ICMP6_ECHO_REPLY));
    }
}

// RFC 6936 sec 4 item 10: an ICMPv6 message about a datagram with a zero Checksum counts where this node can have sent
// that datagram. Its address, its port and the permission of the binding say so.
//
// RFC 6936 sec 4: "MUST provide appropriate checks concerning the consistency of the reported packet to verify that the
// reported packet actually originated from the node, before acting upon the information"
void test_an_error_about_a_zero_checksum_needs_the_binding_that_sent_it(void)
{
#if IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_UDP_ZERO_CKSUM
    static embed_u8 *udp;
    static const Addr6 any = {0u};
    idemip_test_borrow(&udp, IDEMIP_UDP_PCB_BORROW, idemip_owner_udp_pcb);
    UdpPcb.clear(udp);
    hosts_up(1u);
    run_for(4000u);
    advertise_prefix(9000u, 9000u);
    run_for(3000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_data(0u, g_far, EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(1500u, too_big(1400u, 5000u, 0u, 8u), "the node has no table of bindings");
    DispatchIo *const di = IDEMIP_DISPATCH_IO(g_host[0].u.dispatch);
    di->bind_args.udp.pcb = udp;
    Dispatch.bind(g_host[0].u.dispatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, di->status);
    UdpPcbIo *const up = IDEMIP_UDP_PCB_IO(udp);
    up->open_args = (UdpPcbOpenArgs){.ip_version = 6u};
    UdpPcb.open(udp);
    const embed_u16 pcb = up->index;
    up->bind_args = (UdpPcbAddrArgs){.ip = any, .index = pcb, .port = 5000u};
    UdpPcb.bind(udp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(1500u, too_big(1400u, 5000u, 0u, 8u), "the binding sends no zero checksum");
    up->opt_args = (UdpPcbOptArgs){.index = pcb, .ttl = 64u, .mcast_ttl = 1u, .zero_cksum_tx = EMBED_TRUE};
    UdpPcb.set_opts(udp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(1500u, too_big(1400u, 5001u, 0u, 8u), "no binding has the port");
    TEST_ASSERT_EQUAL_UINT16(1400u, too_big(1400u, 5000u, 0u, 8u));
    TEST_ASSERT_EQUAL_UINT16(6000u, up->find_args.remote_port);
    TEST_ASSERT_EQUAL_UINT8(0u, up->find_args.netif);
    // One with a checksum, and one that stops before it, have the rule of each other message.
    TEST_ASSERT_EQUAL_UINT16(1390u, too_big(1390u, 5001u, 0x1234u, 8u));
    TEST_ASSERT_EQUAL_UINT16(1380u, too_big(1380u, 5001u, 0u, 7u));
#else
    TEST_IGNORE_MESSAGE("the build has no zero checksum");
#endif
}

// --- the other addresses, and the interface ----------------------------------

// RFC 4862 sec 5.4 has the test for an address of a person and of DHCPv6 too, and none for an anycast address.
//
// RFC 4861 sec 4.4: "It SHOULD NOT be set in solicited advertisements for anycast addresses and in solicited proxy
// advertisements."
// RFC 4861 sec 7.2.4: "or the Target Link-Layer Address option is not included, the Override flag SHOULD be set to
// zero."
// RFC 4861 sec 7.2.7: "the Override flag in Neighbor Advertisements SHOULD be set to 0, so that when multiple
// advertisements are received, the first received advertisement is used rather than the most recently received
// advertisement."
// RFC 8504 sec 6.2: "A host SHOULD support assigning multiple addresses as described in [RFC7934]."
// RFC 8504 sec 6.3: "Duplicate Address Detection MUST be performed on all unicast addresses prior to assigning them to
// an interface, regardless of whether they are obtained through stateless autoconfiguration, DHCPv6, or manual
// configuration"
void test_an_address_of_the_caller_gets_its_test(void)
{
    static const Addr6 own = {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 0x55u};
    static const Addr6 any = {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 0x56u};
    hosts_up(1u);
    run_for(4000u);
    (void)events(0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(0u, own, 30u, EMBED_FALSE));
    TEST_ASSERT_NULL(global(0u));
    run_for(1100u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(own, global(0u), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_NDP_EV_ADDRESS, events(0u));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(
        own, icmp_of(sent(0u, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT, 1u)) + IDEMIP_ICMP6_OFF_NS_TARGET,
        IDEMIP_IP6_ADDR_LEN);
    // The same address with new lifetimes has no second test.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(0u, own, 60u, EMBED_FALSE));
    run_for(40000u);
    TEST_ASSERT_NOT_NULL(global(0u));
    TEST_ASSERT_EQUAL_UINT(2u, count(0u, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT));
    run_for(21000u);
    TEST_ASSERT_NULL(global(0u));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_NDP_EV_REMOVED, events(0u));
    // An anycast address is there at once, and its answer has the Override flag at zero (RFC 4861 sec 7.2.4).
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(0u, any, 3000u, EMBED_TRUE));
    run_for(20u);
    TEST_ASSERT_NOT_NULL(global(0u));
    TEST_ASSERT_EQUAL_UINT(2u, count(0u, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT));
    TEST_ASSERT_TRUE(in_group(0u, any));
    g_logged = 0u;
    Addr6 group;
    idemip_ip6_addr_solicited(group, any);
    solicitation(any, g_mac[ROUTER]);
    tell(g_router, group);
    run_for(IDEMIP_ND6_MAX_ANYCAST_DELAY_MS + 2u);
    const Packet *const p = sent(0u, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_ADVERT, 0u);
    TEST_ASSERT_NOT_NULL(p);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_ICMP6_NA_FLAG_S, icmp_of(p)[IDEMIP_ICMP6_OFF_NA_FLAGS]);
    IDEMIP_NDP_IO(g_host[0].u.near.ndp)->addr_args.addr = any;
    Ndp.remove(g_host[0].u.near.ndp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NDP_IO(g_host[0].u.near.ndp)->status);
    TEST_ASSERT_NULL(global(0u));
    run_for(20u);
    TEST_ASSERT_FALSE(in_group(0u, any));
    Ndp.remove(g_host[0].u.near.ndp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_NDP_IO(g_host[0].u.near.ndp)->status);
}

// An interface that goes down has no address of this unit, and it begins again when it comes up.
void test_an_interface_that_goes_down_begins_again(void)
{
    hosts_up(1u);
    run_for(4000u);
    advertise_prefix(9000u, 9000u);
    run_for(3000u);
    Addr6 local;
    Addr6 own;
    keep(local, link_local(0u));
    keep(own, global(0u));
    set_flags(0u, 0u, (embed_u16)IDEMIP_NETIF_FLAG_UP);
    run_for(5u);
    TEST_ASSERT_NULL(link_local(0u));
    TEST_ASSERT_NULL(global(0u));
    g_logged = 0u;
    run_for(5000u);
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    set_flags(0u, (embed_u16)IDEMIP_NETIF_FLAG_UP, 0u);
    const Packet *const p = next_test(0u);
    // RFC 7217 sec 3 has a stable identifier: the same network gives the same address.
    TEST_ASSERT_EQUAL_HEX8_ARRAY(local, icmp_of(p) + IDEMIP_ICMP6_OFF_NS_TARGET, IDEMIP_IP6_ADDR_LEN);
    run_for(4000u);
    TEST_ASSERT_NOT_EQUAL_UINT(0u, count(0u, (embed_u8)IDEMIP_ICMP6_ROUTER_SOLICIT));
    advertise_prefix(9000u, 9000u);
    run_for(3000u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(own, global(0u), IDEMIP_IP6_ADDR_LEN);
}

// RFC 4861 sec 6.2.7 and sec 7.2.4: a router takes no address from another one, and its answers have the Router flag.
void test_a_router_configures_nothing_from_another_router(void)
{
    g_config[0].flag.router = EMBED_TRUE;
    hosts_up(1u);
    run_for(4000u);
    TEST_ASSERT_EQUAL_UINT(0u, count(0u, (embed_u8)IDEMIP_ICMP6_ROUTER_SOLICIT));
    advertise_prefix(9000u, 9000u);
    run_for(3000u);
    TEST_ASSERT_NULL(global(0u));
    Addr6 group;
    idemip_ip6_addr_solicited(group, link_local(0u));
    solicitation(link_local(0u), g_mac[ROUTER]);
    tell(g_router, group);
    run_for(2u);
    const Packet *const p = sent(0u, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_ADVERT, 0u);
    TEST_ASSERT_NOT_NULL(p);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_ICMP6_NA_FLAG_R | IDEMIP_ICMP6_NA_FLAG_S | IDEMIP_ICMP6_NA_FLAG_O,
                           icmp_of(p)[IDEMIP_ICMP6_OFF_NA_FLAGS]);
}

// --- a router ----------------------------------------------------------------

#if IDEMIP_ENABLE_ND6_ROUTER

#define RA ((embed_u8)IDEMIP_ICMP6_ROUTER_ADVERT)
#define RS ((embed_u8)IDEMIP_ICMP6_ROUTER_SOLICIT)

static embed_u16 lifetime_of(const Packet *advert)
{
    return idemip_icmp6_ra_lifetime(icmp_of(advert));
}

// The default router of a host, or null.
static const embed_u8 *router_of(embed_u8 at)
{
    return (send_data(at, g_far, EMBED_NULL) == IDEMIP_OK) ? IDEMIP_OUTPUT_IO(g_host[at].u.output)->path.next_hop6
                                                           : EMBED_NULL;
}

#endif

// RFC 4861 sec 6.2: a router and a host with this library alone. The router sends its first messages, the host makes an
// address from the prefix, and the packets of the host for other networks go to the router.
//
// RFC 8504 sec 6.3: "Nodes that are routers MUST be able to generate link-local addresses as described in [RFC4862]."
// RFC 7084 sec 4.3: "The IPv6 CE router MUST support router behavior according to Neighbor Discovery for IPv6
// [RFC4861]."
void test_a_router_configures_the_hosts_of_its_link(void)
{
#if IDEMIP_ENABLE_ND6_ROUTER
    router_config(0u);
    hosts_up(2u);
    router_start(0u);
    run_for(9u * IDEMIP_RA_INITIAL_INTERVAL_MS);
    Addr6 router;
    keep(router, link_local(0u));
    TEST_ASSERT_GREATER_OR_EQUAL_UINT(IDEMIP_RA_INITIAL_COUNT, count(0u, RA));
    const embed_u8 *const ip = ip_of(sent(0u, RA, 0u));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(router, idemip_ip6_src(ip), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_all_nodes, idemip_ip6_dst(ip), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT8(255u, idemip_ip6_hop_limit(ip));
    TEST_ASSERT_EQUAL_UINT16(1800u, lifetime_of(sent(0u, RA, 0u)));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_net, global(1u), 8u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(router, router_of(1u), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT(0u, count(1u, RA));
    TEST_ASSERT_NULL_MESSAGE(global(0u), "a router makes no address from its own message");
#else
    TEST_IGNORE_MESSAGE("the build has no router");
#endif
}

// RFC 4861 sec 6.2.2: "A router MUST join the all-routers multicast address on an advertising interface." The
// solicitations go there, and sec 6.2.6 has the answer after "a random delay within the range 0 through
// MAX_RA_DELAY_TIME".
//
// RFC 4861 sec 6.2.1: "AdvSendAdvertisements MUST be FALSE by default so that a node will not accidentally start acting
// as a router unless it is explicitly configured by system management to send Router Advertisements."
// RFC 4861 sec 6.2.2: "A router MUST NOT send Router Advertisements out any interface that is not an advertising
// interface."
// RFC 8504 sec 14.2: "Sending Router Advertisements and processing Router Solicitations MUST be supported."
void test_a_router_answers_a_host_that_asks(void)
{
#if IDEMIP_ENABLE_ND6_ROUTER
    router_config(0u);
    hosts_up(2u);
    set_flags(1u, 0u, (embed_u16)IDEMIP_NETIF_FLAG_UP);
    run_for(3000u);
    TEST_ASSERT_FALSE_MESSAGE(has_group(0u, g_all_routers), "the interface does not advertise yet");
    router_start(0u);
    run_for(70000u);
    TEST_ASSERT_TRUE(has_group(0u, g_all_routers));
    const unsigned before = count(0u, RA);
    set_flags(1u, (embed_u16)IDEMIP_NETIF_FLAG_UP, 0u);
    run_for(3000u);
    const Packet *const asked = sent(1u, RS, 0u);
    TEST_ASSERT_NOT_NULL(asked);
    const Packet *const answer = sent(0u, RA, before);
    TEST_ASSERT_NOT_NULL_MESSAGE(answer, "the host has no answer");
    TEST_ASSERT_LESS_OR_EQUAL_UINT32(IDEMIP_RA_MAX_DELAY_MS, answer->at - asked->at);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_net, global(1u), 8u);
#else
    TEST_IGNORE_MESSAGE("the build has no router");
#endif
}

// RFC 4861 sec 6.2.5: the final messages have a Router Lifetime of zero, and the interface then leaves the group of the
// routers.
//
// RFC 4861 sec 6.2.5: "the router SHOULD transmit one or more (but not more than MAX_FINAL_RTR_ADVERTISEMENTS) final
// multicast Router Advertisements on the interface with a Router Lifetime field of zero."
// RFC 4861 sec 6.2.5: "the system SHOULD also depart from the all-routers IP multicast group on all interfaces on which
// the router supports IP multicast"
void test_a_router_that_stops_is_no_router_for_its_hosts(void)
{
#if IDEMIP_ENABLE_ND6_ROUTER
    router_config(0u);
    hosts_up(2u);
    router_start(0u);
    run_for(20000u);
    TEST_ASSERT_NOT_NULL(router_of(1u));
    const unsigned before = count(0u, RA);
    router_stop(0u);
    run_for(4u * IDEMIP_RA_MIN_DELAY_MS);
    TEST_ASSERT_EQUAL_UINT(before + IDEMIP_RA_FINAL_COUNT, count(0u, RA));
    for (unsigned i = 0u; i < IDEMIP_RA_FINAL_COUNT; i++)
    {
        TEST_ASSERT_EQUAL_UINT16(0u, lifetime_of(sent(0u, RA, before + i)));
    }
    TEST_ASSERT_NULL(router_of(1u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_RA_IDLE, IDEMIP_RA_IO(g_host[0].u.near.ra)->state);
    TEST_ASSERT_FALSE(has_group(0u, g_all_routers));
    g_logged = 0u;
    run_for(700000u);
    TEST_ASSERT_EQUAL_UINT(0u, count(0u, RA));
#else
    TEST_IGNORE_MESSAGE("the build has no router");
#endif
}

// RFC 4861 sec 6.2.7: "Routers SHOULD inspect valid Router Advertisements sent by other routers and verify that the
// routers are advertising consistent information on a link." The application hears of a message that does not agree.
//
// RFC 4861 sec 6.2.7: "Detected inconsistencies indicate that one or more routers might be misconfigured and SHOULD be
// logged to system or network management."
void test_a_router_hears_a_router_that_does_not_agree(void)
{
#if IDEMIP_ENABLE_ND6_ROUTER
    router_config(0u);
    g_advertised.cur_hop = 33u;
    hosts_up(1u);
    router_start(0u);
    run_for(4000u);
    (void)events(0u);
    advertisement(1800u, 0u); // it has a Cur Hop Limit of 33
    tell(g_router, g_all_nodes);
    deliver_wire();
    TEST_ASSERT_EQUAL_HEX16(0u, events(0u));
    g_advertised.cur_hop = 64u;
    tell(g_router, g_all_nodes);
    deliver_wire();
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_NDP_EV_CONFLICT, events(0u));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_RA_CONFLICT_HOP, IDEMIP_RA_IO(g_host[0].u.near.ra)->conflict);
#else
    TEST_IGNORE_MESSAGE("the build has no router");
#endif
}
