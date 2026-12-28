// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The proxy node of RFC 8335, ICMP Extended Echo. Sec 2 has the request, sec 3 has the reply, sec 4 has the conditions
// of each Code, and sec 8 has the options with their defaults. Each section below that has no RFC number is one of it.

#include "src/icmp/icmp_probe.h"

#include "src/arp/arp_table.h"
#include "src/checksum.h"
#include "src/core/dispatch.h"
#include "src/core/stats.h"
#include "src/ethernet/ethernet_defines.h"
#include "src/icmp/icmp.h"
#include "src/icmp/icmp6_in.h"
#include "src/icmp/icmp_ext.h"
#include "src/icmp/icmp_in.h"
#include "src/icmp/icmpv6.h"
#include "src/ip/ipv4.h"
#include "src/ip/ipv6.h"
#include "src/nd/nd6.h"
#include "src/netif/netif.h"
#include "support/borrows.h"
#include "support/fill_bytes.h"
#include <unity.h>

#define ALLOW_KINDS (IDEMIP_ICMP_PROBE_ALLOW_NAME | IDEMIP_ICMP_PROBE_ALLOW_INDEX | IDEMIP_ICMP_PROBE_ALLOW_ADDRESS)
#define ALLOW_ALL (ALLOW_KINDS | IDEMIP_ICMP_PROBE_ALLOW_LOCAL | IDEMIP_ICMP_PROBE_ALLOW_REMOTE)
#define NO_REPLY 0xFFu
#define UP_FLAGS (IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP)

static const embed_u8 g_ip4[2][4] = {{192u, 0u, 2u, 1u}, {198u, 51u, 100u, 1u}};
static const embed_u8 g_peer4[4] = {192u, 0u, 2u, 9u};
static const embed_u8 g_mac[2][6] = {{2u, 0u, 0u, 0u, 0u, 1u}, {2u, 0u, 0u, 0u, 0u, 2u}};
static const embed_u8 g_peer_mac[6] = {2u, 0u, 0u, 0u, 0u, 9u};
static const embed_u8 g_ip6[16] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 1u};
static const embed_u8 g_peer6[16] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 9u};
static const embed_u8 g_local6[16] = {0xFEu, 0x80u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 1u};

static embed_u8 *probe;
static embed_u8 *netif_mem;
static embed_u8 *arp_mem;
static embed_u8 *nd6_mem[2];
static embed_u8 *phy_mem;
static embed_u8 *work;
static embed_u8 *vlan_mem;
static embed_u8 *ip4_addr_mem;
static embed_u8 *ip6_addr_mem;
static embed_u8 *icmp_mem;
static embed_u8 *icmp6_mem;
static embed_u8 *stats_mem;

static embed_u8 g_msg[256];
static embed_word g_len;
static embed_u8 g_out[64];
static embed_u32 g_now;

// --- the node ----------------------------------------------------------------------

static void flags_set(embed_u8 index, embed_u16 set, embed_u16 clear)
{
    IDEMIP_NETIF_IO(netif_mem)->if_args = (NetifIfArgs){.set = set, .clear = clear, .index = index};
    Netif.set_flags(netif_mem);
}

static void addr6_add(embed_u8 index, const embed_u8 *addr, IdemIpNetifAddr6State state)
{
    NetifIo *const ni = IDEMIP_NETIF_IO(netif_mem);
    ni->addr6_args = (NetifAddr6Args){
        .addr = addr, .preferred_s = 0xFFFFFFFFu, .valid_s = 0xFFFFFFFFu, .state = state, .index = index};
    NetifAddr6.add(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ni->status);
}

// The name of an interface, from a text that the compiler measures.
#define NAME_SET(index_, name_) name_set((index_), (name_), (embed_u8)(EMBED_SIZEOF(name_) - 1u))

static IdemIpStatus name_set(embed_u8 index, const char *name, embed_u8 len)
{
    IDEMIP_ICMP_PROBE_IO(probe)->if_args =
        (IcmpProbeIfArgs){.nd6 = nd6_mem[index], .name = (const embed_u8 *)name, .name_len = len, .index = index};
    IcmpProbe.if_set(probe);
    return IDEMIP_ICMP_PROBE_IO(probe)->status;
}

static IdemIpStatus permit(const embed_u8 *prefix, embed_u8 ip_version, embed_u8 prefix_len, embed_u8 allow)
{
    IDEMIP_ICMP_PROBE_IO(probe)->permit_args =
        (IcmpProbePermitArgs){.prefix = prefix, .ip_version = ip_version, .prefix_len = prefix_len, .allow = allow};
    IcmpProbe.permit(probe);
    return IDEMIP_ICMP_PROBE_IO(probe)->status;
}

static void options(embed_bool on, embed_bool local, embed_bool remote)
{
    IDEMIP_ICMP_PROBE_IO(probe)->set_args = (IcmpProbeSetArgs){.on = on, .local = local, .remote = remote};
    IcmpProbe.set(probe);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP_PROBE_IO(probe)->status);
}

static void probe_up(void)
{
    IcmpProbe.clear(probe);
    IDEMIP_ICMP_PROBE_IO(probe)->bind_args = (IcmpProbeBindArgs){.netif = netif_mem, .arp = arp_mem};
    IcmpProbe.bind(probe);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP_PROBE_IO(probe)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, NAME_SET(0u, "eth0"));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, NAME_SET(1u, "wlan0"));
}

static void allow_everything(void)
{
    options(EMBED_TRUE, EMBED_TRUE, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, permit(g_peer4, 4u, 0u, ALLOW_ALL));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, permit(g_peer6, 6u, 0u, ALLOW_ALL));
}

// Two interfaces. The first one has a global IPv6 address, and both have one link-local address in common.
void setUp(void)
{
    g_now = 1000u;
    idemip_test_borrow(&probe, IDEMIP_ICMP_PROBE_BORROW, idemip_owner_icmp_probe);
    idemip_test_borrow(&netif_mem, IDEMIP_NETIF_BORROW, idemip_owner_netif);
    idemip_test_borrow(&arp_mem, IDEMIP_ARP_BORROW, idemip_owner_arp);
    idemip_test_borrow(&phy_mem, IDEMIP_PHY_BORROW, idemip_owner_phy);
    ArpTable.clear(arp_mem);
    Netif.clear(netif_mem);
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        idemip_test_borrow(&nd6_mem[i], IDEMIP_ND6_BORROW, idemip_owner_nd6);
        Nd6.clear(nd6_mem[i]);
        NetifIo *const ni = IDEMIP_NETIF_IO(netif_mem);
        ni->bind_args = (NetifBindArgs){.phy = phy_mem, .hwaddr = g_mac[i], .mtu = 1500u, .index = i};
        Netif.bind(netif_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ni->status);
        // Explicit cast narrows the read to its width.
        ni->addr4_args = (NetifAddr4Args){
            .addr = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_ip4[i], .width = MMGR_ENDIAN_32),
            .netmask = 0xFFFFFF00u,
            .index = i};
        Netif.set_addr4(netif_mem);
        flags_set(i, UP_FLAGS | IDEMIP_NETIF_FLAG_BROADCAST | IDEMIP_NETIF_FLAG_ETHARP, 0u);
        addr6_add(i, g_local6, IDEMIP_NETIF_ADDR6_PREFERRED);
    }
    addr6_add(0u, g_ip6, IDEMIP_NETIF_ADDR6_PREFERRED);
    probe_up();
}

void tearDown(void)
{
    // No case leaves a state behind it.
}

// --- the messages ------------------------------------------------------------------

// A request with an empty ICMP Extension Structure. The Reserved bits are set, which a receiver ignores.
static void request_begin(embed_bool local)
{
    fill_bytes(g_msg, 0u, EMBED_SIZEOF(g_msg));
    g_msg[0] = IDEMIP_ICMP_EXT_ECHO;
    g_msg[1] = 77u; // "MUST be set to 0 and MUST be ignored upon receipt"
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + 4, .val = 0xABCDu, .width = MMGR_ENDIAN_16);
    g_msg[6] = 0x5Au;
    g_msg[7] = (embed_u8)(0xFEu | (local ? 1u : 0u));
    g_msg[8] = 0x20u;
    g_len = 12u;
}

static void object_add(embed_u8 class_num, embed_u8 c_type, const void *payload, embed_word len)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + g_len, .val = (embed_u16)(4u + len),
               .width = MMGR_ENDIAN_16);
    g_msg[g_len + 2u] = class_num;
    g_msg[g_len + 3u] = c_type;
    if (len != 0u)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_msg + g_len + 4u, .src = payload, .bytes = len);
    }
    g_len = (embed_word)(g_len + (4u + len));
}

static embed_u8 hear_from(embed_u8 ip_version, const embed_u8 *src, embed_u8 netif, embed_bool group)
{
    IcmpProbeIo *const io = IDEMIP_ICMP_PROBE_IO(probe);
    fill_bytes(g_out, 0xEEu, EMBED_SIZEOF(g_out));
    io->recv_args = (IcmpProbeRecvArgs){.msg = g_msg,
                                        .src = src,
                                        .dst = (ip_version == 4u) ? g_ip4[0] : g_ip6,
                                        .out = g_out,
                                        .len = g_len,
                                        .out_cap = EMBED_SIZEOF(g_out),
                                        .now_ms = g_now,
                                        .ip_version = ip_version,
                                        .netif = netif,
                                        .group = group};
    IcmpProbe.recv(probe);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    if (io->out_len == 0u)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0xEEu, g_out[0], "a request with no reply wrote octets");
        return NO_REPLY;
    }
    TEST_ASSERT_EQUAL_UINT(8u, io->out_len);
    TEST_ASSERT_EQUAL_HEX8(0xEEu, g_out[8]);
    TEST_ASSERT_EQUAL_UINT8(io->code, g_out[1]);
    return g_out[1];
}

// The Code of the reply to the message, or NO_REPLY. The clock goes on, so the rate limit has no part.
static embed_u8 hear(void)
{
    g_now += 1000u;
    return hear_from(4u, g_peer4, 0u, EMBED_FALSE);
}

static embed_u8 ask_name(const char *name, embed_word len)
{
    request_begin(EMBED_TRUE);
    object_add(3u, IDEMIP_PROBE_BY_NAME, name, len);
    return hear();
}

static embed_u8 ask_index(embed_u32 index)
{
    embed_u8 payload[4];
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = payload, .val = index, .width = MMGR_ENDIAN_32);
    request_begin(EMBED_TRUE);
    object_add(3u, IDEMIP_PROBE_BY_INDEX, payload, EMBED_SIZEOF(payload));
    return hear();
}

static void address_request(embed_bool local, embed_u16 afi, const embed_u8 *addr, embed_u8 len)
{
    embed_u8 payload[24] = {0u};
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = payload, .val = afi, .width = MMGR_ENDIAN_16);
    payload[2] = len;
    payload[3] = 0xFFu; // "MUST be set to 0 and ignored upon receipt"
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = payload + 4, .src = addr, .bytes = len);
    request_begin(local);
    object_add(3u, IDEMIP_PROBE_BY_ADDRESS, payload, (embed_word)(4u + ((len + 3u) & ~3u)));
}

static embed_u8 ask_address(embed_bool local, embed_u16 afi, const embed_u8 *addr, embed_u8 len)
{
    address_request(local, afi, addr, len);
    return hear();
}

// --- sec 8, who gets an answer -------------------------------------------------------

// "By default, ICMP Extend Echo functionality is disabled." "by default, all query types are disabled." "By default,
// the option to set the L-bit is enabled and the option to clear the L-bit is disabled."
//
// RFC 8335 sec 4: "the node MUST silently discard the incoming message:"
// RFC 8335 sec 8: "nodes that support ICMP Extended Echo functionality MUST support the following configuration
// options:"
void test_a_node_answers_nothing_by_default(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, permit(g_peer4, 4u, 0u, ALLOW_ALL));
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(NO_REPLY, ask_name("eth0", 4u), "off, with a permit");
    IcmpProbe.clear(probe);
    probe_up();
    options(EMBED_TRUE, EMBED_TRUE, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(NO_REPLY, ask_name("eth0", 4u), "on, with no permit");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, permit(g_peer4, 4u, 0u, ALLOW_ALL));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_OK, ask_name("eth0", 4u));
}

// Sec 4 has the source authorized "for the L-bit setting" and "for the incoming ICMP Extended Echo Request type". A
// request that one of them does not cover gets no reply, so a Code tells a stranger nothing.
//
// RFC 8335 sec 8: "that it is not configured to support, it MUST silently discard the message."
void test_a_source_has_only_the_queries_of_its_prefix(void)
{
    options(EMBED_TRUE, EMBED_TRUE, EMBED_TRUE);
    static const embed_u8 allow[3] = {IDEMIP_ICMP_PROBE_ALLOW_NAME, IDEMIP_ICMP_PROBE_ALLOW_INDEX,
                                      IDEMIP_ICMP_PROBE_ALLOW_ADDRESS};
    for (embed_u8 i = 0u; i < 3u; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK,
                              permit(g_peer4, 4u, 32u, (embed_u8)(allow[i] | IDEMIP_ICMP_PROBE_ALLOW_LOCAL)));
        TEST_ASSERT_EQUAL_UINT8((i == 0u) ? 0u : NO_REPLY, ask_name("eth0", 4u));
        TEST_ASSERT_EQUAL_UINT8((i == 1u) ? 0u : NO_REPLY, ask_index(1u));
        TEST_ASSERT_EQUAL_UINT8((i == 2u) ? 0u : NO_REPLY,
                                ask_address(EMBED_TRUE, IDEMIP_ICMP_PROBE_AFI_IP4, g_ip4[0], 4u));
        TEST_ASSERT_EQUAL_UINT8(NO_REPLY, ask_address(EMBED_FALSE, IDEMIP_ICMP_PROBE_AFI_IP4, g_peer4, 4u));
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, permit(g_peer4, 4u, 32u, ALLOW_KINDS | IDEMIP_ICMP_PROBE_ALLOW_REMOTE));
    TEST_ASSERT_EQUAL_UINT8(NO_REPLY, ask_name("eth0", 4u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_NO_ENTRY,
                            ask_address(EMBED_FALSE, IDEMIP_ICMP_PROBE_AFI_IP4, g_peer4, 4u));
    // The option of the node stands before the permit of the prefix.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, permit(g_peer4, 4u, 32u, ALLOW_ALL));
    options(EMBED_TRUE, EMBED_TRUE, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT8(NO_REPLY, ask_address(EMBED_FALSE, IDEMIP_ICMP_PROBE_AFI_IP4, g_peer4, 4u));
    options(EMBED_TRUE, EMBED_FALSE, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT8(NO_REPLY, ask_name("eth0", 4u));
}

void test_a_permit_covers_the_bits_of_its_prefix(void)
{
    static const embed_u8 near4[4] = {192u, 0u, 2u, 127u};
    static const embed_u8 far4[4] = {192u, 0u, 2u, 128u};
    static const embed_u8 far6[16] = {0x20u, 0x01u, 0x0Du, 0xB9u};
    options(EMBED_TRUE, EMBED_TRUE, EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, permit(g_peer4, 4u, 25u, ALLOW_ALL));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, permit(g_peer6, 6u, 32u, ALLOW_ALL));
    request_begin(EMBED_TRUE);
    object_add(3u, IDEMIP_PROBE_BY_NAME, "eth0", 4u);
    TEST_ASSERT_EQUAL_UINT8(0u, hear_from(4u, near4, 0u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_UINT8(NO_REPLY, hear_from(4u, far4, 0u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_UINT8(0u, hear_from(6u, g_peer6, 0u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_UINT8(NO_REPLY, hear_from(6u, far6, 0u, EMBED_FALSE));
    // A shorter prefix is another row, and a link-local source is a unicast address.
    static const embed_u8 link4[4] = {169u, 254u, 1u, 1u};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, permit(far4, 4u, 24u, ALLOW_ALL));
    TEST_ASSERT_EQUAL_UINT8(0u, hear_from(4u, far4, 0u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, permit(far4, 4u, 24u, 0u));
    TEST_ASSERT_EQUAL_UINT8(NO_REPLY, hear_from(4u, far4, 0u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, permit(link4, 4u, 16u, ALLOW_ALL));
    TEST_ASSERT_EQUAL_UINT8(0u, hear_from(4u, link4, 0u, EMBED_FALSE));
    // 0 takes a permit away, and the row is free again.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, permit(g_peer4, 4u, 25u, 0u));
    TEST_ASSERT_EQUAL_UINT8(NO_REPLY, hear_from(4u, near4, 0u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, permit(g_peer4, 4u, 25u, 0u), "a prefix with no permit is gone already");
}

void test_a_full_permit_table_refuses_a_new_prefix(void)
{
    embed_u8 prefix[4] = {10u, 0u, 0u, 0u};
    for (embed_u8 i = 0u; i < IDEMIP_ICMP_PROBE_PERMITS; i++)
    {
        prefix[1] = i;
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, permit(prefix, 4u, 16u, ALLOW_ALL));
    }
    // The host bits of a prefix do not make it another one.
    prefix[3] = 7u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, permit(prefix, 4u, 16u, ALLOW_KINDS));
    prefix[1] = 200u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, permit(prefix, 4u, 16u, ALLOW_ALL));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, permit(prefix, 4u, 16u, 0u), "a prefix that no row has");
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, permit(prefix, 4u, 33u, ALLOW_ALL));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, permit(g_ip6, 6u, 129u, ALLOW_ALL));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, permit(prefix, 5u, 16u, ALLOW_ALL));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, permit(EMBED_NULL, 4u, 16u, ALLOW_ALL));
}

// Sec 4: a source that is not a unicast address and a destination that is a multicast one get no reply. "For each
// interface, determine whether ICMP Echo Request messages are accepted."
void test_an_address_or_an_interface_that_gets_no_reply(void)
{
    static const embed_u8 bad4[][4] = {
        {0u, 0u, 0u, 0u}, {224u, 0u, 0u, 1u}, {255u, 255u, 255u, 255u}, {240u, 0u, 0u, 1u}};
    static const embed_u8 bad6[][16] = {{0u}, {0xFFu, 0x02u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 1u}};
    allow_everything();
    request_begin(EMBED_TRUE);
    object_add(3u, IDEMIP_PROBE_BY_NAME, "eth0", 4u);
    for (embed_word i = 0u; i < EMBED_SIZEOF(bad4) / EMBED_SIZEOF(bad4[0]); i++)
    {
        TEST_ASSERT_EQUAL_UINT8(NO_REPLY, hear_from(4u, bad4[i], 0u, EMBED_FALSE));
    }
    for (embed_word i = 0u; i < EMBED_SIZEOF(bad6) / EMBED_SIZEOF(bad6[0]); i++)
    {
        TEST_ASSERT_EQUAL_UINT8(NO_REPLY, hear_from(6u, bad6[i], 0u, EMBED_FALSE));
    }
    TEST_ASSERT_EQUAL_UINT8(NO_REPLY, hear_from(4u, g_peer4, 0u, EMBED_TRUE));
    IDEMIP_ICMP_PROBE_IO(probe)->if_args = (IcmpProbeIfArgs){.index = 1u, .refuse = EMBED_TRUE};
    IcmpProbe.if_set(probe);
    TEST_ASSERT_EQUAL_UINT8(NO_REPLY, hear_from(4u, g_peer4, 1u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_UINT8(0u, hear_from(4u, g_peer4, 0u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_UINT8(NO_REPLY, hear_from(4u, g_peer4, IDEMIP_NETIF_COUNT, EMBED_FALSE));
}

// "In order to protect local resources, implementations SHOULD rate-limit incoming ICMP Extended Echo Request
// messages." A source with no permit does not use the tokens of the others.
void test_the_answers_have_a_rate_limit(void)
{
    static const embed_u8 other[4] = {203u, 0u, 113u, 1u};
    options(EMBED_TRUE, EMBED_TRUE, EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, permit(g_peer4, 4u, 32u, ALLOW_ALL));
    request_begin(EMBED_TRUE);
    object_add(3u, IDEMIP_PROBE_BY_NAME, "eth0", 4u);
    g_now = 0xFFFFFFF0u; // the clock wraps in the middle
    for (embed_u32 i = 0u; i < 3u * IDEMIP_ICMP_PROBE_BUCKET; i++)
    {
        TEST_ASSERT_EQUAL_UINT8(NO_REPLY, hear_from(4u, other, 0u, EMBED_FALSE));
    }
    for (embed_u32 i = 0u; i < IDEMIP_ICMP_PROBE_BUCKET; i++)
    {
        TEST_ASSERT_EQUAL_UINT8(0u, hear_from(4u, g_peer4, 0u, EMBED_FALSE));
    }
    TEST_ASSERT_EQUAL_UINT8(NO_REPLY, hear_from(4u, g_peer4, 0u, EMBED_FALSE));
    g_now += IDEMIP_ICMP_PROBE_TOKEN_MS - 1u;
    TEST_ASSERT_EQUAL_UINT8(NO_REPLY, hear_from(4u, g_peer4, 0u, EMBED_FALSE));
    g_now += 1u;
    TEST_ASSERT_EQUAL_UINT8(0u, hear_from(4u, g_peer4, 0u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_UINT8(NO_REPLY, hear_from(4u, g_peer4, 0u, EMBED_FALSE));
    g_now += 100u * IDEMIP_ICMP_PROBE_BUCKET * IDEMIP_ICMP_PROBE_TOKEN_MS;
    for (embed_u32 i = 0u; i <= IDEMIP_ICMP_PROBE_BUCKET; i++)
    {
        TEST_ASSERT_EQUAL_UINT8((i < IDEMIP_ICMP_PROBE_BUCKET) ? 0u : NO_REPLY,
                                hear_from(4u, g_peer4, 0u, EMBED_FALSE));
    }
}

// --- sec 4, an interface of this node ------------------------------------------------

// Sec 3: the reply has the Identifier and the Sequence Number of the request, a State of 0, and the three bits.
//
// RFC 8335 sec 2.1: "the Object Payload MUST be the interface name as defined in"
// RFC 8335 sec 3: "if the probed interface resides upon the proxy node, this field MUST be set to 0 and ignored upon
// receipt."
// RFC 8335 sec 3: "Res: This field MUST be set to 0 and ignored upon receipt."
// RFC 8335 sec 4: "the node MUST silently discard the incoming message:"
// RFC 8335 sec 4.1: "The Code field MUST be set to (1) Malformed Query if any of the following conditions apply:"
// RFC 8335 sec 4.1: "The Code field MUST be set to (2) No Such Interface if the L-bit is set"
// RFC 8335 sec 4.1: "The Code field MUST be set to (4) Multiple Interfaces Satisfy Query if any of the following
// conditions apply:"
// RFC 8335 sec 4.1: "Otherwise, the Code field MUST be set to (0) No Error."
// RFC 8335 sec 8: "nodes that support ICMP Extended Echo functionality MUST support the following configuration
// options:"
void test_the_reply_to_a_query_by_name(void)
{
    allow_everything();
    TEST_ASSERT_EQUAL_UINT8(0u, ask_name("eth0", 4u));
    // Explicit cast narrows the read to its width.
    static const embed_u8 want[] = {43u, 0u, 0u, 0u, 0xABu, 0xCDu, 0x5Au, 0x07u};
    TEST_ASSERT_TRUE(idemip_cksum_valid(g_out, 8u));
    TEST_ASSERT_TRUE((embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_out + 2, .width = MMGR_ENDIAN_16) !=
                     0u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_out + 2, .val = 0u, .width = MMGR_ENDIAN_16);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, g_out, EMBED_SIZEOF(want));
    // Sec 2.1 pads a name to 32 bits.
    TEST_ASSERT_EQUAL_UINT8(0u, ask_name("wlan0\0\0", 8u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_NO_INTERFACE, ask_name("eth9", 4u));
    TEST_ASSERT_EQUAL_HEX8(0u, g_out[7]);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_NO_INTERFACE, ask_name("eth\0", 4u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_NO_INTERFACE, ask_name("eth0eth0", 8u));
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(IDEMIP_ICMP_PROBE_NO_INTERFACE, ask_name("wlan", 4u), "the start of a name");
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_NO_INTERFACE, ask_name("abcdefghijklmnopqrst", 20u));
    // An interface that lost its name has none, and an empty name finds none.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, name_set(1u, EMBED_NULL, 0u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_NO_INTERFACE, ask_name("wlan0\0\0", 8u));
}

void test_a_query_by_index(void)
{
    allow_everything();
    TEST_ASSERT_EQUAL_UINT8(0u, ask_index(1u));
    TEST_ASSERT_EQUAL_UINT8(0u, ask_index(2u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_NO_INTERFACE, ask_index(0u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_NO_INTERFACE, ask_index(IDEMIP_NETIF_COUNT + 1u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_NO_INTERFACE, ask_index(0xFFFFFFFFu));
    // An interface that no link is bound to does not reside on the node.
    IDEMIP_NETIF_IO(netif_mem)->if_args.index = 1u;
    Netif.unbind(netif_mem);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_NO_INTERFACE, ask_index(2u));
}

// "that address can be a member of any address family." More than one interface with it is Code 4.
//
// RFC 8335 sec 2.1: "it MUST be padded with zeroes."
void test_a_query_by_address(void)
{
    static const embed_u8 none[16] = {9u, 9u, 9u, 9u};
    allow_everything();
    TEST_ASSERT_EQUAL_UINT8(0u, ask_address(EMBED_TRUE, IDEMIP_ICMP_PROBE_AFI_IP4, g_ip4[1], 4u));
    // The second interface alone is down, so the reply says which one the query found.
    NetifIo *const nf = IDEMIP_NETIF_IO(netif_mem);
    nf->if_args = (NetifIfArgs){.clear = (embed_u16)IDEMIP_NETIF_FLAG_UP, .index = 1u};
    Netif.set_flags(netif_mem);
    TEST_ASSERT_EQUAL_UINT8(0u, ask_address(EMBED_TRUE, IDEMIP_ICMP_PROBE_AFI_IP4, g_ip4[1], 4u));
    TEST_ASSERT_EQUAL_HEX8(0u, g_out[7] & (embed_u8)IDEMIP_ICMP_PROBE_ACTIVE);
    TEST_ASSERT_EQUAL_UINT8(0u, ask_address(EMBED_TRUE, IDEMIP_ICMP_PROBE_AFI_IP4, g_ip4[0], 4u));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_ICMP_PROBE_ACTIVE, g_out[7] & (embed_u8)IDEMIP_ICMP_PROBE_ACTIVE);
    nf->if_args = (NetifIfArgs){.set = (embed_u16)IDEMIP_NETIF_FLAG_UP, .index = 1u};
    Netif.set_flags(netif_mem);
    TEST_ASSERT_EQUAL_UINT8(0u, ask_address(EMBED_TRUE, IDEMIP_ICMP_PROBE_AFI_IP6, g_ip6, 16u));
    // The first interface alone runs IPv6 now, and each bit is one of the interface that has the address.
    nf->addr6_args = (NetifAddr6Args){.addr = g_local6, .index = 1u};
    NetifAddr6.remove(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        TEST_ASSERT_EQUAL_UINT8(0u, ask_address(EMBED_TRUE, IDEMIP_ICMP_PROBE_AFI_IP4, g_ip4[i], 4u));
        TEST_ASSERT_EQUAL_HEX8((i == 0u) ? IDEMIP_ICMP_PROBE_RUNS_IP6 : 0u,
                               g_out[7] & (embed_u8)IDEMIP_ICMP_PROBE_RUNS_IP6);
    }
    addr6_add(1u, g_local6, IDEMIP_NETIF_ADDR6_PREFERRED);
    TEST_ASSERT_EQUAL_UINT8(0u, ask_address(EMBED_TRUE, IDEMIP_ICMP_PROBE_AFI_802, g_mac[0], 6u));
    TEST_ASSERT_EQUAL_UINT8(0u, ask_address(EMBED_TRUE, IDEMIP_ICMP_PROBE_AFI_MAC48, g_mac[1], 6u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_NO_INTERFACE,
                            ask_address(EMBED_TRUE, IDEMIP_ICMP_PROBE_AFI_IP4, none, 4u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_NO_INTERFACE,
                            ask_address(EMBED_TRUE, IDEMIP_ICMP_PROBE_AFI_IP6, none, 16u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_NO_INTERFACE,
                            ask_address(EMBED_TRUE, IDEMIP_ICMP_PROBE_AFI_802, none, 6u));
    // A family that no interface here has, and 802 addresses of 64 bits.
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_NO_INTERFACE, ask_address(EMBED_TRUE, 11u, none, 10u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_NO_INTERFACE,
                            ask_address(EMBED_TRUE, IDEMIP_ICMP_PROBE_AFI_802, none, 8u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_MULTIPLE,
                            ask_address(EMBED_TRUE, IDEMIP_ICMP_PROBE_AFI_IP6, g_local6, 16u));
    TEST_ASSERT_EQUAL_HEX8(0u, g_out[7]);
    // RFC 4862 sec 2: a tentative address "is not considered assigned to an interface in the traditional sense".
    static const embed_u8 tentative[16] = {0x20u, 0x01u, 0x0Du, 0xB8u, 7u};
    addr6_add(1u, tentative, IDEMIP_NETIF_ADDR6_TENTATIVE);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_NO_INTERFACE,
                            ask_address(EMBED_TRUE, IDEMIP_ICMP_PROBE_AFI_IP6, tentative, 16u));
    // The section has a deprecated address assigned, and RFC 4429 sec 1.3 an optimistic one.
    static const IdemIpNetifAddr6State assigned[2] = {IDEMIP_NETIF_ADDR6_DEPRECATED, IDEMIP_NETIF_ADDR6_OPTIMISTIC};
    for (embed_word i = 0u; i < 2u; i++)
    {
        IDEMIP_NETIF_IO(netif_mem)->addr6_args = (NetifAddr6Args){.addr = tentative, .index = 1u};
        NetifAddr6.remove(netif_mem);
        addr6_add(1u, tentative, assigned[i]);
        TEST_ASSERT_EQUAL_UINT8(0u, ask_address(EMBED_TRUE, IDEMIP_ICMP_PROBE_AFI_IP6, tentative, 16u));
    }
    // An interface with no IPv4 address does not match 0.0.0.0.
    IDEMIP_NETIF_IO(netif_mem)->addr4_args = (NetifAddr4Args){.index = 1u};
    Netif.set_addr4(netif_mem);
    static const embed_u8 zero[4] = {0u};
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_NO_INTERFACE,
                            ask_address(EMBED_TRUE, IDEMIP_ICMP_PROBE_AFI_IP4, zero, 4u));
}

// A second address answers a query as the first one does, and it runs IPv4 on the interface on its own.
void test_a_query_about_a_second_address(void)
{
#if IDEMIP_IP4_ADDRESSES > 1u
    static const embed_u8 second[4] = {198u, 18u, 0u, 1u};
    // Explicit cast narrows the read to its width.
    const embed_u32 addr =
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = second, .width = MMGR_ENDIAN_32);
    allow_everything();
    IDEMIP_NETIF_IO(netif_mem)->addr4_args = (NetifAddr4Args){.index = 1u};
    Netif.set_addr4(netif_mem);
    TEST_ASSERT_EQUAL_UINT8(0u, ask_index(2u));
    TEST_ASSERT_EQUAL_HEX8(0u, g_out[7] & (embed_u8)IDEMIP_ICMP_PROBE_RUNS_IP4);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_NO_INTERFACE,
                            ask_address(EMBED_TRUE, IDEMIP_ICMP_PROBE_AFI_IP4, second, 4u));
    IDEMIP_NETIF_IO(netif_mem)->addr4_args = (NetifAddr4Args){.addr = addr, .netmask = 0xFFFFFF00u, .index = 1u};
    Netif.add_addr4(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NETIF_IO(netif_mem)->status);
    TEST_ASSERT_EQUAL_UINT8(0u, ask_address(EMBED_TRUE, IDEMIP_ICMP_PROBE_AFI_IP4, second, 4u));
    TEST_ASSERT_EQUAL_UINT8(0u, ask_index(2u));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_ICMP_PROBE_RUNS_IP4, g_out[7] & (embed_u8)IDEMIP_ICMP_PROBE_RUNS_IP4);
#else
    TEST_IGNORE_MESSAGE("an interface has one address in this build");
#endif
}

// Sec 3: the A-bit needs an active interface, and the 4-bit and the 6-bit need the A-bit.
void test_the_three_bits_of_an_interface(void)
{
    allow_everything();
    TEST_ASSERT_EQUAL_UINT8(0u, ask_index(2u));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_ICMP_PROBE_ACTIVE | IDEMIP_ICMP_PROBE_RUNS_IP4 | IDEMIP_ICMP_PROBE_RUNS_IP6,
                           g_out[7]);
    IDEMIP_NETIF_IO(netif_mem)->addr4_args = (NetifAddr4Args){.index = 1u};
    Netif.set_addr4(netif_mem);
    TEST_ASSERT_EQUAL_UINT8(0u, ask_index(2u));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_ICMP_PROBE_ACTIVE | IDEMIP_ICMP_PROBE_RUNS_IP6, g_out[7]);
    IDEMIP_NETIF_IO(netif_mem)->addr6_args = (NetifAddr6Args){.addr = g_local6, .index = 1u};
    NetifAddr6.remove(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NETIF_IO(netif_mem)->status);
    TEST_ASSERT_EQUAL_UINT8(0u, ask_index(2u));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_ICMP_PROBE_ACTIVE, g_out[7]);
    static const embed_u16 down[2] = {IDEMIP_NETIF_FLAG_UP, IDEMIP_NETIF_FLAG_LINK_UP};
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        flags_set(0u, UP_FLAGS, 0u);
        flags_set(0u, 0u, down[i]);
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, ask_index(1u), "an interface that is down is still there");
        TEST_ASSERT_EQUAL_HEX8(0u, g_out[7]);
    }
}

// --- sec 4, a neighbor ----------------------------------------------------------------

static void arp_add(const embed_u8 *ip, const embed_u8 *mac)
{
    ArpTableIo *const io = IDEMIP_ARP_IO(arp_mem);
    io->now_ms = g_now;
    // Explicit cast narrows the read to its width.
    io->add_args =
        (ArpAddArgs){.spa = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = ip, .width = MMGR_ENDIAN_32),
                     .sha = mac,
                     .pro = IDEMIP_ARP_PRO_IPV4};
    ArpTable.add(arp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
}

static void nd6_add(embed_u8 index, const embed_u8 *ip, const embed_u8 *mac, IdemIpNd6State state)
{
    Nd6Io *const io = IDEMIP_ND6_IO(nd6_mem[index]);
    io->neighbor_args = (Nd6NeighborArgs){.addr = ip, .lladdr = mac, .state = state};
    Nd6Cache.neighbor_set(nd6_mem[index]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
}

// RFC 8335: "then set the State field to reflect the state of the ARP table or Neighbor Cache entry". RFC 826 has no
// states, so a row that waits for its REPLY is Incomplete and a whole one is Reachable.
void test_the_state_of_an_arp_row(void)
{
    static const embed_u8 waits[4] = {192u, 0u, 2u, 77u};
    allow_everything();
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_NO_ENTRY,
                            ask_address(EMBED_FALSE, IDEMIP_ICMP_PROBE_AFI_IP4, g_peer4, 4u));
    arp_add(g_peer4, g_peer_mac);
    ArpTableIo *const io = IDEMIP_ARP_IO(arp_mem);
    // Explicit cast narrows the read to its width.
    io->queue_args = (ArpQueueArgs){
        .ip = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = waits, .width = MMGR_ENDIAN_32),
        .desc = 1u,
        .len = 60u};
    ArpTable.queue(arp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT8(0u, ask_address(EMBED_FALSE, IDEMIP_ICMP_PROBE_AFI_IP4, g_peer4, 4u));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_PROBE_STATE_REACHABLE << 5, g_out[7]);
    TEST_ASSERT_EQUAL_UINT8(0u, ask_address(EMBED_FALSE, IDEMIP_ICMP_PROBE_AFI_IP4, waits, 4u));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_PROBE_STATE_INCOMPLETE << 5, g_out[7]);
    // An address of this node is no neighbor.
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_NO_ENTRY,
                            ask_address(EMBED_FALSE, IDEMIP_ICMP_PROBE_AFI_IP4, g_ip4[0], 4u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_NO_ENTRY, ask_address(EMBED_FALSE, 11u, g_peer6, 10u));
}

// The entry of the peer in the second cache after its solicitations got no answer. RFC 7048 sec 3 then has it
// UNREACHABLE, and a build without that state deletes it.
static void nd6_no_answer(void)
{
    Nd6Io *const io = IDEMIP_ND6_IO(nd6_mem[1]);
    nd6_add(1u, g_peer6, g_peer_mac, IDEMIP_ND6_PROBE);
    for (embed_u32 i = 0u; i < 20u; i++)
    {
        io->tick_args.now_ms += 5000u;
        Nd6.tick(nd6_mem[1]);
    }
    io->neighbor_args.addr = g_peer6;
    Nd6Cache.neighbor_find(nd6_mem[1]);
}

// RFC 7048 sec 3 has UNREACHABLE for a neighbor whose solicitations got no answer, which is Failed here.
void test_the_state_of_a_neighbor_cache_entry(void)
{
    static const struct
    {
        IdemIpNd6State nd6;
        IdemIpProbeState state;
    } cases[] = {{IDEMIP_ND6_INCOMPLETE, IDEMIP_PROBE_STATE_INCOMPLETE},
                 {IDEMIP_ND6_REACHABLE, IDEMIP_PROBE_STATE_REACHABLE},
                 {IDEMIP_ND6_STALE, IDEMIP_PROBE_STATE_STALE},
                 {IDEMIP_ND6_DELAY, IDEMIP_PROBE_STATE_DELAY},
                 {IDEMIP_ND6_PROBE, IDEMIP_PROBE_STATE_PROBE}};
    allow_everything();
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_NO_ENTRY,
                            ask_address(EMBED_FALSE, IDEMIP_ICMP_PROBE_AFI_IP6, g_peer6, 16u));
    for (embed_word i = 0u; i < EMBED_SIZEOF(cases) / EMBED_SIZEOF(cases[0]); i++)
    {
        Nd6.clear(nd6_mem[1]);
        nd6_add(1u, g_peer6, (cases[i].nd6 == IDEMIP_ND6_INCOMPLETE) ? EMBED_NULL : g_peer_mac, cases[i].nd6);
        TEST_ASSERT_EQUAL_UINT8(0u, ask_address(EMBED_FALSE, IDEMIP_ICMP_PROBE_AFI_IP6, g_peer6, 16u));
        TEST_ASSERT_EQUAL_HEX8(cases[i].state << 5, g_out[7]);
    }
    Nd6.clear(nd6_mem[1]);
    nd6_no_answer();
    TEST_ASSERT_EQUAL_INT(IDEMIP_ENABLE_ND6_UNREACHABLE ? IDEMIP_OK : IDEMIP_ERR, IDEMIP_ND6_IO(nd6_mem[1])->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ENABLE_ND6_UNREACHABLE ? IDEMIP_ICMP_PROBE_OK : IDEMIP_ICMP_PROBE_NO_ENTRY,
                            ask_address(EMBED_FALSE, IDEMIP_ICMP_PROBE_AFI_IP6, g_peer6, 16u));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_ENABLE_ND6_UNREACHABLE ? (IDEMIP_PROBE_STATE_FAILED << 5) : 0u, g_out[7]);
    Nd6.clear(nd6_mem[1]);
    nd6_add(1u, g_peer6, g_peer_mac, IDEMIP_ND6_STALE);
    // One address on two links is two entries.
    nd6_add(0u, g_peer6, g_peer_mac, IDEMIP_ND6_STALE);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_MULTIPLE,
                            ask_address(EMBED_FALSE, IDEMIP_ICMP_PROBE_AFI_IP6, g_peer6, 16u));
    TEST_ASSERT_EQUAL_HEX8(0u, g_out[7]);
}

// An 802 address can be in both tables: "maps to multiple IPv4 ARP or IPv6 Neighbor Cache entries".
//
// RFC 8335 sec 4.1: "The Code field MUST be set to (3) No Such Table Entry if the L-bit is clear"
void test_a_neighbor_by_its_link_address(void)
{
    allow_everything();
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_NO_ENTRY,
                            ask_address(EMBED_FALSE, IDEMIP_ICMP_PROBE_AFI_MAC48, g_peer_mac, 6u));
    nd6_add(0u, g_local6, EMBED_NULL, IDEMIP_ND6_INCOMPLETE);
    nd6_add(0u, g_peer6, g_peer_mac, IDEMIP_ND6_STALE);
    TEST_ASSERT_EQUAL_UINT8(0u, ask_address(EMBED_FALSE, IDEMIP_ICMP_PROBE_AFI_MAC48, g_peer_mac, 6u));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_PROBE_STATE_STALE << 5, g_out[7]);
    // A row that waits for its REPLY has no link address.
    IDEMIP_ARP_IO(arp_mem)->now_ms = g_now;
    IDEMIP_ARP_IO(arp_mem)->queue_args = (ArpQueueArgs){.ip = 0xC000024Du, .desc = 1u, .len = 60u};
    ArpTable.queue(arp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ARP_IO(arp_mem)->status);
    arp_add(g_ip4[1], g_mac[1]);
    TEST_ASSERT_EQUAL_UINT8(0u, ask_address(EMBED_FALSE, IDEMIP_ICMP_PROBE_AFI_802, g_mac[1], 6u));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_PROBE_STATE_REACHABLE << 5, g_out[7]);
    arp_add(g_peer4, g_peer_mac);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_MULTIPLE,
                            ask_address(EMBED_FALSE, IDEMIP_ICMP_PROBE_AFI_802, g_peer_mac, 6u));
}

// --- sec 4.1, a malformed query --------------------------------------------------------

// RFC 8335 sec 3: "If Code is not equal to 0, this field MUST be set to 0 and ignored upon receipt."
void test_a_malformed_query(void)
{
    static const embed_u8 pad[8] = {0u, 6u, 6u, 0u, 1u, 2u, 3u, 4u};
    allow_everything();
    // "does not include an ICMP Extension Structure"
    request_begin(EMBED_TRUE);
    g_len = 8u;
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_MALFORMED, hear());
    TEST_ASSERT_EQUAL_HEX8_MESSAGE(0u, g_out[7], "sec 3 has no bits in a reply with a Code");
    request_begin(EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(IDEMIP_ICMP_PROBE_MALFORMED, hear(), "a structure with no object");
    // "does not include exactly one Interface Identification Object"
    request_begin(EMBED_TRUE);
    object_add(1u, 1u, "abcd", 4u);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_MALFORMED, hear());
    object_add(3u, IDEMIP_PROBE_BY_NAME, "eth0", 4u);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, hear(), "an object of another class made the query malformed");
    object_add(3u, IDEMIP_PROBE_BY_NAME, "eth0", 4u);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_MALFORMED, hear());
    // "The L-bit is clear and the Interface Identification Object identifies the probed interface by ifName or
    // ifIndex."
    request_begin(EMBED_FALSE);
    object_add(3u, IDEMIP_PROBE_BY_NAME, "eth0", 4u);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_MALFORMED, hear());
    request_begin(EMBED_FALSE);
    object_add(3u, IDEMIP_PROBE_BY_INDEX, "\0\0\0\1", 4u);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_MALFORMED, hear());
    // "The query is otherwise malformed."
    static const struct
    {
        embed_u8 c_type;
        embed_u8 len;
        const embed_u8 *payload;
    } bad[] = {
        {0u, 4u, pad},                      // a C-Type that sec 2.1 does not have
        {4u, 4u, pad},                      // another one
        {IDEMIP_PROBE_BY_NAME, 0u, pad},    // no name
        {IDEMIP_PROBE_BY_NAME, 4u, pad},    // a name that starts with its padding
        {IDEMIP_PROBE_BY_INDEX, 0u, pad},   // "the length is equal to 8"
        {IDEMIP_PROBE_BY_INDEX, 8u, pad},   // the same
        {IDEMIP_PROBE_BY_ADDRESS, 0u, pad}, // no AFI
        {IDEMIP_PROBE_BY_ADDRESS, 4u, pad}, // an address past the object
        {IDEMIP_PROBE_BY_ADDRESS, 8u, pad}, // the same
    };
    for (embed_word i = 0u; i < EMBED_SIZEOF(bad) / EMBED_SIZEOF(bad[0]); i++)
    {
        request_begin(EMBED_TRUE);
        object_add(3u, bad[i].c_type, bad[i].payload, bad[i].len);
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_MALFORMED, hear());
    }
    // An address with no octets, one of the wrong length for its family, and "it MUST be padded with zeroes".
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_MALFORMED,
                            ask_address(EMBED_TRUE, IDEMIP_ICMP_PROBE_AFI_IP4, g_ip4[0], 0u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_MALFORMED,
                            ask_address(EMBED_TRUE, IDEMIP_ICMP_PROBE_AFI_IP4, g_ip6, 16u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_MALFORMED,
                            ask_address(EMBED_TRUE, IDEMIP_ICMP_PROBE_AFI_IP6, g_ip4[0], 4u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_MALFORMED,
                            ask_address(EMBED_TRUE, IDEMIP_ICMP_PROBE_AFI_MAC48, g_ip4[0], 4u));
    address_request(EMBED_TRUE, IDEMIP_ICMP_PROBE_AFI_802, g_mac[0], 6u);
    g_msg[g_len - 1u] = 1u;
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_MALFORMED, hear());
}

// RFC 4884 sec 7: the structure has version 2, and its checksum is good or zero.
void test_the_extension_structure_of_a_query(void)
{
    allow_everything();
    request_begin(EMBED_TRUE);
    object_add(3u, IDEMIP_PROBE_BY_NAME, "eth0", 4u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + 10,
               .val = idemip_cksum(g_msg + 8, (embed_word)(g_len - 8u)), .width = MMGR_ENDIAN_16);
    TEST_ASSERT_EQUAL_UINT8(0u, hear());
    g_msg[10] ^= 1u;
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_MALFORMED, hear());
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + 10, .val = 0u, .width = MMGR_ENDIAN_16);
    g_msg[8] = 0x10u;
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_MALFORMED, hear());
}

// A query with no readable kind gets its Code only from a source that has some kind.
void test_a_malformed_query_of_a_stranger_gets_no_reply(void)
{
    options(EMBED_TRUE, EMBED_TRUE, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, permit(g_peer4, 4u, 32u, IDEMIP_ICMP_PROBE_ALLOW_LOCAL));
    request_begin(EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT8(NO_REPLY, hear());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK,
                          permit(g_peer4, 4u, 32u, IDEMIP_ICMP_PROBE_ALLOW_LOCAL | IDEMIP_ICMP_PROBE_ALLOW_INDEX));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_MALFORMED, hear());
}

// --- the calls --------------------------------------------------------------------------

void test_a_name_is_of_one_interface(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, NAME_SET(1u, "eth0"));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, NAME_SET(0u, "eth0"), "an interface can keep its name");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, NAME_SET(0u, "eth1"));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, NAME_SET(1u, "eth0"));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, name_set(0u, EMBED_NULL, 0u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, name_set(1u, EMBED_NULL, 0u), "two interfaces can have no name");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, NAME_SET(0u, "0123456789abcdef"));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, NAME_SET(0u, "0123456789abcdefg"));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, NAME_SET(0u, ""));
    IDEMIP_ICMP_PROBE_IO(probe)->if_args = (IcmpProbeIfArgs){.name = (const embed_u8 *)"\0a", .name_len = 2u};
    IcmpProbe.if_set(probe);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP_PROBE_IO(probe)->status);
    IDEMIP_ICMP_PROBE_IO(probe)->if_args = (IcmpProbeIfArgs){.index = IDEMIP_NETIF_COUNT};
    IcmpProbe.if_set(probe);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP_PROBE_IO(probe)->status);
    allow_everything();
    TEST_ASSERT_EQUAL_UINT8(0u, ask_name("0123456789abcdef", 16u));
}

void test_a_call_that_cannot_be_judged_is_refused(void)
{
    allow_everything();
    IcmpProbeIo *const io = IDEMIP_ICMP_PROBE_IO(probe);
    TEST_ASSERT_EQUAL_UINT8(0u, ask_name("eth0", 4u));
    const IcmpProbeRecvArgs good = io->recv_args;
    for (int i = 0; i < 7; i++)
    {
        io->recv_args = good;
        io->recv_args.now_ms += 1000u;
        io->recv_args.msg = (i == 0) ? EMBED_NULL : good.msg;
        io->recv_args.src = (i == 1) ? EMBED_NULL : good.src;
        io->recv_args.dst = (i == 2) ? EMBED_NULL : good.dst;
        io->recv_args.out = (i == 3) ? EMBED_NULL : good.out;
        io->recv_args.len = (i == 4) ? 7u : good.len;
        io->recv_args.out_cap = (i == 5) ? 7u : good.out_cap;
        io->recv_args.ip_version = (i == 6) ? 5u : 4u;
        IcmpProbe.recv(probe);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
        TEST_ASSERT_EQUAL_UINT(0u, io->out_len);
    }
    void (*const entries[])(embed_u8 *) = {IcmpProbe.bind,   IcmpProbe.if_set, IcmpProbe.set,
                                           IcmpProbe.permit, IcmpProbe.recv,   IcmpProbe.request};
    mmgr_buf_zero(probe, IDEMIP_ICMP_PROBE_BORROW);
    IcmpProbe.clear(EMBED_NULL);
    for (embed_word i = 0u; i < EMBED_SIZEOF(entries) / EMBED_SIZEOF(entries[0]); i++)
    {
        io->status = IDEMIP_OK;
        entries[i](probe);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "a borrow with no clear");
        entries[i](EMBED_NULL);
    }
}

// With no tables, the node has no interface and no neighbor to tell of.
void test_a_node_with_no_tables(void)
{
    IcmpProbe.clear(probe);
    allow_everything();
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_NO_INTERFACE, ask_index(1u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_NO_INTERFACE,
                            ask_address(EMBED_TRUE, IDEMIP_ICMP_PROBE_AFI_IP4, g_ip4[0], 4u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_NO_ENTRY,
                            ask_address(EMBED_FALSE, IDEMIP_ICMP_PROBE_AFI_IP4, g_peer4, 4u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_NO_ENTRY,
                            ask_address(EMBED_FALSE, IDEMIP_ICMP_PROBE_AFI_IP6, g_peer6, 16u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_PROBE_NO_ENTRY,
                            ask_address(EMBED_FALSE, IDEMIP_ICMP_PROBE_AFI_802, g_peer_mac, 6u));
}

// The two tables can report a row by its place, which does not make it younger.
void test_a_row_by_its_place(void)
{
    // Explicit cast narrows the read to its width.
    ArpTableIo *const arp = IDEMIP_ARP_IO(arp_mem);
    arp_add(g_peer4, g_peer_mac);
    arp->get_args.index = arp->index;
    ArpTable.get(arp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, arp->status);
    TEST_ASSERT_EQUAL_HEX32(
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_peer4, .width = MMGR_ENDIAN_32), arp->ip);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_peer_mac, arp->mac, 6u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ARP_STATE_STABLE, arp->state);
    arp->get_args.index++;
    ArpTable.get(arp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, arp->status);
    arp->get_args.index = IDEMIP_ARP_ENTRIES;
    ArpTable.get(arp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, arp->status);
    mmgr_buf_zero(arp_mem, IDEMIP_ARP_BORROW);
    arp->status = IDEMIP_OK;
    ArpTable.get(arp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, arp->status);
    ArpTable.get(EMBED_NULL);

    Nd6Io *const nd = IDEMIP_ND6_IO(nd6_mem[0]);
    nd6_add(0u, g_peer6, g_peer_mac, IDEMIP_ND6_STALE);
    nd->neighbor_args.index = nd->neighbor;
    Nd6Cache.neighbor_get(nd6_mem[0]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_STALE, nd->state);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_peer_mac, nd->lladdr, 6u);
    nd->neighbor_args.index++;
    Nd6Cache.neighbor_get(nd6_mem[0]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, nd->status);
    nd->neighbor_args.index = IDEMIP_ND6_NONE;
    Nd6Cache.neighbor_get(nd6_mem[0]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, nd->status);
    mmgr_buf_zero(nd6_mem[0], IDEMIP_ND6_BORROW);
    nd->status = IDEMIP_OK;
    Nd6Cache.neighbor_get(nd6_mem[0]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, nd->status);
    Nd6Cache.neighbor_get(EMBED_NULL);
}

// --- a request of this node ---------------------------------------------------------------

// Each request that this unit builds is one that it answers, with the ICMP checksum of its version.
//
// RFC 8335 sec 2: "Code: MUST be set to 0 and MUST be ignored upon receipt."
// RFC 8335 sec 2: "Reserved: This field MUST be set to 0 and ignored upon receipt."
// RFC 8335 sec 2: "the ICMP Extension Structure MUST contain exactly one instance of the Interface Identification
// Object"
// RFC 8335 sec 2: "If the L-bit is clear, the Interface Identification Object MUST identify the probed interface by
// address."
// RFC 8335 sec 2.1: "it MUST be padded with ASCII NULL characters."
// RFC 8335 sec 2.1: "Reserved: This field MUST be set to 0 and ignored upon receipt."
// RFC 8335 sec 4: "In either case, the responding node MUST do the following:"
void test_a_request_that_this_node_sends(void)
{
    allow_everything();
    arp_add(g_peer4, g_peer_mac);
    const IcmpProbeRequestArgs cases[] = {
        {.target = (const embed_u8 *)"wlan0", .target_len = 5u, .kind = IDEMIP_PROBE_BY_NAME, .local = EMBED_TRUE},
        {.if_index = 2u, .kind = IDEMIP_PROBE_BY_INDEX, .local = EMBED_TRUE},
        {.target = g_ip6,
         .target_len = 16u,
         .afi = IDEMIP_ICMP_PROBE_AFI_IP6,
         .kind = IDEMIP_PROBE_BY_ADDRESS,
         .local = EMBED_TRUE},
        {.target = g_peer_mac, .target_len = 6u, .afi = IDEMIP_ICMP_PROBE_AFI_802, .kind = IDEMIP_PROBE_BY_ADDRESS},
    };
    static const embed_word lens[] = {24u, 20u, 36u, 28u};
    IcmpProbeIo *const io = IDEMIP_ICMP_PROBE_IO(probe);
    for (embed_word i = 0u; i < 4u; i++)
    {
        for (embed_u8 version = 4u; version <= 6u; version += 2u)
        {
            // Explicit cast narrows the read to its width.
            fill_bytes(g_msg, 0xEEu, EMBED_SIZEOF(g_msg));
            io->request_args = cases[i];
            io->request_args.out = g_msg;
            io->request_args.out_cap = lens[i];
            io->request_args.id = 0x1234u;
            io->request_args.seq = 9u;
            io->request_args.ip_version = version;
            io->request_args.src = g_peer6;
            io->request_args.dst = g_ip6;
            IcmpProbe.request(probe);
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
            TEST_ASSERT_EQUAL_UINT(lens[i], io->out_len);
            TEST_ASSERT_EQUAL_HEX8(0xEEu, g_msg[lens[i]]);
            TEST_ASSERT_EQUAL_UINT8((version == 4u) ? 42u : 160u, g_msg[0]);
            TEST_ASSERT_EQUAL_UINT8(0u, g_msg[1]);
            TEST_ASSERT_EQUAL_HEX8(cases[i].local ? 1u : 0u, g_msg[7]);
            TEST_ASSERT_TRUE((embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_msg + 10,
                                                   .width = MMGR_ENDIAN_16) != 0u &&
                             idemip_cksum_valid(g_msg + 8, (embed_word)(lens[i] - 8u)));
            if (version == 4u)
            {
                TEST_ASSERT_TRUE(idemip_cksum_valid(g_msg, lens[i]));
            }
            else
            {
                const embed_u16 sum = idemip_icmp6_cksum(g_msg);
                EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + 2, .val = 0u, .width = MMGR_ENDIAN_16);
                TEST_ASSERT_EQUAL_HEX16(idemip_icmp6_cksum_compute(g_msg, lens[i], g_peer6, g_ip6), sum);
            }
            // Explicit cast narrows the read to its width.
            g_len = lens[i];
            g_now += 1000u;
            TEST_ASSERT_EQUAL_UINT8(0u, hear_from(version, (version == 4u) ? g_peer4 : g_peer6, 0u, EMBED_FALSE));
            TEST_ASSERT_EQUAL_UINT8((version == 4u) ? 43u : 161u, g_out[0]);
            TEST_ASSERT_EQUAL_HEX16(0x1234u, (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_out + 4,
                                                                   .width = MMGR_ENDIAN_16));
            TEST_ASSERT_EQUAL_UINT8(9u, g_out[6]);
            if (version == 6u)
            {
                const embed_u16 sum = idemip_icmp6_cksum(g_out);
                EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_out + 2, .val = 0u, .width = MMGR_ENDIAN_16);
                TEST_ASSERT_EQUAL_HEX16(idemip_icmp6_cksum_compute(g_out, 8u, g_ip6, g_peer6), sum);
            }
            // One octet less has no place for it.
            io->request_args.out_cap = (embed_word)(lens[i] - 1u);
            IcmpProbe.request(probe);
            TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
            TEST_ASSERT_EQUAL_UINT(0u, io->out_len);
        }
    }
}

// Sec 2: "If the L-bit is clear, the Interface Identification Object MUST identify the probed interface by address."
void test_a_request_that_no_node_may_send(void)
{
    const IcmpProbeRequestArgs good = {.out = g_msg,
                                       .target = g_ip4[0],
                                       .out_cap = EMBED_SIZEOF(g_msg),
                                       .target_len = 4u,
                                       .afi = IDEMIP_ICMP_PROBE_AFI_IP4,
                                       .kind = IDEMIP_PROBE_BY_ADDRESS,
                                       .ip_version = 4u};
    IcmpProbeIo *const io = IDEMIP_ICMP_PROBE_IO(probe);
    for (int i = 0; i < 10; i++)
    {
        IcmpProbeRequestArgs *const args = &io->request_args;
        *args = good;
        args->kind = (i == 1) ? IDEMIP_PROBE_BY_NAME : (i == 2) ? IDEMIP_PROBE_BY_INDEX : args->kind;
        args->kind = (i == 3) ? (IdemIpProbeKind)0 : (i == 4) ? (IdemIpProbeKind)4 : args->kind;
        args->target = (i == 5) ? EMBED_NULL : args->target;
        args->target_len = (i == 6) ? 0u : args->target_len;
        args->out = (i == 7) ? EMBED_NULL : args->out;
        args->ip_version = (i == 8) ? 5u : (i == 9) ? 6u : 4u; // ICMPv6 needs the addresses of its checksum
        IcmpProbe.request(probe);
        TEST_ASSERT_EQUAL_INT((i == 0) ? IDEMIP_OK : IDEMIP_ERR, io->status);
    }
    io->request_args = good;
    io->request_args.ip_version = 6u;
    io->request_args.src = g_peer6;
    IcmpProbe.request(probe);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
}

// --- the path of a frame --------------------------------------------------------------------

static embed_u8 g_frame[256];
static embed_u8 g_reply_frame[128];

static void dispatch_up(embed_u8 *with)
{
    idemip_test_borrow(&work, IDEMIP_DISPATCH_BORROW, idemip_owner_dispatch);
    idemip_test_borrow(&vlan_mem, IDEMIP_VLAN_BORROW, idemip_owner_vlan);
    idemip_test_borrow(&ip4_addr_mem, IDEMIP_IP4_ADDR_BORROW, idemip_owner_ip4_addr);
    idemip_test_borrow(&ip6_addr_mem, IDEMIP_IP6_ADDR_BORROW, idemip_owner_ip6_addr);
    idemip_test_borrow(&icmp_mem, IDEMIP_ICMP_IN_BORROW, idemip_owner_icmp_in);
    idemip_test_borrow(&icmp6_mem, IDEMIP_ICMP6_IN_BORROW, idemip_owner_icmp6_in);
    idemip_test_borrow(&stats_mem, IDEMIP_STATS_BORROW, idemip_owner_stats);
    Vlan.clear(vlan_mem);
    Ip4Addr.clear(ip4_addr_mem);
    Ip6Addr.clear(ip6_addr_mem);
    IcmpIn.clear(icmp_mem);
    Icmp6In.clear(icmp6_mem);
    Stats.clear(stats_mem);
    Dispatch.clear(work);
    DispatchIo *const io = IDEMIP_DISPATCH_IO(work);
    io->bind_args = (DispatchBindArgs){.stats = stats_mem,
                                       .netif = netif_mem,
                                       .vlan = vlan_mem,
                                       .arp = arp_mem,
                                       .ip4_addr = ip4_addr_mem,
                                       .icmp_in = icmp_mem,
                                       .ip6_addr = ip6_addr_mem,
                                       .icmp6_in = icmp6_mem,
                                       .icmp_probe = with};
    Dispatch.bind(work);
    io->if_args = (DispatchIfArgs){0};
    Dispatch.if_bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
}

// The message in a frame for this node. Its type is of the version, and its checksum is good.
static const DispatchIo *frame_in(embed_u8 version, embed_u8 type, const embed_u8 *dst)
{
    fill_bytes(g_frame, 0u, EMBED_SIZEOF(g_frame));
    fill_bytes(g_reply_frame, 0u, EMBED_SIZEOF(g_reply_frame));
    idemip_eth_build(g_frame, g_mac[0], g_peer_mac,
                     (embed_u16)((version == 4u) ? IDEMIP_ETHERTYPE_IPV4 : IDEMIP_ETHERTYPE_IPV6));
    embed_u8 *const ip = g_frame + IDEMIP_ETH_OFF_PAYLOAD;
    const embed_word hdr_len = (version == 4u) ? 20u : 40u;
    g_msg[0] = type;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + 2, .val = 0u, .width = MMGR_ENDIAN_16);
    if (version == 4u)
    {
        // Explicit cast narrows the read to its width.
        const IdemIpIp4Fields fields = {
            .total_len = (embed_u16)(hdr_len + g_len),
            .id = 1u,
            .ttl = 64u,
            .proto = IDEMIP_IP4_PROTO_ICMP,
            .src = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_peer4, .width = MMGR_ENDIAN_32),
            .dst = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = dst, .width = MMGR_ENDIAN_32)};
        idemip_ip4_build(ip, &fields);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + 2, .val = idemip_cksum(g_msg, g_len),
                   .width = MMGR_ENDIAN_16);
    }
    else
    {
        ip[0] = 0x60u;
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ip + 4, .val = (embed_u16)g_len, .width = MMGR_ENDIAN_16);
        ip[6] = 58u;
        ip[7] = 64u;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ip + 8, .src = g_peer6, .bytes = 16u);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ip + 24, .src = dst, .bytes = 16u);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + 2,
                   .val = idemip_icmp6_cksum_compute(g_msg, g_len, g_peer6, dst), .width = MMGR_ENDIAN_16);
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ip + hdr_len, .src = g_msg, .bytes = g_len);
    DispatchIo *const io = IDEMIP_DISPATCH_IO(work);
    g_now += 1000u;
    io->input_args = (DispatchInputArgs){.frame = g_frame,
                                         .len = (embed_u16)(IDEMIP_ETH_OFF_PAYLOAD + hdr_len + g_len),
                                         .out = g_reply_frame,
                                         .out_cap = EMBED_SIZEOF(g_reply_frame),
                                         .now_ms = g_now,
                                         .desc = IDEMIP_DISPATCH_DESC_NONE};
    Dispatch.input(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    return io;
}

static embed_u32 type_count(embed_u8 version, embed_u8 type, embed_bool out)
{
    IDEMIP_STATS_IO(stats_mem)->icmp_args = (StatsIcmpArgs){.ip_version = version, .type = type, .out = out};
    Stats.icmp_count(stats_mem);
    return IDEMIP_STATS_IO(stats_mem)->value;
}

// Sec 4 has the reply go with a TTL of 255, CS0 and DF, so the path says which reply it is.
void test_a_frame_with_a_request_gets_a_reply(void)
{
    allow_everything();
    dispatch_up(probe);
    for (embed_u8 version = 4u; version <= 6u; version += 2u)
    {
        const embed_u8 *const dst = (version == 4u) ? g_ip4[0] : g_ip6;
        const embed_u8 ask = (version == 4u) ? IDEMIP_ICMP_EXT_ECHO : IDEMIP_ICMP6_EXT_ECHO;
        request_begin(EMBED_TRUE);
        object_add(3u, IDEMIP_PROBE_BY_NAME, "eth0", 4u);
        const DispatchIo *const io = frame_in(version, ask, dst);
        TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_SEND | IDEMIP_DISPATCH_ACT_PROBE | IDEMIP_DISPATCH_ACT_DELIVER,
                                io->act);
        TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_ICMP, io->pcb_kind);
        TEST_ASSERT_EQUAL_UINT32(g_now, IDEMIP_ICMP_PROBE_IO(probe)->recv_args.now_ms);
        TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_ICMP_PROBE_IO(probe)->recv_args.netif);
        TEST_ASSERT_EQUAL_UINT(8u, io->out_len);
        TEST_ASSERT_EQUAL_UINT8(ask + 1u, g_reply_frame[0]);
        TEST_ASSERT_EQUAL_HEX8(0x07u, g_reply_frame[7]);
        if (version == 4u)
        {
            TEST_ASSERT_TRUE(idemip_cksum_valid(g_reply_frame, 8u));
        }
        else
        {
            const embed_u16 sum = idemip_icmp6_cksum(g_reply_frame);
            EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_reply_frame + 2, .val = 0u, .width = MMGR_ENDIAN_16);
            TEST_ASSERT_EQUAL_HEX16(idemip_icmp6_cksum_compute(g_reply_frame, 8u, g_ip6, g_peer6), sum);
        }
        TEST_ASSERT_EQUAL_UINT32(1u, type_count(version, ask, EMBED_FALSE) * IDEMIP_ENABLE_ICMP_MSG_STATS +
                                         !IDEMIP_ENABLE_ICMP_MSG_STATS);
        TEST_ASSERT_EQUAL_UINT32(1u,
                                 type_count(version, (embed_u8)(ask + 1u), EMBED_TRUE) * IDEMIP_ENABLE_ICMP_MSG_STATS +
                                     !IDEMIP_ENABLE_ICMP_MSG_STATS);
        // An echo of RFC 792 or RFC 4443 is not one of these replies.
        g_len = 12u;
        const DispatchIo *const echo = frame_in(version, (version == 4u) ? 8u : 128u, dst);
        TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_SEND | IDEMIP_DISPATCH_ACT_DELIVER, echo->act);
        // The answer to a request of this node goes to the user. One with no eight octets is not whole.
        g_len = 8u;
        const DispatchIo *const answer = frame_in(version, (embed_u8)(ask + 1u), dst);
        TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_USER | IDEMIP_DISPATCH_ACT_DELIVER, answer->act);
        TEST_ASSERT_EQUAL_HEX8(ask + 1u, g_frame[answer->payload_off]);
        TEST_ASSERT_EQUAL_UINT(8u, answer->payload_len);
        g_len = 8u;
        const DispatchIo *const unknown = frame_in(version, (embed_u8)(ask + 2u), dst);
        TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_DROP, unknown->act);
        TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NO_PCB, unknown->drop);
        for (embed_u8 type = ask; type <= ask + 1u; type++)
        {
            g_len = 6u;
            const DispatchIo *const cut = frame_in(version, type, dst);
            TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_DROP, cut->act);
            TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_SHORT, cut->drop);
        }
    }
}

// "The node does not recognize ICMP Extended Echo Request messages", and a request that the policy refuses.
void test_a_frame_with_a_request_that_gets_none(void)
{
    static const embed_u8 subnet[4] = {192u, 0u, 2u, 255u};
    allow_everything();
    for (int i = 0; i < 3; i++)
    {
        dispatch_up((i == 0) ? EMBED_NULL : probe);
        if (i == 2)
        {
            options(EMBED_FALSE, EMBED_TRUE, EMBED_TRUE);
        }
        for (embed_u8 version = 4u; version <= 6u; version += 2u)
        {
            request_begin(EMBED_TRUE);
            object_add(3u, IDEMIP_PROBE_BY_NAME, "eth0", 4u);
            const embed_u8 *const dst = (version == 4u) ? g_ip4[0] : g_ip6;
            const embed_u8 ask = (version == 4u) ? IDEMIP_ICMP_EXT_ECHO : IDEMIP_ICMP6_EXT_ECHO;
            const DispatchIo *io = frame_in(version, ask, (i == 1 && version == 4u) ? subnet : dst);
            if (i == 1 && version == 6u)
            {
                continue;
            }
            TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_DROP, io->act);
            TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NO_PCB, io->drop);
            if (i == 0)
            {
                io = frame_in(version, (embed_u8)(ask + 1u), dst);
                TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_DROP, io->act);
            }
        }
    }
}
