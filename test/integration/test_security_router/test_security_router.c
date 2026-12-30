// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The labels of RFC 1108 through a router with two interfaces: what it takes, what it says of a datagram that it does
// not take, and what it sends on. Interface 0 takes Confidential to Secret, and a datagram with no option is
// Confidential there.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "test/support/router.h"

#include "src/core/dispatch.h"
#include "src/ethernet/vlan.h"
#include "src/icmp/icmp.h"
#include "src/icmp/icmp_defines.h"
#include "src/icmp/icmp_in.h"
#include "src/ip/ip4_reass.h"
#include "src/ip/ip4_security.h"
#include "src/raw/raw_pcb.h"
#include <unity.h>

#define TOP IDEMIP_IP4_SECURITY_TOP_SECRET
#define SECRET IDEMIP_IP4_SECURITY_SECRET
#define CONFIDENTIAL IDEMIP_IP4_SECURITY_CONFIDENTIAL
#define OPEN IDEMIP_IP4_SECURITY_UNCLASSIFIED
#define GENSER IDEMIP_IP4_SECURITY_GENSER
#define NSA IDEMIP_IP4_SECURITY_NSA
// RFC 3692 has this protocol for experiments. A socket of this node takes it.
#define OURS 253u

static const Ip4SecurityTerm g_every[] = {{.all = 0u, .any = IDEMIP_IP4_SECURITY_AUTHORITIES}};
static const Ip4SecurityTerm g_genser[] = {{.all = 0u, .any = GENSER}};
static const Ip4SecuritySystem g_system = {
    .in = {g_every, 1u}, .out = {g_every, 1u}, .level_max = TOP, .level_min = OPEN};

static Ip4SecurityPort g_port[2];
static embed_u8 *g_dispatch;
static embed_u8 *g_vlan;
static embed_u8 *g_raw;
static embed_u8 *g_icmp4;
static embed_u8 *g_reass;
static embed_u8 g_out[IDEMIP_ETH_FRAME_MAX];
static embed_u8 g_frame[4][IDEMIP_ETH_FRAME_MAX];
static unsigned g_frames;

static DispatchIo *seen(void)
{
    return IDEMIP_DISPATCH_IO(g_dispatch);
}

static void secure(embed_u8 index, const Ip4SecurityPort *port)
{
    NetifIo *const nf = IDEMIP_NETIF_IO(r.netif);
    nf->if_args = (NetifIfArgs){.security = port, .index = index};
    Netif.set_security(r.netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
}

void setUp(void)
{
    router_up();
    g_frames = 0u;
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        g_port[i] = (Ip4SecurityPort){.system = &g_system,
                                      .in = {g_every, 1u},
                                      .out = {g_every, 1u},
                                      .implicit = {.authority = 0u, .level = CONFIDENTIAL},
                                      .authority_error = GENSER,
                                      .level_max = SECRET,
                                      .level_min = CONFIDENTIAL};
        secure(i, &g_port[i]);
    }
    idemip_test_borrow(&g_dispatch, IDEMIP_DISPATCH_BORROW, idemip_owner_dispatch);
    idemip_test_borrow(&g_vlan, IDEMIP_VLAN_BORROW, idemip_owner_vlan);
    idemip_test_borrow(&g_raw, IDEMIP_RAW_PCB_BORROW, idemip_owner_raw_pcb);
    idemip_test_borrow(&g_icmp4, IDEMIP_ICMP_IN_BORROW, idemip_owner_icmp_in);
    idemip_test_borrow(&g_reass, IDEMIP_IP4_REASS_BORROW, idemip_owner_ip4_reass);
    Vlan.clear(g_vlan);
    RawPcb.clear(g_raw);
    IcmpIn.clear(g_icmp4);
    Ip4Reass.clear(g_reass);
    IDEMIP_RAW_PCB_IO(g_raw)->open_args.proto = OURS;
    IDEMIP_RAW_PCB_IO(g_raw)->open_args.ip_version = 4u;
    RawPcb.open(g_raw);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_RAW_PCB_IO(g_raw)->status);
    Dispatch.clear(g_dispatch);
    seen()->bind_args = (DispatchBindArgs){.stats = r.stats,
                                           .netif = r.netif,
                                           .loopif = r.loopif,
                                           .vlan = g_vlan,
                                           .raw_pcb = g_raw,
                                           .output = r.output,
                                           .forward = r.forward,
                                           .arp = r.arp,
                                           .ip4_addr = r.ip4_addr,
                                           .icmp_in = g_icmp4,
                                           .ip4_reass = g_reass};
    Dispatch.bind(g_dispatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, seen()->status);
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        seen()->if_args = (DispatchIfArgs){.dma = r.dma[i], .index = i};
        Dispatch.if_bind(g_dispatch);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, seen()->status);
    }
}

void tearDown(void)
{
    // Each borrow goes back with the pool of the case.
}

// --- the datagrams -----------------------------------------------------------

// A datagram with @p options octets of No Operation, and this protocol.
static embed_u8 *plain(embed_u32 dst, embed_u8 proto, embed_word options, embed_word len)
{
    embed_u8 *const ip = r_datagram4(R4_HOST0, dst, options, len);
    ip[IDEMIP_IP4_OFF_PROTO] = proto;
    idemip_ip4_recksum(ip);
    return ip;
}

static embed_u8 *labelled(embed_u32 dst, embed_u8 proto, embed_u8 level, embed_u16 authority, embed_word len)
{
    embed_u8 *const ip = plain(dst, proto, 4u, len);
    ip[20] = 130u;
    ip[21] = 4u;
    ip[22] = level;
    ip[23] = (embed_u8)(authority >> 8);
    idemip_ip4_recksum(ip);
    return ip;
}

static void arrive(const embed_u8 *ip)
{
    embed_u8 *const frame = g_frame[g_frames & 3u];
    g_frames++;
    const embed_word len = idemip_ip4_total_len(ip);
    idemip_eth_build(frame, r_mac[0], r_host_mac[0], IDEMIP_ETHERTYPE_IPV4);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = frame + IDEMIP_ETH_HDR_LEN, .src = ip, .bytes = len);
    seen()->input_args = (DispatchInputArgs){.frame = frame,
                                             .len = IDEMIP_ETH_HDR_LEN + len,
                                             .out = g_out,
                                             .out_cap = EMBED_SIZEOF(g_out),
                                             .now_ms = ROUTER_NOW,
                                             .rand = 1u,
                                             .desc = (embed_u16)(g_frames & 3u),
                                             .netif = 0u};
    Dispatch.input(g_dispatch);
}

// The last frame got this error, with the label of RFC 1108 sec 2.8.1: PORT-LEVEL-MIN and PORT-AUTHORITY-ERROR.
static void refused(unsigned index, embed_u8 type, embed_u8 code, embed_u32 word)
{
    static const embed_u8 option[] = {130u, 4u, CONFIDENTIAL, 0x80u};
    const embed_u8 *const ip = r_sent(index, 0u, r_host_mac[0]);
    const embed_u8 *const msg = ip + 24u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_SECURITY, seen()->drop);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(ip, (embed_word)(r_log_len[index] - IDEMIP_ETH_HDR_LEN)));
    TEST_ASSERT_EQUAL_UINT32(24u, idemip_ip4_hdr_len(ip));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(option, ip + 20u, EMBED_SIZEOF(option));
    TEST_ASSERT_EQUAL_HEX32(R4_HOST0, idemip_ip4_dst(ip));
    TEST_ASSERT_EQUAL_UINT8(type, msg[0]);
    TEST_ASSERT_EQUAL_UINT8(code, msg[1]);
    TEST_ASSERT_EQUAL_HEX32(
        word, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + 4u, .width = MMGR_ENDIAN_32));
}

static void delivered(embed_u8 level, embed_u16 authority)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, seen()->drop);
    TEST_ASSERT_NOT_EQUAL_UINT32(0u, seen()->act & IDEMIP_DISPATCH_ACT_DELIVER);
    TEST_ASSERT_EQUAL_HEX8(level, seen()->label.level);
    TEST_ASSERT_EQUAL_HEX16(authority, seen()->label.authority);
}

// --- what comes in -----------------------------------------------------------

// RFC 1108 sec 2.7: a datagram with no option "is presumed to be implicitly labelled based on the port via which the
// datagram is received."
//
// RFC 1108 sec 2.7.1: "the datagram shall be processed as though no Protection Authority Flags were set."
void test_a_datagram_brings_its_label(void)
{
    arrive(labelled(R4_OWN0, OURS, SECRET, GENSER | NSA, 8u));
    delivered(SECRET, GENSER | NSA);
    arrive(plain(R4_OWN0, OURS, 0u, 8u));
    delivered(CONFIDENTIAL, 0u);
    // RFC 1108 sec 2.7: "all systems must be capable of accepting datagrams containing this option, irrespective of
    // whether the option is processed or not."
    secure(0u, EMBED_NULL);
    arrive(labelled(R4_OWN0, OURS, TOP, NSA, 8u));
    delivered(0u, 0u);
    TEST_ASSERT_EQUAL_UINT(0u, r_logged);
}

// RFC 1108 sec 2.8.1: "an ICMP Parameter Problem Missing Option (Type = 12, Code = 1) message is transmitted in
// response. The Pointer field of the ICMP should be set to the value '130' to indicate the type of option missing."
//
// RFC 1108 sec 2.5: "This parameter is meaningful only if PORT-BSO-REQUIRED-RECEIVE = FALSE, otherwise receipt of an
// unlabelled datagram results in an error response."
// RFC 1108 sec 2.5: "indicates whether all datagrams received via this network port must contain a Basic Security
// Option."
// RFC 1108 sec 2.7: "the parameters PORT-BSO-REQUIRED-TRANSMIT and PORT-BSO-REQUIRED-RECEIVE are used to specify the
// local security policy with regard to requiring the presence of this option on transmitted and received datagrams,
// respectively, on a per-port basis."
// RFC 1108 sec 2.7.2: "any received datagram must contain a Basic Security Option and a missing BSO results in an ICMP
// error response as specified in Section 2.8.1."
void test_a_missing_option_gets_an_error(void)
{
    g_port[0].required_receive = EMBED_TRUE;
    g_port[0].required_transmit = EMBED_TRUE;
    secure(0u, &g_port[0]);
    arrive(plain(R4_OWN0, OURS, 0u, 8u));
    refused(0u, IDEMIP_ICMP_PARAMETER_PROBLEM, IDEMIP_ICMP_PP_MISSING_OPTION, 130u << 24);
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_IN_HDR_ERRORS));
    // The same for a datagram to another host.
    arrive(plain(R4_HOST1, 17u, 0u, 8u));
    refused(1u, IDEMIP_ICMP_PARAMETER_PROBLEM, IDEMIP_ICMP_PP_MISSING_OPTION, 130u << 24);
    TEST_ASSERT_EQUAL_UINT(2u, r_logged);
}

// RFC 1108 sec 2.8.1: "The pointer field is set to the malformed Basic Security Option."
void test_a_malformed_option_gets_an_error(void)
{
    embed_u8 *const ip = plain(R4_OWN0, OURS, 8u, 8u);
    ip[22] = 130u;
    ip[23] = 3u;
    ip[24] = 0xF1u; // Reserved 1
    idemip_ip4_recksum(ip);
    arrive(ip);
    refused(0u, IDEMIP_ICMP_PARAMETER_PROBLEM, IDEMIP_ICMP_PP_POINTER, 22u << 24);
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_IN_HDR_ERRORS));
}

// RFC 1108 sec 2.8.2
//
// RFC 1812 sec 4.2.2.1: "Routers SHOULD IMPLEMENT the revised security option described in [INTERNET:5]."
// RFC 1812 sec 5.3.13.2: "Routers SHOULD IMPLEMENT the revised security option described in [INTERNET:5]."
void test_a_label_out_of_range_gets_an_error(void)
{
    arrive(labelled(R4_OWN0, OURS, TOP, 0u, 8u));
    refused(0u, IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_HOST_PROHIBITED, 0u);
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_IN_DISCARDS));
    arrive(labelled(R4_HOST1, 17u, TOP, 0u, 8u));
    refused(1u, IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_HOST_PROHIBITED, 0u);
}

// RFC 1108 sec 2.8: "if the error is triggered by receipt of an ICMP, the ICMP is discarded and no response is
// permitted"
void test_a_bad_label_of_icmp_gets_no_answer(void)
{
    embed_u8 *const ip = labelled(R4_OWN0, IDEMIP_IP4_PROTO_ICMP, TOP, 0u, 16u);
    idemip_icmp_build_echo(ip + 24u, (embed_u8)IDEMIP_ICMP_ECHO, 7u, 1u, 16u);
    arrive(ip);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_SECURITY, seen()->drop);
    ip[22] = 0u;
    idemip_ip4_recksum(ip);
    arrive(ip);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_SECURITY, seen()->drop);
    TEST_ASSERT_EQUAL_UINT(0u, r_logged);
}

// RFC 1812 sec 4.3.2.3: "the ICMP datagram SHOULD contain as much of the original datagram as possible without the
// length of the ICMP datagram exceeding 576 bytes." The label is a part of that length.
void test_an_error_with_a_label_has_576_octets_at_most(void)
{
    arrive(labelled(R4_OWN0, OURS, TOP, 0u, 1000u));
    refused(0u, IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_HOST_PROHIBITED, 0u);
    TEST_ASSERT_EQUAL_UINT16(576u, idemip_ip4_total_len(r_sent(0u, 0u, r_host_mac[0])));
    // An error of another kind has the label of the datagram that it is about.
    arrive(labelled(R4_OWN0, 200u, SECRET, NSA, 1000u));
    const embed_u8 *const ip = r_sent(1u, 0u, r_host_mac[0]);
    static const embed_u8 option[] = {130u, 4u, SECRET, 0x10u};
    TEST_ASSERT_EQUAL_UINT16(576u, idemip_ip4_total_len(ip));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(option, ip + 20u, EMBED_SIZEOF(option));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_DU_PROTOCOL, ip[25]);
}

// An answer goes out with the label of what it answers.
void test_an_echo_reply_has_the_label_of_its_request(void)
{
    static const embed_u8 option[] = {130u, 4u, SECRET, 0x80u};
    embed_u8 *ip = labelled(R4_OWN0, IDEMIP_IP4_PROTO_ICMP, SECRET, GENSER, 16u);
    idemip_icmp_build_echo(ip + 24u, (embed_u8)IDEMIP_ICMP_ECHO, 7u, 1u, 16u);
    arrive(ip);
    const embed_u8 *out = r_sent(0u, 0u, r_host_mac[0]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(option, out + 20u, EMBED_SIZEOF(option));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_ECHO_REPLY, out[24]);
    // RFC 1108 sec 2.7.3: "this RFC recommends that the default be transmission of unlabelled datagrams."
    ip = plain(R4_OWN0, IDEMIP_IP4_PROTO_ICMP, 0u, 16u);
    idemip_icmp_build_echo(ip + 20u, (embed_u8)IDEMIP_ICMP_ECHO, 7u, 2u, 16u);
    arrive(ip);
    out = r_sent(1u, 0u, r_host_mac[0]);
    TEST_ASSERT_EQUAL_UINT32(20u, idemip_ip4_hdr_len(out));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_ECHO_REPLY, out[20]);
}

// One datagram has one label. The fragments of two do not make a datagram.
void test_fragments_with_two_labels_do_not_combine(void)
{
    static const embed_u8 second[3] = {CONFIDENTIAL, SECRET, SECRET};
    static const embed_u16 authority[3] = {0u, NSA, 0u};
    // The frames of the suite are in no ring, so a fragment has no descriptor to keep.
    seen()->if_args = (DispatchIfArgs){.index = 0u};
    Dispatch.if_bind(g_dispatch);
    for (unsigned i = 0u; i < 3u; i++)
    {
        embed_u8 *ip = labelled(R4_OWN0, OURS, SECRET, 0u, 8u);
        idemip_ip4_set_flags_frag(ip, IDEMIP_IP4_FLAG_MF);
        idemip_ip4_recksum(ip);
        if (i == 0u)
        {
            arrive(ip);
        }
        ip = labelled(R4_OWN0, OURS, second[i], authority[i], 8u);
        idemip_ip4_set_flags_frag(ip, 1u);
        idemip_ip4_recksum(ip);
        arrive(ip);
        TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, seen()->drop);
        TEST_ASSERT_EQUAL_UINT32((i == 2u) ? 1u : 0u, r_count(IDEMIP_STAT_IP4_REASM_OKS));
    }
    delivered(SECRET, 0u);
}

// --- what goes on ------------------------------------------------------------

static const embed_u8 *onward(unsigned index, embed_word hdr_len)
{
    const embed_u8 *const ip = r_sent(index, 1u, r_host_mac[1]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, seen()->drop);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(ip, (embed_word)(r_log_len[index] - IDEMIP_ETH_HDR_LEN)));
    TEST_ASSERT_EQUAL_UINT32(hdr_len, idemip_ip4_hdr_len(ip));
    return ip;
}

void test_a_label_goes_on_with_its_datagram(void)
{
    const embed_u8 *const ip = labelled(R4_HOST1, 17u, SECRET, NSA, 40u);
    arrive(ip);
    const embed_u8 *const out = onward(0u, 24u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ip + 20u, out + 20u, 44u);
    arrive(plain(R4_HOST1, 17u, 0u, 40u));
    (void)onward(1u, 20u);
    // The level of the implicit label with an authority is another label.
    arrive(labelled(R4_HOST1, 17u, CONFIDENTIAL, GENSER, 40u));
    TEST_ASSERT_EQUAL_HEX8(0x80u, onward(2u, 24u)[23]);
}

// The other link reads another label from a header with none, or it requires the option.
void test_a_datagram_with_no_option_gets_its_label(void)
{
    static const embed_u8 option[] = {130u, 3u, CONFIDENTIAL, 1u, 7u, 3u, 4u, 0u};
    g_port[1].implicit.level = SECRET;
    embed_u8 *ip = plain(R4_HOST1, 17u, 4u, 40u);
    ip[20] = 7u;
    ip[21] = 3u;
    ip[22] = 4u;
    ip[23] = 0u;
    idemip_ip4_recksum(ip);
    arrive(ip);
    const embed_u8 *out = onward(0u, 28u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(option, out + 20u, EMBED_SIZEOF(option));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ip + 24u, out + 28u, 40u);

    g_port[1].implicit.level = CONFIDENTIAL;
    g_port[1].required_transmit = EMBED_TRUE;
    ip = plain(R4_HOST1, 17u, 0u, 40u);
    arrive(ip);
    out = onward(1u, 24u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(option, out + 20u, 4u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ip + 20u, out + 24u, 40u);
}

// RFC 1108 sec 2: "The DoD Basic Security option must be copied on fragmentation." The source hears of an MTU that has
// room for the label.
void test_the_label_counts_in_the_length_of_the_datagram(void)
{
    static const embed_u8 option[] = {130u, 3u, CONFIDENTIAL, 1u};
    r_bind_netif(1u, 600u);
    secure(1u, &g_port[1]);
    g_port[1].required_transmit = EMBED_TRUE;
    arrive(plain(R4_HOST1, 17u, 0u, 580u));
    TEST_ASSERT_EQUAL_UINT(2u, r_logged);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(option, onward(0u, 24u) + 20u, EMBED_SIZEOF(option));
    // RFC 791 sec 3.1 has no No Operation in a later fragment, so its last octet is the End of Option List.
    TEST_ASSERT_EQUAL_HEX8_ARRAY(option, onward(1u, 24u) + 20u, 3u);
    embed_u8 *const ip = plain(R4_HOST1, 17u, 0u, 580u);
    idemip_ip4_set_flags_frag(ip, IDEMIP_IP4_FLAG_DF);
    idemip_ip4_recksum(ip);
    arrive(ip);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_FORWARD, seen()->drop);
    const embed_u8 *const msg = r_sent(2u, 0u, r_host_mac[0]) + 20u;
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_DU_FRAG_NEEDED, msg[1]);
    TEST_ASSERT_EQUAL_UINT16(596u, (embed_u16)((msg[6] << 8) | msg[7]));
}

static void barred(unsigned index)
{
    static const embed_u8 option[] = {130u, 4u, CONFIDENTIAL, 0x80u};
    const embed_u8 *const ip = r_sent(index, 0u, r_host_mac[0]);
    TEST_ASSERT_EQUAL_UINT(index + 1u, r_logged);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_FORWARD, seen()->drop);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(option, ip + 20u, EMBED_SIZEOF(option));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_DEST_UNREACHABLE, ip[24]);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_DU_HOST_PROHIBITED, ip[25]);
}

// RFC 1108 sec 2.7.3: "PORT-LEVEL-MAX >= DG-LEVEL >= PORT-LEVEL-MIN and DG-AUTHORITY =< PORT-AUTHORITY-OUT" for each
// datagram that a system transmits. sec 2.9 has the answer.
void test_a_label_that_the_next_link_does_not_take(void)
{
    g_port[1].level_max = CONFIDENTIAL;
    arrive(labelled(R4_HOST1, 17u, SECRET, 0u, 8u));
    barred(0u);
    g_port[1].level_max = SECRET;
    g_port[1].out = (Ip4SecuritySet){g_genser, 1u};
    arrive(labelled(R4_HOST1, 17u, SECRET, NSA, 8u));
    barred(1u);
    // RFC 1108 sec 2.8 has no answer to ICMP.
    embed_u8 *const ip = labelled(R4_HOST1, IDEMIP_IP4_PROTO_ICMP, SECRET, NSA, 16u);
    idemip_icmp_build_echo(ip + 24u, (embed_u8)IDEMIP_ICMP_ECHO, 7u, 1u, 16u);
    arrive(ip);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_FORWARD, seen()->drop);
    TEST_ASSERT_EQUAL_UINT(2u, r_logged);
    TEST_ASSERT_EQUAL_UINT32(3u, r_count(IDEMIP_STAT_IP4_IN_DISCARDS));
}

// A datagram of a group has the same rules for its label on each link. No message goes back.
//
// RFC 1108 sec 2.7: "Each datagram transmitted or received by the system must be processed in accordance with the
// per-port and system-wide security parameters configured for the system."
void test_a_group_goes_only_where_its_label_can(void)
{
#if IDEMIP_RUNS_QUERIER
    static const embed_u8 group[16] = {0xEFu, 1u, 2u, 3u};
    static embed_u8 *querier;
    idemip_test_borrow(&querier, IDEMIP_QUERIER_BORROW, idemip_owner_querier);
    Querier.clear(querier);
    QuerierIo *const q = IDEMIP_QUERIER_IO(querier);
    q->if_args = (QuerierIfArgs){.now_ms = ROUTER_NOW, .netif = 1u, .ip_version = 4u, .on = EMBED_TRUE};
    Querier.if_set(querier);
    q->record_args = (QuerierRecordArgs){
        .group = group, .now_ms = ROUTER_NOW, .netif = 1u, .ip_version = 4u, .type = (embed_u8)IDEMIP_IGMP_IS_EX};
    Querier.record(querier);
    IDEMIP_FORWARD_IO(r.forward)->bind_args.querier = querier;
    Forward.bind(r.forward);
    r_bind_forward_if(0u);
    r_bind_forward_if(1u);
    g_port[1].level_max = CONFIDENTIAL;
    arrive(labelled(0xEF010203u, 17u, SECRET, NSA, 8u));
    TEST_ASSERT_EQUAL_UINT(0u, r_logged);
    g_port[1].level_max = SECRET;
    arrive(labelled(0xEF010203u, 17u, SECRET, NSA, 8u));
    TEST_ASSERT_EQUAL_UINT(1u, r_logged);
    g_port[1].required_transmit = EMBED_TRUE;
    arrive(plain(0xEF010203u, 17u, 0u, 8u));
    TEST_ASSERT_EQUAL_UINT(2u, r_logged);
    const embed_u8 *const out = r_log[1] + IDEMIP_ETH_HDR_LEN;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(out, 32u));
    TEST_ASSERT_EQUAL_UINT32(24u, idemip_ip4_hdr_len(out));
    TEST_ASSERT_EQUAL_HEX8(CONFIDENTIAL, out[22]);
    // The link that it comes by does not take the label, and this node is no member of the group.
    g_port[0].level_max = CONFIDENTIAL;
    arrive(labelled(0xEF010203u, 17u, SECRET, NSA, 8u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_SECURITY, seen()->drop);
    TEST_ASSERT_EQUAL_UINT(2u, r_logged);
#else
    TEST_IGNORE_MESSAGE("the build has no multicast router");
#endif
}

// A header with no room for the label takes the datagram no further.
void test_a_header_that_is_full_takes_no_label(void)
{
    g_port[1].required_transmit = EMBED_TRUE;
    arrive(plain(R4_HOST1, 17u, 40u, 8u));
    barred(0u);
    arrive(plain(R4_HOST1, 17u, 36u, 8u));
    (void)onward(1u, 60u);
}

// An interface with no parameters says nothing of the labels that its link can have.
void test_no_datagram_leaves_the_interfaces_with_parameters(void)
{
    secure(1u, EMBED_NULL);
    arrive(labelled(R4_HOST1, 17u, SECRET, 0u, 8u));
    barred(0u);
    arrive(plain(R4_HOST1, 17u, 0u, 8u));
    barred(1u);
    secure(1u, &g_port[1]);
    secure(0u, EMBED_NULL);
    arrive(plain(R4_HOST1, 17u, 0u, 8u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_FORWARD, seen()->drop);
    // Two with no parameters send each datagram on as it is.
    secure(1u, EMBED_NULL);
    const embed_u8 *const ip = labelled(R4_HOST1, 17u, 1u, 0u, 8u);
    arrive(ip);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ip + 20u, onward(r_logged - 1u, 24u) + 20u, 12u);
}
