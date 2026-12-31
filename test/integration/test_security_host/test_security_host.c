// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The labels of RFC 1108 in one host: what the send path puts in a header, the destinations that asked for a label, and
// the connections of TCP, which have a label as a part of their name (RFC 5570 sec 7.3.1).
//
// The link takes Confidential to Secret, and a datagram with no option is Confidential on it.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "test/support/ip4_host.h"
#include "test/support/wire_audit.h"

#include "src/icmp/icmp.h"
#include "src/icmp/icmp_defines.h"
#include "src/ip/ip4_security.h"
#include "src/udp/udp_out.h"

#define TOP IDEMIP_IP4_SECURITY_TOP_SECRET
#define SECRET IDEMIP_IP4_SECURITY_SECRET
#define CONFIDENTIAL IDEMIP_IP4_SECURITY_CONFIDENTIAL
#define OPEN IDEMIP_IP4_SECURITY_UNCLASSIFIED
#define GENSER IDEMIP_IP4_SECURITY_GENSER
#define PEER_IP (NET + 77u)
#define PORT 5001u
#define PEER_PORT 40000u
#define PEER_ISS 1000u

static const Ip4SecurityTerm g_every[] = {{.all = 0u, .any = IDEMIP_IP4_SECURITY_AUTHORITIES}};
static const Ip4SecuritySystem g_system = {
    .in = {g_every, 1u}, .out = {g_every, 1u}, .level_max = TOP, .level_min = OPEN};
static const Ip4SecurityLabel g_secret = {.authority = GENSER, .level = SECRET};
static const Ip4SecurityLabel g_none = {.authority = 0u, .level = 0u};
static Ip4SecurityPort g_port;
static embed_u8 g_text[1200];

static void secure(const Ip4SecurityPort *port)
{
    NetifIo *const nf = IDEMIP_NETIF_IO(u.netif);
    nf->if_args = (NetifIfArgs){.security = port, .index = 0u};
    Netif.set_security(u.netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
}

// The interface with this MTU and its address. The frames of the fixture have 640 octets at most.
static void link_has(embed_u16 mtu)
{
    NetifIo *const nf = IDEMIP_NETIF_IO(u.netif);
    nf->bind_args = (NetifBindArgs){.phy = u.link.phy, .hwaddr = g_mac[HOST], .mtu = mtu, .index = 0u};
    Netif.bind(u.netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
    link_goes(EMBED_TRUE);
    nf->addr4_args = (NetifAddr4Args){.addr = STATIC, .netmask = MASK, .index = 0u};
    Netif.set_addr4(u.netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
    secure(&g_port);
}

void setUp(void)
{
    host_reset();
    host_up(EMBED_FALSE, EMBED_FALSE);
    ArpTableIo *const arp = IDEMIP_ARP_IO(u.arp);
    arp->now_ms = g_now;
    arp->add_args =
        (ArpAddArgs){.spa = PEER_IP, .sha = g_mac[PEER], .pro = (embed_u16)IDEMIP_ARP_PRO_IPV4, .netif = 0u};
    ArpTable.add(u.arp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, arp->status);
    g_port = (Ip4SecurityPort){.system = &g_system,
                               .in = {g_every, 1u},
                               .out = {g_every, 1u},
                               .implicit = {.authority = 0u, .level = CONFIDENTIAL},
                               .authority_error = GENSER,
                               .level_max = SECRET,
                               .level_min = CONFIDENTIAL};
    link_has(600u);
    g_logged = 0u;
    g_wired = 0u;
}

void tearDown(void)
{
    // Each borrow goes back with the pool of the case.
}

// --- the send path -----------------------------------------------------------

static OutputIo *out(void)
{
    return IDEMIP_OUTPUT_IO(u.output);
}

static embed_u32 counted(IdemIpStatsCounter id)
{
    IDEMIP_STATS_IO(u.stats)->ctr_args.id = id;
    Stats.read(u.stats);
    return IDEMIP_STATS_IO(u.stats)->value;
}

static IdemIpOutputError say(const OutputSend4Args *args)
{
    static const embed_u8 text[4] = {1u, 2u, 3u, 4u};
    out()->now_ms = g_now;
    out()->send4_args = *args;
    out()->send4_args.payload = text;
    out()->send4_args.payload_len = EMBED_SIZEOF(text);
    out()->send4_args.dst = PEER_IP;
    out()->send4_args.proto = 253u;
    Output.send4(u.output);
    g_wired = 0u;
    return out()->error;
}

// The last datagram of the host, after a check of its options.
static const embed_u8 *last(const embed_u8 *options, embed_word len)
{
    TEST_ASSERT_NOT_EQUAL_UINT(0u, g_logged);
    const Packet *const p = &g_log[g_logged - 1u];
    const embed_u8 *const ip = p->bytes + IDEMIP_ETH_HDR_LEN;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(ip, (embed_word)(p->len - IDEMIP_ETH_HDR_LEN)));
    TEST_ASSERT_EQUAL_UINT32(20u + len, idemip_ip4_hdr_len(ip));
    if (len != 0u)
    {
        TEST_ASSERT_EQUAL_HEX8_ARRAY(options, ip + 20u, len);
    }
    return ip + 20u + len;
}

static const embed_u8 g_with_secret[] = {130u, 4u, SECRET, 0x80u};
static const embed_u8 g_with_implicit[] = {130u, 3u, CONFIDENTIAL, 1u};

// RFC 1108 sec 2.7.3: "this RFC recommends that the default be transmission of unlabelled datagrams."
//
// RFC 1108 sec 2.5: "indicates whether all datagrams transmitted via this network port must contain a Basic Security
// Option."
// RFC 1108 sec 2.7.3: "If a port is configured to allow both labelled and unlabelled datagrams
// (PORT-BSO-REQUIRED-TRANSMIT = FALSE) to be transmitted, the question arises as to whether a label should be affixed."
// RFC 1108 sec 2.7: "the parameters PORT-BSO-REQUIRED-TRANSMIT and PORT-BSO-REQUIRED-RECEIVE are used to specify the
// local security policy with regard to requiring the presence of this option on transmitted and received datagrams,
// respectively, on a per-port basis."
void test_a_label_goes_out_where_the_link_does_not_read_it(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_NONE, say(&(OutputSend4Args){.netif = 0xFFu}));
    (void)last(EMBED_NULL, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_NONE, say(&(OutputSend4Args){.netif = 0xFFu, .label = g_port.implicit}));
    (void)last(EMBED_NULL, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_NONE, say(&(OutputSend4Args){.netif = 0xFFu, .label = g_secret}));
    TEST_ASSERT_EQUAL_UINT8(1u, last(g_with_secret, 4u)[0]);
    // The same level with an authority is another label.
    const Ip4SecurityLabel genser = {.authority = GENSER, .level = CONFIDENTIAL};
    static const embed_u8 option[] = {130u, 4u, CONFIDENTIAL, 0x80u};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_NONE, say(&(OutputSend4Args){.netif = 0xFFu, .label = genser}));
    (void)last(option, 4u);
    g_port.required_transmit = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_NONE, say(&(OutputSend4Args){.netif = 0xFFu}));
    (void)last(g_with_implicit, 4u);
    wire_audit_looked(WIRE_IP4_OPTION);
    wire_audit_looked(WIRE_IP4_TIMESTAMP);
}

// RFC 1108 sec 2.7.3: "no datagram shall be transmitted with a Basic Security Option the value of which is outside of
// the range for which the system is configured."
void test_a_label_out_of_range_does_not_go_out(void)
{
    static const embed_u8 own[] = {130u, 4u, SECRET, 0x80u};
    embed_u8 full[40];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = full, .val = 1, .bytes = EMBED_SIZEOF(full));
    const Ip4SecurityLabel top = {.authority = 0u, .level = TOP};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_SECURITY, say(&(OutputSend4Args){.netif = 0xFFu, .label = top}));
    // The label is an operand, and the options of the caller have none.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_SECURITY,
                          say(&(OutputSend4Args){.netif = 0xFFu, .options = own, .options_len = 4u}));
    TEST_ASSERT_EQUAL_INT(
        IDEMIP_OUTPUT_ERR_SECURITY,
        say(&(OutputSend4Args){.netif = 0xFFu, .options = full, .options_len = 40u, .label = g_secret}));
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    TEST_ASSERT_EQUAL_UINT32(3u, counted(IDEMIP_STAT_IP4_OUT_DISCARDS));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_NONE,
                          say(&(OutputSend4Args){.netif = 0xFFu, .options = full, .options_len = 40u}));
    secure(EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_SECURITY, say(&(OutputSend4Args){.netif = 0xFFu, .label = g_secret}));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_NONE,
                          say(&(OutputSend4Args){.netif = 0xFFu, .options = own, .options_len = 4u}));
    (void)last(own, 4u);
}

// --- the destinations that asked ---------------------------------------------

// A header of the peer in g_scratch, with an option or none. It returns the place behind it.
static embed_u8 *header(embed_u8 *frame, embed_u8 proto, embed_u32 src, embed_u32 dst, const Ip4SecurityLabel *label,
                        embed_word len)
{
    embed_u8 *const ip = frame + IDEMIP_ETH_HDR_LEN;
    // Explicit cast narrows a length of the suite
    const IdemIpIp4Fields fields = {
        .total_len = (embed_u16)(20u + len), .ttl = 64u, .proto = proto, .src = src, .dst = dst};
    idemip_eth_build(frame, g_mac[HOST], g_mac[PEER], (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    idemip_ip4_build(ip, &fields);
    if (label->level != 0u)
    {
        (void)ip4_security.write(ip, label);
    }
    return ip + idemip_ip4_hdr_len(ip);
}

// The message of a node that wants an option: "Missing Option (Type = 12, Code = 1)" of RFC 1108 sec 2.8.1, about a
// datagram of this host to @p dst.
static void wants(embed_u32 dst, embed_u8 code, embed_u8 pointer)
{
    embed_u8 frame[128] = {0u};
    embed_u8 *const msg = header(frame, IDEMIP_IP4_PROTO_ICMP, PEER_IP, STATIC, &g_none, 36u);
    embed_u8 about[64] = {0u};
    (void)header(about, 253u, STATIC, dst, &g_none, 8u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg + 8, .src = about + IDEMIP_ETH_HDR_LEN, .bytes = 28u);
    idemip_icmp_build_parameter_problem(msg, code, pointer, 36u);
    out()->icmp4_args.len = 0u;
    take_frame(frame, IDEMIP_ETH_HDR_LEN + 20u + 36u);
    TEST_ASSERT_EQUAL_UINT((code == IDEMIP_ICMP_PP_MISSING_OPTION) ? 36u : 0u, out()->icmp4_args.len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(u.dispatch)->drop);
    // A program with a receive path of its own gives each message to the send path.
    out()->now_ms = g_now;
    out()->icmp4_args = (OutputIcmp4Args){.msg = msg, .len = 36u, .src = PEER_IP, .netif = 0u};
    Output.icmp4(u.output);
}

// The octets that the label adds for a destination.
static embed_u8 added(embed_u32 dst)
{
    out()->now_ms = g_now;
    out()->path4_args = (OutputPath4Args){.dst = dst, .netif = 0xFFu};
    Output.path4(u.output);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_NONE, out()->error);
    return out()->path.label_len;
}

// RFC 1108 sec 2.7.3: "the originator can respond by labelling successive packets transmitted to this destination."
void test_a_destination_that_asks_gets_the_option(void)
{
    wants(PEER_IP, IDEMIP_ICMP_PP_MISSING_OPTION, 131u);
    wants(PEER_IP, IDEMIP_ICMP_PP_POINTER, 130u);
    TEST_ASSERT_EQUAL_UINT8(0u, added(PEER_IP));
    wants(PEER_IP, IDEMIP_ICMP_PP_MISSING_OPTION, 130u);
    TEST_ASSERT_EQUAL_UINT8(4u, added(PEER_IP));
    TEST_ASSERT_EQUAL_UINT8(0u, added(PEER_IP + 1u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_NONE, say(&(OutputSend4Args){.netif = 0xFFu}));
    (void)last(g_with_implicit, 4u);
    // The interface has no parameters, so its datagrams have no label.
    secure(EMBED_NULL);
    wants(PEER_IP + 2u, IDEMIP_ICMP_PP_MISSING_OPTION, 130u);
    secure(&g_port);
    TEST_ASSERT_EQUAL_UINT8(0u, added(PEER_IP + 2u));
}

// RFC 1108 sec 2.7.3: "use of a timer and activity flag may be appropriate."
void test_a_destination_is_forgotten_after_a_time_with_no_datagram(void)
{
    const embed_u32 most = IDEMIP_IP4_SECURITY_DEST_S * 1000u;
    wants(PEER_IP, IDEMIP_ICMP_PP_MISSING_OPTION, 130u);
    g_now += most - 1u;
    TEST_ASSERT_EQUAL_UINT8(4u, added(PEER_IP));
    g_now += most - 1u;
    TEST_ASSERT_EQUAL_UINT8(4u, added(PEER_IP));
    g_now += most;
    TEST_ASSERT_EQUAL_UINT8(0u, added(PEER_IP));
}

void test_the_oldest_destination_gives_its_row(void)
{
    for (embed_u32 i = 0u; i < IDEMIP_IP4_SECURITY_DESTS; i++)
    {
        g_now += 10u;
        wants(PEER_IP + i, IDEMIP_ICMP_PP_MISSING_OPTION, 130u);
        wants(PEER_IP + i, IDEMIP_ICMP_PP_MISSING_OPTION, 130u);
    }
    g_now += 10u;
    TEST_ASSERT_EQUAL_UINT8(4u, added(PEER_IP));
    wants(PEER_IP + 90u, IDEMIP_ICMP_PP_MISSING_OPTION, 130u);
    TEST_ASSERT_EQUAL_UINT8(4u, added(PEER_IP + 90u));
    TEST_ASSERT_EQUAL_UINT8(4u, added(PEER_IP));
    TEST_ASSERT_EQUAL_UINT8(0u, added(PEER_IP + 1u));
    TEST_ASSERT_EQUAL_UINT8(4u, added(PEER_IP + 2u));
}

// --- the connections ---------------------------------------------------------

static TcpPcbIo *tcb(void)
{
    return IDEMIP_TCP_PCB_IO(u.tcp.pcb);
}

static IdemIpTcpState state_of(embed_u16 pcb)
{
    tcb()->pcb_args.index = pcb;
    TcpPcb.load(u.tcp.pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tcb()->status);
    return tcb()->state;
}

static void put(embed_u8 *at, embed_u32 value, embed_u8 width)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = at, .val = value, .width = width);
}

// One segment of the peer with this label.
static void segment(embed_u16 dst_port, embed_u32 seq, embed_u32 ack, embed_u8 flags, const Ip4SecurityLabel *label)
{
    embed_u8 frame[128] = {0u};
    embed_u8 *const seg = header(frame, IDEMIP_IP4_PROTO_TCP, PEER_IP, STATIC, label, IDEMIP_TCP_HDR_LEN);
    put(seg + IDEMIP_TCP_OFF_SRC_PORT, PEER_PORT, MMGR_ENDIAN_16);
    put(seg + IDEMIP_TCP_OFF_DST_PORT, dst_port, MMGR_ENDIAN_16);
    put(seg + IDEMIP_TCP_OFF_SEQ, seq, MMGR_ENDIAN_32);
    put(seg + IDEMIP_TCP_OFF_ACK, ack, MMGR_ENDIAN_32);
    put(seg + IDEMIP_TCP_OFF_OFFS_FLAGS, ((embed_u32)IDEMIP_TCP_DOFF_MIN << IDEMIP_TCP_DOFF_SHIFT) | flags,
        MMGR_ENDIAN_16);
    put(seg + IDEMIP_TCP_OFF_WINDOW, 4096u, MMGR_ENDIAN_16);
    put(seg + IDEMIP_TCP_OFF_CKSUM, idemip_tcp_cksum_compute(seg, IDEMIP_TCP_HDR_LEN, PEER_IP, STATIC), MMGR_ENDIAN_16);
    // Explicit cast widens the distance to the end of the segment
    take_frame(frame, (embed_word)(seg - frame) + IDEMIP_TCP_HDR_LEN);
    g_wired = 0u;
}

static embed_u16 listens(const Ip4SecurityLabel *label, IdemIpStatus expected)
{
    static const embed_u8 any[4] = {0u};
    tcb()->listen_args =
        (TcpPcbListenArgs){.ip = any, .port = PORT, .backlog = 2u, .ip_version = 4u, .rcv_wnd = 4096u, .label = *label};
    TcpPcb.listen(u.tcp.pcb);
    TEST_ASSERT_EQUAL_INT(expected, tcb()->status);
    return tcb()->index;
}

// The control bits of the last segment of the host, which has these options in its header.
static embed_u16 answered(const embed_u8 *options, embed_word len)
{
    return (embed_u16)(idemip_tcp_flags(last(options, len)) & 0x3Fu);
}

// RFC 9293 sec 3.9.1.1: "TCP will accept incoming requests as matching only if the security/compartment information is
// exactly the same as that requested in the OPEN call."
void test_a_listener_takes_its_label_alone(void)
{
    (void)listens(&g_none, IDEMIP_OK);
    segment(PORT, PEER_ISS, 0u, IDEMIP_TCP_SYN, &g_secret);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_RST | IDEMIP_TCP_ACK, answered(g_with_secret, 4u));
    segment(PORT, PEER_ISS, 0u, IDEMIP_TCP_SYN, &g_none);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK, answered(EMBED_NULL, 0u));
    // The option with the implicit label is the same label as no option.
    const embed_u32 iss = idemip_tcp_seq(last(EMBED_NULL, 0u));
    const embed_u16 pcb = IDEMIP_DISPATCH_IO(u.dispatch)->pcb;
    segment(PORT, PEER_ISS + 1u, iss + 1u, IDEMIP_TCP_ACK, &g_port.implicit);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, state_of(pcb));
}

// RFC 5570 sec 7.3.1: "TCP connections are identified by source and destination port, source and destination address,
// and an internal Sensitivity Label". Two connections with the same addresses and ports are open at one time.
void test_two_connections_differ_in_their_label_alone(void)
{
    (void)listens(&g_none, IDEMIP_OK);
    (void)listens(&g_secret, IDEMIP_OK);
    (void)listens(&g_secret, IDEMIP_BUSY);
    (void)listens(&g_none, IDEMIP_BUSY);
    embed_u16 pcb[2];
    const Ip4SecurityLabel *const label[2] = {&g_none, &g_secret};
    for (unsigned i = 0u; i < 2u; i++)
    {
        segment(PORT, PEER_ISS, 0u, IDEMIP_TCP_SYN, label[i]);
        TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK, answered(g_with_secret, (embed_word)(4u * i)));
        const embed_u32 iss = idemip_tcp_seq(last(g_with_secret, (embed_word)(4u * i)));
        pcb[i] = IDEMIP_DISPATCH_IO(u.dispatch)->pcb;
        segment(PORT, PEER_ISS + 1u, iss + 1u, IDEMIP_TCP_ACK, label[i]);
        TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, state_of(pcb[i]));
    }
    TEST_ASSERT_NOT_EQUAL_UINT16(pcb[0], pcb[1]);
    // A reset ends the connection of its label.
    segment(PORT, PEER_ISS + 1u, 0u, IDEMIP_TCP_RST, &g_secret);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, state_of(pcb[0]));
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_CLOSED, state_of(pcb[1]));
}

// RFC 9293 sec 3.5.2: "if an incoming segment has a security level or compartment (Appendix A.1) that does not exactly
// match the level and compartment requested for the connection, a reset is sent." The connection stays.
void test_a_segment_with_another_label_gets_a_reset(void)
{
    const Ip4SecurityLabel other = {.authority = 0u, .level = SECRET};
    static const embed_u8 option[] = {130u, 3u, SECRET, 1u};
    (void)listens(&g_secret, IDEMIP_OK);
    segment(PORT, PEER_ISS, 0u, IDEMIP_TCP_SYN, &g_secret);
    const embed_u32 iss = idemip_tcp_seq(last(g_with_secret, 4u));
    const embed_u16 pcb = IDEMIP_DISPATCH_IO(u.dispatch)->pcb;
    segment(PORT, PEER_ISS + 1u, iss + 1u, IDEMIP_TCP_ACK, &g_secret);
    segment(PORT, PEER_ISS + 1u, iss + 1u, IDEMIP_TCP_ACK, &g_none);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_RST, answered(EMBED_NULL, 0u));
    TEST_ASSERT_EQUAL_HEX32(iss + 1u, idemip_tcp_seq(last(EMBED_NULL, 0u)));
    segment(PORT, PEER_ISS + 1u, iss + 1u, IDEMIP_TCP_ACK, &other);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_RST, answered(option, 4u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, state_of(pcb));
}

static IdemIpStatus named(embed_u16 pcb, const Ip4SecurityLabel *label)
{
    tcb()->label_args = (TcpPcbLabelArgs){.label = *label, .index = pcb};
    TcpPcb.label(u.tcp.pcb);
    return tcb()->status;
}

static embed_u16 opened(const Ip4SecurityLabel *label)
{
    static const embed_u8 local_ip[4] = {192u, 0u, 2u, 10u};
    static const embed_u8 remote_ip[4] = {192u, 0u, 2u, 77u};
    tcb()->open_args.ip_version = 4u;
    TcpPcb.open(u.tcp.pcb);
    const embed_u16 pcb = tcb()->index;
    tcb()->addr.bind = (TcpPcbAddrArgs){.ip = local_ip, .port = PORT, .index = pcb};
    TcpPcb.bind(u.tcp.pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, named(pcb, label));
    tcb()->addr.connect = (TcpPcbAddrArgs){.ip = remote_ip, .port = PEER_PORT, .index = pcb};
    TcpPcb.connect(u.tcp.pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tcb()->status);
    return pcb;
}

static IdemIpStatus connects(embed_u16 pcb)
{
    TcpOutIo *const tcp = IDEMIP_TCP_OUT_IO(u.tcp.out);
    tcp->run_args = (TcpOutRunArgs){.pcb = pcb, .rcv_wnd = 4096u, .now_ms = g_now};
    TcpOut.connect(u.tcp.out);
    g_wired = 0u;
    return tcp->status;
}

// An active connection with a label: each of its segments has it, and the data leaves room for it.
void test_an_active_connection_has_the_label_of_its_application(void)
{
    const embed_u16 pcb = opened(&g_secret);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, connects(pcb));
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN, answered(g_with_secret, 4u));
    const embed_u32 iss = idemip_tcp_seq(last(g_with_secret, 4u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, named(pcb, &g_none), "an open connection takes another label");
    segment(PORT, PEER_ISS, iss + 1u, IDEMIP_TCP_SYN | IDEMIP_TCP_ACK, &g_none);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_RST, answered(EMBED_NULL, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_SYN_SENT, state_of(pcb));
    segment(PORT, PEER_ISS, iss + 1u, IDEMIP_TCP_SYN | IDEMIP_TCP_ACK, &g_secret);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, state_of(pcb));

    TcpOutIo *const tcp = IDEMIP_TCP_OUT_IO(u.tcp.out);
    tcp->run_args = (TcpOutRunArgs){.data = g_text, .len = 536u, .pcb = pcb, .now_ms = g_now};
    TcpOut.write(u.tcp.out);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tcp->status);
    (void)last(g_with_secret, 4u);
    TEST_ASSERT_EQUAL_UINT16(24u + 20u + 536u, idemip_ip4_total_len(g_log[g_logged - 1u].bytes + IDEMIP_ETH_HDR_LEN));
}

// RFC 9293 sec 3.7.1 has "IPoptionsize" come off the segment, and the label is an option of IP.
void test_a_segment_has_room_for_the_label(void)
{
    link_has(576u);
    const embed_u16 pcb = opened(&g_secret);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, connects(pcb));
    const embed_u32 iss = idemip_tcp_seq(last(g_with_secret, 4u));
    segment(PORT, PEER_ISS, iss + 1u, IDEMIP_TCP_SYN | IDEMIP_TCP_ACK, &g_secret);
    const unsigned before = g_logged;
    TcpOutIo *const tcp = IDEMIP_TCP_OUT_IO(u.tcp.out);
    tcp->run_args = (TcpOutRunArgs){.data = g_text, .len = 1064u, .pcb = pcb, .now_ms = g_now};
    TcpOut.write(u.tcp.out);
    TEST_ASSERT_EQUAL_UINT(before + 2u, g_logged);
    TEST_ASSERT_EQUAL_UINT16(576u, idemip_ip4_total_len(g_log[before].bytes + IDEMIP_ETH_HDR_LEN));
    TEST_ASSERT_EQUAL_UINT16(576u, idemip_ip4_total_len(g_log[before + 1u].bytes + IDEMIP_ETH_HDR_LEN));
}

void test_a_label_that_no_connection_can_have_is_refused(void)
{
    const Ip4SecurityLabel top = {.authority = 0u, .level = TOP};
    TcpPcb.label(EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, named(IDEMIP_TCP_PCBS, &g_secret));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, named(0u, &g_secret));
#if IDEMIP_ENABLE_IPV6
    tcb()->open_args.ip_version = 6u;
    TcpPcb.open(u.tcp.pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, named(tcb()->index, &g_secret));
#endif
    // The interface does not send this one, so there is no connection.
    const embed_u16 pcb = opened(&top);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, connects(pcb));
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    embed_u8 *const cleared = u.tcp.pcb;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = cleared, .val = 0, .bytes = IDEMIP_TCP_PCB_BORROW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, named(pcb, &g_secret));
}

#if IDEMIP_ENABLE_TCP_ICMP
// An ICMP error about a segment of this host goes to the connection with the label of that segment.
void test_an_error_goes_to_the_connection_of_its_label(void)
{
    const embed_u16 pcb = opened(&g_secret);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, connects(pcb));
    embed_u8 sent[64];
    const embed_u8 *const ip = g_log[g_logged - 1u].bytes + IDEMIP_ETH_HDR_LEN;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = sent, .src = ip, .bytes = 24u + 8u);
    for (unsigned i = 0u; i < 3u; i++)
    {
        embed_u8 frame[128] = {0u};
        embed_u8 *const msg = header(frame, IDEMIP_IP4_PROTO_ICMP, PEER_IP, STATIC, &g_none, 8u + 32u);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg + 8u, .src = sent, .bytes = 32u);
        // The quote has another level, then one that is no level, and then the one of the connection.
        msg[8u + 22u] = (i == 0u) ? CONFIDENTIAL : (i == 1u) ? 1u : SECRET;
        idemip_ip4_recksum(msg + 8u);
        idemip_icmp_build_error(msg, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, (embed_u8)IDEMIP_ICMP_DU_HOST, 0u, 40u);
        take_frame(frame, IDEMIP_ETH_HDR_LEN + 20u + 40u);
        const IdemIpTcpIcmpVerdict verdict = IDEMIP_DISPATCH_IO(u.dispatch)->tcp_icmp_verdict;
        TEST_ASSERT_EQUAL((i == 2u) ? 1 : 0, verdict != IDEMIP_TCP_ICMP_NONE);
    }
}
#endif

// --- UDP ---------------------------------------------------------------------

// The label of a UDP datagram, and the room that it leaves for the data.
void test_a_udp_datagram_has_the_label_of_its_sender(void)
{
    static embed_u8 buf[600];
    static const embed_u8 key[64] = {9u};
    embed_u8 *udp_out = EMBED_NULL;
    embed_u8 *udp_pcb = EMBED_NULL;
    static const embed_u8 local_ip[4] = {192u, 0u, 2u, 10u};
    static const embed_u8 remote_ip[4] = {192u, 0u, 2u, 77u};
    idemip_test_borrow(&udp_out, IDEMIP_UDP_OUT_BORROW, idemip_owner_udp_out);
    idemip_test_borrow(&udp_pcb, IDEMIP_UDP_PCB_BORROW, idemip_owner_udp_pcb);
    UdpPcb.clear(udp_pcb);
    UdpPcbIo *const pcbs = IDEMIP_UDP_PCB_IO(udp_pcb);
    pcbs->open_args = (UdpPcbOpenArgs){.ip_version = 4u};
    UdpPcb.open(udp_pcb);
    const embed_u16 pcb = pcbs->index;
    pcbs->bind_args = (UdpPcbAddrArgs){.ip = local_ip, .index = pcb, .port = PORT};
    UdpPcb.bind(udp_pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pcbs->status);
    UdpOut.clear(udp_out);
    UdpOutIo *const io = IDEMIP_UDP_OUT_IO(udp_out);
    io->bind_args = (UdpOutBindArgs){.output = u.output, .udp_pcb = udp_pcb};
#if IDEMIP_ENABLE_UDP_OPTIONS
    io->bind_args.key = key;
#else
    (void)key;
#endif
    UdpOut.bind(udp_out);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    io->now_ms = g_now;
    io->send_args = (UdpOutSendArgs){.buf = buf,
                                     .dst = remote_ip,
                                     .cap = EMBED_SIZEOF(buf),
                                     .len = 568u,
                                     .pcb = pcb,
                                     .port = PEER_PORT,
                                     .df = EMBED_TRUE,
                                     .label = g_secret};
    UdpOut.send(udp_out);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    (void)last(g_with_secret, 4u);
    TEST_ASSERT_EQUAL_UINT16(600u, idemip_ip4_total_len(g_log[g_logged - 1u].bytes + IDEMIP_ETH_HDR_LEN));
    io->send_args.len = 569u;
    UdpOut.send(udp_out);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_TOO_BIG, io->error);
}
