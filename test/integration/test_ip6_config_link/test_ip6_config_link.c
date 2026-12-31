// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The DHCPv6 client of one interface on a link with a router and a server, which the suite plays. The host runs from
// its receive path and its tick alone.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "test/support/nd_host.h"
#include "test/support/wire_audit.h"

#include "src/dhcp/dhcp6.h"
#include "src/ip/pseudo.h"
#include "src/md5.h"
#include "src/udp/udp.h"

#define LIFE 40000u // each lifetime of the server, in seconds, where a case has no other one
#define P_FLAG ((embed_u8)IDEMIP_ICMP6_ND_PREFIX_FLAG_P)

static const embed_u8 g_duid[] = {0u, 3u, 0u, 1u, 0x02u, 0u, 0u, 0u, 0u, 0x0Au};
static const embed_u8 g_server_duid[] = {0u, 3u, 0u, 1u, 0x02u, 0u, 0u, 0u, 0u, 0xA0u};
static const IdemIpDhcp6Cfg g_plain = {.duid = g_duid, .iaid = 7u, .pd_iaid = 9u, .duid_len = EMBED_SIZEOF(g_duid)};

// What the server does, and what it heard.
static struct
{
    Addr6 addr;
    embed_u32 t1_s;
    embed_u32 t2_s;
    embed_u32 preferred_s;
    embed_u32 valid_s;
    embed_u32 pd_iaid;
    embed_u32 pd_valid_s;
    embed_bool no_prefix; // the server has no answer for the prefix
    embed_bool names;     // a Reply with the leases has a server of names too
    embed_bool silent;
    embed_bool key;      // a Reply has the key for a Reconfigure
    embed_bool stranger; // no address of a Confirm is of this link
    unsigned heard[IDEMIP_DHCP6_RELAY_REPL + 1u];
    embed_u8 hint;        // the prefix-length that the last Solicit asked for
    const embed_u8 *from; // the address that the Replies come from, or null for the router
    embed_u8 request[FRAME];
    embed_word request_len;
    embed_u8 reply[FRAME];
    embed_word reply_len;
} g_server;

void setUp(void)
{
    hosts_reset();
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &g_server, .val = 0, .bytes = EMBED_SIZEOF(g_server));
    static const Addr6 first = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0x55u, [15] = 1u};
    keep(g_server.addr, first);
    g_server.t1_s = LIFE / 2u;
    g_server.t2_s = LIFE - 9000u;
    g_server.preferred_s = LIFE - 5000u;
    g_server.valid_s = LIFE;
    g_server.pd_iaid = g_plain.pd_iaid;
    g_server.pd_valid_s = LIFE;
}

void tearDown(void)
{
    // No case leaves a state behind it.
}

// --- the server ----------------------------------------------------------------

// An option of the last message to the server, or null.
static const embed_u8 *asked(embed_u16 code)
{
    for (embed_word at = IDEMIP_DHCP6_MSG_OFF_OPTIONS; at + IDEMIP_DHCP6_OPT_HDR_LEN <= g_server.request_len;)
    {
        // Explicit cast narrows the read to its width.
        const embed_u8 *const option = g_server.request + at;
        if ((embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = option, .width = MMGR_ENDIAN_16) == code)
        {
            return option;
        }
        // Explicit cast narrows the read to its width.
        at = (embed_word)(at + (IDEMIP_DHCP6_OPT_HDR_LEN +
                                (embed_word)(embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = option + 2u,
                                                                  .width = MMGR_ENDIAN_16)));
    }
    return EMBED_NULL;
}

static embed_u8 *put(embed_u16 code, embed_u16 len)
{
    embed_u8 *const option = g_server.reply + g_server.reply_len;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = option, .val = code, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = option + 2u, .val = len, .width = MMGR_ENDIAN_16);
    g_server.reply_len = (embed_word)(g_server.reply_len + (IDEMIP_DHCP6_OPT_HDR_LEN + (embed_word)len));
    return option + IDEMIP_DHCP6_OPT_HDR_LEN;
}

static void put_octets(embed_u16 code, const embed_u8 *from, embed_u16 len)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = put(code, len), .src = from, .bytes = len);
}

// The reply, from the router to the link-local address of the host. @p sum adds to the checksum, and 0 is right.
static void give_reply(embed_u16 sum)
{
    static embed_u8 frame[FRAME];
    embed_u8 *const ip = frame + IDEMIP_ETH_HDR_LEN;
    embed_u8 *const udp = ip + IDEMIP_IPV6_HDR_LEN;
    const embed_u16 len = (embed_u16)(IDEMIP_UDP_HDR_LEN + g_server.reply_len);
    const embed_u8 *const dst = link_local(0u);
    const embed_u8 *const src = (g_server.from != EMBED_NULL) ? g_server.from : g_router;
    TEST_ASSERT_NOT_NULL(dst);
    idemip_eth_build(frame, g_mac[0], g_mac[ROUTER], (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    const IdemIpIp6BuildArgs header = {
        .src = src, .dst = dst, .payload_len = len, .next_hdr = IDEMIP_UDP_PROTO, .hop_limit = 64u};
    idemip_ip6_build(ip, &header);
    udp_write.build(udp, IDEMIP_DHCP6_PORT_SERVER, IDEMIP_DHCP6_PORT_CLIENT, len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = udp + IDEMIP_UDP_HDR_LEN, .src = g_server.reply,
               .bytes = g_server.reply_len);
    embed_u32 pseudo_sum = 0u;
    TEST_ASSERT_TRUE(pseudo.accum6(&pseudo_sum, IDEMIP_UDP_PROTO, src, dst, len));
    idemip_udp_set_cksum(udp, (embed_u16)(idemip_cksum_final(idemip_cksum_accum(pseudo_sum, udp, len)) + sum));
    put_on_wire(ROUTER, frame, (embed_word)IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN + len);
}

static void put_leases(void)
{
    if (asked(IDEMIP_DHCP6_OPT_IA_NA) != EMBED_NULL)
    {
        embed_u8 *const ia = put(IDEMIP_DHCP6_OPT_IA_NA, 40u);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ia, .val = g_plain.iaid, .width = MMGR_ENDIAN_32);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ia + 4u, .val = g_server.t1_s, .width = MMGR_ENDIAN_32);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ia + 8u, .val = g_server.t2_s, .width = MMGR_ENDIAN_32);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ia + 12u, .val = IDEMIP_DHCP6_OPT_IAADDR,
                   .width = MMGR_ENDIAN_16);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ia + 14u, .val = 24u, .width = MMGR_ENDIAN_16);
        keep(ia + 16u, g_server.addr);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ia + 32u, .val = g_server.preferred_s,
                   .width = MMGR_ENDIAN_32);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ia + 36u, .val = g_server.valid_s, .width = MMGR_ENDIAN_32);
    }
    if (asked(IDEMIP_DHCP6_OPT_IA_PD) != EMBED_NULL && !g_server.no_prefix)
    {
        static const Addr6 prefix = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0x66u};
        embed_u8 *const ia = put(IDEMIP_DHCP6_OPT_IA_PD, 41u);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ia, .val = g_server.pd_iaid, .width = MMGR_ENDIAN_32);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ia + 4u, .val = g_server.t1_s, .width = MMGR_ENDIAN_32);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ia + 8u, .val = g_server.t2_s, .width = MMGR_ENDIAN_32);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ia + 12u, .val = IDEMIP_DHCP6_OPT_IAPREFIX,
                   .width = MMGR_ENDIAN_16);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ia + 14u, .val = 25u, .width = MMGR_ENDIAN_16);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ia + 16u,
                   .val = (g_server.preferred_s < g_server.pd_valid_s) ? g_server.preferred_s : g_server.pd_valid_s,
                   .width = MMGR_ENDIAN_32);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ia + 20u, .val = g_server.pd_valid_s,
                   .width = MMGR_ENDIAN_32);
        ia[24] = 56u;
        keep(ia + 25u, prefix);
    }
}

#if IDEMIP_ENABLE_DHCP6_RECONFIGURE
static const embed_u8 g_server_key[IDEMIP_DHCP6_AUTH_VALUE_LEN] = {0x5Au, 1u, 2u, 3u, [15] = 0xA5u};

// RFC 9915 sec 20.4.1. The return is where the value of the option is.
static embed_u8 *put_auth(embed_u8 type, embed_u8 replay)
{
    embed_u8 *const auth = put(IDEMIP_DHCP6_OPT_AUTH, IDEMIP_DHCP6_AUTH_LEN);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = auth, .val = 0, .bytes = IDEMIP_DHCP6_AUTH_LEN);
    auth[IDEMIP_DHCP6_AUTH_OFF_PROTOCOL] = IDEMIP_DHCP6_AUTH_RKAP;
    auth[IDEMIP_DHCP6_AUTH_OFF_ALGORITHM] = IDEMIP_DHCP6_AUTH_HMAC_MD5;
    auth[IDEMIP_DHCP6_AUTH_OFF_TYPE - 1u] = replay;
    auth[IDEMIP_DHCP6_AUTH_OFF_TYPE] = type;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = auth + IDEMIP_DHCP6_AUTH_OFF_VALUE, .src = g_server_key,
               .bytes = EMBED_SIZEOF(g_server_key));
    return auth + IDEMIP_DHCP6_AUTH_OFF_VALUE;
}

// The key goes one time, with the first lease.
static void put_key(void)
{
    if (g_server.key && asked(IDEMIP_DHCP6_OPT_RECONF_ACCEPT) != EMBED_NULL)
    {
        (void)put(IDEMIP_DHCP6_OPT_RECONF_ACCEPT, 0u);
        (void)put_auth(IDEMIP_DHCP6_AUTH_TYPE_KEY, 1u);
        g_server.key = EMBED_FALSE;
    }
}
#endif

static void put_status(embed_u16 code)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = put(IDEMIP_DHCP6_OPT_STATUS_CODE, 2u), .val = code,
               .width = MMGR_ENDIAN_16);
}

#if IDEMIP_RUNS_DSLITE_IF && IDEMIP_RUNS_RESOLVER
// The option of RFC 6334 that the server gives, or null, and what the server of names has for it.
static const embed_u8 *g_aftr_option;
static embed_word g_aftr_option_len;
static const embed_u8 *g_aftr_addr;
static unsigned g_aftr_asks;
static embed_u8 g_aftr_question[64]; // the name in the last question for it

// One AAAA record for the name in the question, or an answer with no record.
static void answer_name(const embed_u8 *ip)
{
    static embed_u8 frame[FRAME];
    const embed_u8 *const asked_udp = ip + IDEMIP_IPV6_HDR_LEN;
    embed_u8 *const out = frame + IDEMIP_ETH_HDR_LEN;
    embed_u8 *const udp = out + IDEMIP_IPV6_HDR_LEN;
    embed_u8 *const msg = udp + IDEMIP_UDP_HDR_LEN;
    const embed_word behind = 5u;  // the root of the name, the type and the class
    const embed_word record = 28u; // the answer with its address
    embed_word len = IDEMIP_DNS_HDR_LEN;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg, .src = asked_udp + IDEMIP_UDP_HDR_LEN,
               .bytes = (embed_word)(idemip_udp_len(asked_udp) - IDEMIP_UDP_HDR_LEN));
    while (msg[len] != 0u)
    {
        len += msg[len];
        len++;
    }
    len += behind;
    // The host has a question of its own for the prefix of a NAT64 (RFC 7050), whose first label has eight octets.
    if (msg[IDEMIP_DNS_HDR_LEN] != 8u)
    {
        g_aftr_asks++;
        TEST_ASSERT_LESS_OR_EQUAL_UINT(EMBED_SIZEOF(g_aftr_question), len - IDEMIP_DNS_HDR_LEN);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_aftr_question, .src = msg + IDEMIP_DNS_HDR_LEN,
                   .bytes = (embed_word)(len - IDEMIP_DNS_HDR_LEN));
    }
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(28u, msg[len - 3u], "RFC 6334 sec 5 has an AAAA record");
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 2u, .val = 0x8180u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 6u, .val = (g_aftr_addr != EMBED_NULL) ? 1u : 0u,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 8u, .val = 0u, .width = MMGR_ENDIAN_32);
    if (g_aftr_addr != EMBED_NULL)
    {
        static const embed_u8 head[12] = {0xC0u, 0x0Cu, 0u, 28u, 0u, 1u, 0u, 0u, 0x0Eu, 0x10u, 0u, 16u};
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg + len, .src = head, .bytes = EMBED_SIZEOF(head));
        keep(msg + len + 12u, g_aftr_addr);
        len += record;
    }
    const embed_u16 udp_len = (embed_u16)(IDEMIP_UDP_HDR_LEN + len);
    const IdemIpIp6BuildArgs header = {.src = idemip_ip6_dst(ip),
                                       .dst = idemip_ip6_src(ip),
                                       .payload_len = udp_len,
                                       .next_hdr = IDEMIP_UDP_PROTO,
                                       .hop_limit = 64u};
    embed_u32 sum = 0u;
    idemip_eth_build(frame, g_mac[0], g_mac[ROUTER], (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    idemip_ip6_build(out, &header);
    udp_write.build(udp, 53u, idemip_udp_src_port(asked_udp), udp_len);
    TEST_ASSERT_TRUE(pseudo.accum6(&sum, IDEMIP_UDP_PROTO, header.src, header.dst, udp_len));
    idemip_udp_set_cksum(udp, idemip_cksum_final(idemip_cksum_accum(sum, udp, udp_len)));
    put_on_wire(ROUTER, frame, (embed_word)IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN + udp_len);
}

// The router answers for its own address, and the server of names each question.
static void names_station(const embed_u8 *frame)
{
    const embed_u8 *const ip = frame + IDEMIP_ETH_HDR_LEN;
    const embed_u8 *const upper = ip + IDEMIP_IPV6_HDR_LEN;
    if (idemip_ip6_next_hdr(ip) == IDEMIP_IP6_NH_ICMPV6 && upper[0] == (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT &&
        idemip_bytes_eq(upper + IDEMIP_ICMP6_OFF_NS_TARGET, g_router, IDEMIP_IP6_ADDR_LEN))
    {
        answer(g_router, (embed_u8)(IDEMIP_ICMP6_NA_FLAG_S | IDEMIP_ICMP6_NA_FLAG_O | IDEMIP_ICMP6_NA_FLAG_R),
               g_mac[ROUTER]);
        tell(g_router, idemip_ip6_src(ip));
    }
    if (idemip_ip6_next_hdr(ip) == IDEMIP_UDP_PROTO && idemip_udp_dst_port(upper) == 53u)
    {
        answer_name(ip);
    }
}
#endif

// RFC 9915 sec 18.3: the server answers each message of the client.
static void serve(const embed_u8 *frame)
{
    static const Addr6 servers = {0xFFu, 0x02u, [13] = 1u, [15] = 2u};
    const embed_u8 *const ip = frame + IDEMIP_ETH_HDR_LEN;
    const embed_u8 *const udp = ip + IDEMIP_IPV6_HDR_LEN;
    if (idemip_eth_type(frame) != IDEMIP_ETHERTYPE_IPV6 || idemip_ip6_next_hdr(ip) != IDEMIP_UDP_PROTO ||
        idemip_udp_dst_port(udp) == 53u) // the server of names is silent
    {
        return;
    }
    const embed_u16 len = idemip_udp_len(udp);
    embed_u32 sum = 0u;
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_PORT_SERVER, idemip_udp_dst_port(udp));
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_PORT_CLIENT, idemip_udp_src_port(udp));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(servers, idemip_ip6_dst(ip), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_MESSAGE(0xFEu, idemip_ip6_src(ip)[0], "the source is the link-local address");
    TEST_ASSERT_TRUE(pseudo.accum6(&sum, IDEMIP_UDP_PROTO, idemip_ip6_src(ip), servers, len));
    TEST_ASSERT_EQUAL_HEX16(0u, idemip_cksum_final(idemip_cksum_accum(sum, udp, len)));
    g_server.request_len = (embed_word)((embed_word)len - IDEMIP_UDP_HDR_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_server.request, .src = udp + IDEMIP_UDP_HDR_LEN,
               .bytes = g_server.request_len);
    const embed_u8 type = g_server.request[0];
    g_server.heard[type]++;
    const embed_u8 *const wanted = (type == IDEMIP_DHCP6_SOLICIT) ? asked(IDEMIP_DHCP6_OPT_IA_PD) : EMBED_NULL;
    if (wanted != EMBED_NULL)
    {
        // Explicit cast narrows the read to its width.
        const embed_u16 octets =
            (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = wanted + 2u, .width = MMGR_ENDIAN_16);
        g_server.hint = (octets > 12u) ? wanted[(2u * IDEMIP_DHCP6_OPT_HDR_LEN) + 12u + 8u] : 0u;
    }
    if (g_server.silent)
    {
        return;
    }
    // Explicit cast narrows the read to its width.
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_server.reply, .src = g_server.request, .bytes = 4u);
    g_server.reply[0] = (embed_u8)((type == IDEMIP_DHCP6_SOLICIT) ? IDEMIP_DHCP6_ADVERTISE : IDEMIP_DHCP6_REPLY);
    g_server.reply_len = 4u;
    const embed_u8 *const client = asked(IDEMIP_DHCP6_OPT_CLIENTID);
    TEST_ASSERT_NOT_NULL(client);
    put_octets(IDEMIP_DHCP6_OPT_CLIENTID, client + 4u,
               (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = client + 2u, .width = MMGR_ENDIAN_16));
    put_octets(IDEMIP_DHCP6_OPT_SERVERID, g_server_duid, EMBED_SIZEOF(g_server_duid));
    switch (type)
    {
    case IDEMIP_DHCP6_SOLICIT:
        *put(IDEMIP_DHCP6_OPT_PREFERENCE, 1u) = 255u;
        put_leases();
        break;
    case IDEMIP_DHCP6_CONFIRM:
        put_status(g_server.stranger ? IDEMIP_DHCP6_STATUS_NOT_ON_LINK : IDEMIP_DHCP6_STATUS_SUCCESS);
        break;
    case IDEMIP_DHCP6_DECLINE:
        g_server.addr[15]++;
        put_status(IDEMIP_DHCP6_STATUS_SUCCESS);
        break;
    case IDEMIP_DHCP6_RELEASE:
        put_status(IDEMIP_DHCP6_STATUS_SUCCESS);
        break;
    case IDEMIP_DHCP6_INFORMATION_REQUEST:
        put_octets(IDEMIP_DHCP6_OPT_DNS_SERVERS, g_router, IDEMIP_IP6_ADDR_LEN);
        break;
    default:
        put_leases();
#if IDEMIP_ENABLE_DHCP6_RECONFIGURE
        put_key();
#endif
        if (g_server.names)
        {
            put_octets(IDEMIP_DHCP6_OPT_DNS_SERVERS, g_router, IDEMIP_IP6_ADDR_LEN);
        }
#if IDEMIP_RUNS_DSLITE_IF && IDEMIP_RUNS_RESOLVER
        if (g_aftr_option != EMBED_NULL)
        {
            put_octets(IDEMIP_DHCP6_OPT_AFTR_NAME, g_aftr_option, (embed_u16)g_aftr_option_len);
        }
#endif
        break;
    }
    give_reply(0u);
}

// --- the host --------------------------------------------------------------------

static Ip6ConfigIo *conf(void)
{
    return IDEMIP_IP6_CONFIG_IO(g_host[0].u.lease.conf);
}

static const Dhcp6Io *client(void)
{
    return IDEMIP_DHCP6_IO(g_host[0].u.lease.dhcp6);
}

// The events since the last call.
static embed_u8 news(void)
{
    const embed_u8 seen = conf()->events;
    conf()->events = 0u;
    return seen;
}

static unsigned heard(embed_u8 type)
{
    return g_server.heard[type];
}

// One host with a client, with its link-local address in use.
static void host_with(const IdemIpDhcp6Cfg *cfg, embed_bool always)
{
    g_client[0] = (Ip6ConfigBindArgs){.cfg = cfg, .always = always};
    g_station = serve;
    hosts_up(1u);
    run_for(4000u);
    TEST_ASSERT_NOT_NULL(link_local(0u));
}

// A Router Advertisement with @p flags and no prefix.
static void router_says(embed_u8 flags)
{
    advertisement(1800u, flags);
    tell(g_router, g_all_nodes);
}

// One with the prefix of the case, with a last octet that is @p which.
static void router_has(embed_u8 flags, embed_u8 which, embed_u8 prefix_flags, embed_u32 preferred_s)
{
    Addr6 prefix;
    keep(prefix, g_net);
    prefix[7] = which;
    advertisement(1800u, flags);
    option_prefix(prefix, prefix_flags, LIFE, preferred_s);
    tell(g_router, g_all_nodes);
}

static void link_goes(embed_bool up)
{
    const embed_u16 flag = (embed_u16)IDEMIP_NETIF_FLAG_LINK_UP;
    set_flags(0u, up ? flag : 0u, up ? 0u : flag);
}

// A host with an address that the server gave.
static void bound_host(const IdemIpDhcp6Cfg *cfg)
{
    host_with(cfg, EMBED_FALSE);
    router_says(IDEMIP_ICMP6_RA_FLAG_M);
    run_for(6000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, client()->state);
    TEST_ASSERT_NOT_NULL(global(0u));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP6_CONFIG_EV_LEASE, news());
}

// --- the flags of a router ---------------------------------------------------------

// RFC 4861 sec 4.2: the M flag "indicates that addresses are available via Dynamic Host Configuration Protocol". RFC
// 9915 sec 18.2.10.1: "The client performs the duplicate address detection before using the received addresses for any
// traffic."
//
// RFC 9915 sec 7.2: "Clients MUST listen for DHCP messages on UDP port 546."
// RFC 9915 sec 7.2: "clients MUST send DHCP messages to UDP destination port 547."
// RFC 9915 sec 7.2: "It is RECOMMENDED for clients to send messages from UDP source port 546"
// RFC 9915 sec 17.1: "it SHOULD send the message through the interface for which configuration information (including
// the addresses) is being requested."
// RFC 9915 sec 18.2.10.1: "The client MUST perform duplicate address detection as per Section 5.4 of [RFC4862]"
// RFC 8504 sec 6.5: "all hosts SHOULD implement address configuration via DHCPv6."
// RFC 7084 sec 4.2: "the IPv6 CE router MUST do DHCPv6 address assignment (request an IA_NA option)."
// RFC 7084 sec 4.2: "When the router is attached to the WAN interface link, it MUST act as an IPv6 host for the
// purposes of stateless [RFC4862] or stateful [RFC3315] interface address assignment."
void test_a_router_with_the_m_flag_gives_an_address(void)
{
    host_with(&g_plain, EMBED_FALSE);
    run_for(30000u);
    router_says(0u);
    run_for(30000u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, heard(IDEMIP_DHCP6_SOLICIT), "no router has the flag");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_IDLE, client()->state);
    g_logged = 0u;
    router_says(IDEMIP_ICMP6_RA_FLAG_M);
    const embed_u8 *const target = icmp_of(next_test(0u)) + IDEMIP_ICMP6_OFF_NS_TARGET;
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_server.addr, target, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_NULL(global(0u));
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_SOLICIT));
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_REQUEST));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP6_CONFIG_EV_LEASE, news());
    run_for(3000u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_server.addr, global(0u), IDEMIP_IP6_ADDR_LEN);
    // The flag that goes away takes nothing back, and the lease goes on.
    router_says(0u);
    run_for((g_server.t1_s + 10u) * 1000u);
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_RENEW));
    TEST_ASSERT_NOT_NULL(global(0u));
    wire_audit_looked(WIRE_DHCP6_OPTION);
    wire_audit_looked(WIRE_IP6_ROUTING);
    wire_audit_looked(WIRE_IP6_HOP_OPTION);
    wire_audit_looked(WIRE_EXPERIMENT_NUMBER);
}

// RFC 4861 sec 4.2: the O flag "indicates that other configuration information is available via DHCPv6". "If the M flag
// is set, the O flag is redundant".
//
// RFC 9915 sec 18.2.10: "the client SHOULD make use of that updated value as soon as possible for its configuration
// information."
// RFC 9915 sec 21.23: "it SHOULD also refresh all data covered by this option."
// RFC 8504 sec 8.1: "If a host implementation supports applications or other protocols that require configuration that
// is only available via DHCP, hosts SHOULD implement DHCP."
void test_a_router_with_the_o_flag_gives_the_other_configuration(void)
{
    host_with(&g_plain, EMBED_FALSE);
    router_says(IDEMIP_ICMP6_RA_FLAG_O);
    run_for(3000u);
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_INFORMATION_REQUEST));
    TEST_ASSERT_EQUAL_UINT(0u, heard(IDEMIP_DHCP6_SOLICIT));
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, client()->state);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP6_CONFIG_EV_LEASE, news());
    TEST_ASSERT_EQUAL_UINT8(1u, client()->dns_count);
    TEST_ASSERT_NULL(global(0u));
#if IDEMIP_RUNS_RESOLVER
    const ResolverLearnArgs *const told = &IDEMIP_RESOLVER_IO(g_host[0].u.names.resolver)->learn_args;
    TEST_ASSERT_EQUAL_UINT8(0u, told->netif);
    TEST_ASSERT_TRUE(told->ipv6);
    TEST_ASSERT_EQUAL_UINT8(1u, servers_known());
#endif
    // RFC 9915 sec 18.2.12: on a new link the client "MUST initiate an Information-request/Reply message exchange".
    link_goes(EMBED_FALSE);
    run_for(1000u);
#if IDEMIP_RUNS_RESOLVER
    TEST_ASSERT_EQUAL_UINT8(0u, servers_known());
#endif
    link_goes(EMBED_TRUE);
    run_for(8000u);
#if IDEMIP_RUNS_RESOLVER
    TEST_ASSERT_EQUAL_UINT8(1u, servers_known());
#endif
    TEST_ASSERT_EQUAL_UINT(2u, heard(IDEMIP_DHCP6_INFORMATION_REQUEST));
    router_says(IDEMIP_ICMP6_RA_FLAG_M | IDEMIP_ICMP6_RA_FLAG_O);
    run_for(6000u);
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_SOLICIT));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_server.addr, global(0u), IDEMIP_IP6_ADDR_LEN);
}

// A link that goes, and a prefix that comes, do not start the exchange again while it runs. A prefix that comes after
// it starts one.
//
// RFC 9915 sec 18.2.12: "the client MUST initiate an Information-request/Reply message exchange as described in Section
// 18.2.6."
void test_an_exchange_for_the_configuration_goes_on(void)
{
    g_server.silent = EMBED_TRUE;
    host_with(&g_plain, EMBED_FALSE);
    router_says(IDEMIP_ICMP6_RA_FLAG_O);
    run_for(3000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_INFO_REQUESTING, client()->state);
    embed_u8 first[4];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = first, .src = g_server.request, .bytes = EMBED_SIZEOF(first));
    const unsigned before = heard(IDEMIP_DHCP6_INFORMATION_REQUEST);
    link_goes(EMBED_FALSE);
    run_for(1000u);
    link_goes(EMBED_TRUE);
    run_for(1000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_INFO_REQUESTING, client()->state);
    for (unsigned i = 0u; i < 60u && heard(IDEMIP_DHCP6_INFORMATION_REQUEST) == before; i++)
    {
        run_for(1000u);
    }
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(first, g_server.request, EMBED_SIZEOF(first), "the exchange began again");
    router_has(IDEMIP_ICMP6_RA_FLAG_O, 1u, IDEMIP_ICMP6_ND_PREFIX_FLAG_L, LIFE);
    run_for(1000u);
    g_server.silent = EMBED_FALSE;
    for (unsigned i = 0u; i < 200000u && client()->state != IDEMIP_DHCP6_BOUND; i++)
    {
        run_for(1u);
    }
    const unsigned answered = heard(IDEMIP_DHCP6_INFORMATION_REQUEST);
    run_for(35000u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(answered, heard(IDEMIP_DHCP6_INFORMATION_REQUEST),
                                   "the prefix came before the reply");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, client()->state);
    TEST_ASSERT_EQUAL_UINT8(1u, client()->dns_count);
    const unsigned asked_for = heard(IDEMIP_DHCP6_INFORMATION_REQUEST);
    TEST_ASSERT_GREATER_THAN_UINT(1u, asked_for);
    run_for(60000u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(asked_for, heard(IDEMIP_DHCP6_INFORMATION_REQUEST),
                                   "the answer has the new prefix too");
    router_has(IDEMIP_ICMP6_RA_FLAG_O, 2u, IDEMIP_ICMP6_ND_PREFIX_FLAG_L, LIFE);
    run_for(60000u);
    TEST_ASSERT_EQUAL_UINT(asked_for + 1u, heard(IDEMIP_DHCP6_INFORMATION_REQUEST));
}

#if IDEMIP_RUNS_DSLITE_IF && IDEMIP_RUNS_RESOLVER
static embed_u8 *g_dslite;
static IdemIpDhcp6Cfg g_b4;
static const Addr6 g_aftr = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0xAAu, [15] = 1u};
// RFC 6334 sec 3 has the name "aftr.example.com.".
static const embed_u8 g_aftr_name[18] = {4u,  'a', 'f', 't', 'r', 7u,  'e', 'x', 'a',
                                         'm', 'p', 'l', 'e', 3u,  'c', 'o', 'm', 0u};

static DsliteIfIo *tunnel(void)
{
    return IDEMIP_DSLITE_IF_IO(g_dslite);
}

static void b4_station(const embed_u8 *frame)
{
    names_station(frame);
    serve(frame);
}

// A host that is a B4 element, with a lease.
static void b4_host(void)
{
    idemip_test_borrow(&g_dslite, IDEMIP_DSLITE_IF_BORROW, idemip_owner_dslite_if);
    DsliteIf.clear(g_dslite);
    g_b4 = g_plain;
    g_b4.dslite = EMBED_TRUE;
    g_client[0] = (Ip6ConfigBindArgs){.cfg = &g_b4, .dslite = g_dslite};
    g_station = b4_station;
    g_server.names = EMBED_TRUE;
    g_aftr_option = g_aftr_name;
    g_aftr_option_len = EMBED_SIZEOF(g_aftr_name);
    g_aftr_addr = g_aftr;
    g_aftr_asks = 0u;
    hosts_up(1u);
    tunnel()->bind_args =
        (DsliteIfBindArgs){.netif = g_host[0].u.netif, .resolver = g_host[0].u.names.resolver, .index = 1u, .link = 0u};
    DsliteIf.bind(g_dslite);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tunnel()->status);
    run_for(4000u);
    router_says(IDEMIP_ICMP6_RA_FLAG_M);
    run_for(8000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, client()->state);
}
#endif

// RFC 6334 sec 5: "The B4 system performs standard DNS resolution using the provided FQDN to resolve a AAAA Resource
// Record". The tunnel then has that address, and it goes with the link and with the name.
//
// RFC 6333 sec 4.3: "A directly connected DS-Lite device SHOULD send its DNS requests over IPv6 to the IPv6 DNS server
// it has been configured to use."
// RFC 7084 sec 4.4.2: "The CE router MUST support configuration of DS-Lite via the DS-Lite DHCPv6 option [RFC6334]."
// RFC 6333 sec 5.4: "In order to guarantee interoperability, a B4 element SHOULD implement the DHCPv6 option defined in
// [RFC6334]."
// RFC 6334 sec 5: "If any DNS response contains more than one IPv6 address, the B4 system picks only one IPv6 address
// and uses it as a remote tunnel endpoint for the interface being configured in the current message exchange." RFC 6334
// sec 5: "The B4 system MUST NOT establish more than one DS-Lite tunnel at the same time per interface."
void test_a_lease_with_the_name_of_an_aftr_brings_the_tunnel_up(void)
{
#if IDEMIP_RUNS_DSLITE_IF && IDEMIP_RUNS_RESOLVER
    b4_host();
    TEST_ASSERT_TRUE(tunnel()->live);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_aftr, tunnel()->aftr, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(g_aftr_name, g_aftr_question, EMBED_SIZEOF(g_aftr_name), "the name");
    TEST_ASSERT_EQUAL_UINT(1u, g_aftr_asks);
    // The link goes and comes back, and the Reply to a Confirm has no name. The Renew has it again.
    const embed_u32 gone = g_now;
    link_goes(EMBED_FALSE);
    run_for(1000u);
    TEST_ASSERT_FALSE(tunnel()->live);
    TEST_ASSERT_UINT32_WITHIN_MESSAGE(1000u, gone, tunnel()->tick_args.now_ms, "the tunnel hears of the time too");
    link_goes(EMBED_TRUE);
    run_for(20000u);
    router_says(IDEMIP_ICMP6_RA_FLAG_M);
    run_for((LIFE / 2u + 100u) * 1000u);
    TEST_ASSERT_TRUE(tunnel()->live);
    // The provider takes the name back, so the next Reply ends the tunnel.
    g_aftr_option = EMBED_NULL;
    run_for((LIFE / 2u + 100u) * 1000u);
    TEST_ASSERT_FALSE(tunnel()->live);
#else
    TEST_IGNORE_MESSAGE("the build has no DS-Lite or no resolver");
#endif
}

// A name with no address is asked for again after a time, and an address of IPv4 on the link holds the tunnel down (RFC
// 7084 sec 4.4.2, DLW-3). The wait of the node has both, because its tick has work at the end of each wait alone.
void test_a_name_with_no_address_is_asked_for_again(void)
{
#if IDEMIP_RUNS_DSLITE_IF && IDEMIP_RUNS_RESOLVER
    g_aftr_addr = EMBED_NULL;
    b4_host();
    g_aftr_addr = EMBED_NULL;
    embed_u8 *const netif = g_host[0].u.netif;
    IDEMIP_NETIF_IO(netif)->addr4_args = (NetifAddr4Args){.addr = 0xC6336405u, .netmask = 0xFFFFFF00u, .index = 0u};
    Netif.set_addr4(netif);
    run_for(1000u);
    TEST_ASSERT_FALSE(tunnel()->live);
    IDEMIP_NETIF_IO(netif)->addr4_args = (NetifAddr4Args){.index = 0u};
    Netif.set_addr4(netif);
    // The name goes away and comes back with a new Reply, and then with no address at all.
    tunnel()->learn_args = (DsliteIfLearnArgs){.name = EMBED_NULL};
    DsliteIf.learn(g_dslite);
    static const embed_u8 other[] = {5u, 'o', 't', 'h', 'e', 'r', 0u};
    tunnel()->tick_args.now_ms = g_now;
    tunnel()->learn_args = (DsliteIfLearnArgs){.name = other, .len = EMBED_SIZEOF(other)};
    DsliteIf.learn(g_dslite);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tunnel()->status);
    const unsigned before = g_aftr_asks;
    run_for(1000u);
    TEST_ASSERT_EQUAL_UINT(before + 1u, g_aftr_asks);
    TEST_ASSERT_FALSE(tunnel()->live);
    g_aftr_addr = g_aftr;
    run_for(3600000u);
    TEST_ASSERT_TRUE(tunnel()->live);
#else
    TEST_IGNORE_MESSAGE("the build has no DS-Lite or no resolver");
#endif
}

// A caller that gives the servers itself binds the units with no resolver.
void test_a_client_with_no_resolver_tells_nobody(void)
{
    g_alone = EMBED_TRUE;
    host_with(&g_plain, EMBED_FALSE);
    router_says(IDEMIP_ICMP6_RA_FLAG_O);
    run_for(3000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, client()->state);
    TEST_ASSERT_EQUAL_UINT8(1u, client()->dns_count);
#if IDEMIP_RUNS_RESOLVER
    TEST_ASSERT_EQUAL_UINT8(0u, servers_known());
#endif
}

// --- the address -------------------------------------------------------------------

// RFC 9915 sec 18.2.10.1: "If any of the addresses are found to be in use on the link, the client sends a Decline
// message to the server for those addresses as described in Section 18.2.8."
//
// RFC 9915 sec 18.2.8: "The client MUST NOT use any of the addresses it is declining as the source address in the
// Decline message or in any subsequently transmitted message."
// RFC 9915 sec 18.2.10.1: "The client MUST perform duplicate address detection as per Section 5.4 of [RFC4862]"
void test_an_address_of_another_node_goes_back_to_the_server(void)
{
    host_with(&g_plain, EMBED_FALSE);
    g_logged = 0u;
    router_says(IDEMIP_ICMP6_RA_FLAG_M);
    Addr6 taken;
    keep(taken, icmp_of(next_test(0u)) + IDEMIP_ICMP6_OFF_NS_TARGET);
    answer(taken, IDEMIP_ICMP6_NA_FLAG_O, g_mac[ROUTER]);
    tell(taken, g_all_nodes);
    run_for(200u);
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_DECLINE));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(taken, conf()->conflict, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_NOT_EQUAL_UINT8(0u, news() & IDEMIP_IP6_CONFIG_EV_CONFLICT);
    run_for(8000u);
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_DECLINE));
    TEST_ASSERT_EQUAL_UINT(2u, heard(IDEMIP_DHCP6_REQUEST));
    TEST_ASSERT_FALSE(idemip_bytes_eq(taken, g_server.addr, IDEMIP_IP6_ADDR_LEN));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_server.addr, global(0u), IDEMIP_IP6_ADDR_LEN);
}

// RFC 9915 sec 18.2.4 has the Renew at T1, and the address gets the lifetimes of the Reply. With no server, the address
// ends with its valid lifetime (sec 18.2.5), and the client asks for a new one.
//
// RFC 9915 sec 21.6: "the client MUST use the values in the preferred-lifetime and valid-lifetime fields for the
// preferred and valid lifetimes."
// RFC 9915 sec 18.2.10.5: "the client SHOULD stop using the previously received configuration information."
void test_a_renewal_with_no_server_of_names_takes_the_old_one_away(void)
{
    g_server.t1_s = 100u;
    g_server.t2_s = 160u;
    g_server.names = EMBED_TRUE;
    bound_host(&g_plain);
    TEST_ASSERT_EQUAL_UINT8(1u, client()->dns_count);
#if IDEMIP_RUNS_RESOLVER
    TEST_ASSERT_EQUAL_UINT8(1u, servers_known());
#endif
    g_server.names = EMBED_FALSE;
    run_for(110000u);
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_RENEW));
    TEST_ASSERT_EQUAL_UINT8(0u, client()->dns_count);
#if IDEMIP_RUNS_RESOLVER
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, servers_known(), "the Reply left the option out");
#endif
    TEST_ASSERT_NOT_NULL(global(0u));
}

void test_the_address_has_the_lifetimes_of_its_lease(void)
{
    g_server.t1_s = 100u;
    g_server.t2_s = 160u;
    g_server.preferred_s = 170u;
    g_server.valid_s = 200u;
    bound_host(&g_plain);
    run_for(90000u);
    TEST_ASSERT_EQUAL_UINT(0u, heard(IDEMIP_DHCP6_RENEW));
    run_for(20000u);
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_RENEW));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP6_CONFIG_EV_LEASE, news());
    // The new lifetimes run now, past the end of the first ones.
    run_for(110000u);
    TEST_ASSERT_NOT_NULL(global(0u));
    g_server.silent = EMBED_TRUE;
    run_for(165000u);
    TEST_ASSERT_NULL_MESSAGE(global(0u), "the preferred lifetime ended");
    TEST_ASSERT_NOT_NULL(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_DEPRECATED, 0u));
    TEST_ASSERT_GREATER_THAN_UINT(0u, heard(IDEMIP_DHCP6_REBIND));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP6_CONFIG_EV_LEASE, news());
    g_logged = 0u;
    const unsigned before = heard(IDEMIP_DHCP6_SOLICIT);
    run_for(30000u);
    TEST_ASSERT_NULL(address(0u, 0x20u, IDEMIP_NETIF_ADDR6_DEPRECATED, 0u));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP6_CONFIG_EV_REMOVED, news());
    TEST_ASSERT_EQUAL_UINT(0u, heard(IDEMIP_DHCP6_DECLINE));
    TEST_ASSERT_GREATER_THAN_UINT(before, heard(IDEMIP_DHCP6_SOLICIT));
}

// RFC 9915 sec 18.2.10.1 has no prefix on the link from the address of a lease. A router alone can say that one is.
//
// RFC 9915 sec 18.2.10.1: "the client MUST NOT assume that any addresses are reachable on-link as a result of
// receiving"
// RFC 9915 sec 18.2.10.1: "Addresses obtained from an IA Address option MUST NOT be used to form an implicit prefix
// with a length other than 128."
// RFC 9915 sec 21.6: "A client MUST NOT form an implicit prefix with a length other than 128 for this address."
void test_a_lease_puts_no_prefix_on_the_link(void)
{
    bound_host(&g_plain);
    Addr6 near;
    keep(near, g_server.addr);
    near[15] = 0x77u;
    Nd6Io *const nd = IDEMIP_ND6_IO(g_host[0].u.near.nd);
    nd->tick_args.now_ms = g_now;
    nd->prefix_args = (Nd6PrefixArgs){.prefix = near};
    Nd6.prefix_on_link(g_host[0].u.near.nd);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd->status);
    TEST_ASSERT_FALSE(nd->on_link);
    Addr6 prefix;
    keep(prefix, g_server.addr);
    prefix[15] = 0u;
    advertisement(1800u, 0u);
    option_prefix(prefix, (embed_u8)IDEMIP_ICMP6_ND_PREFIX_FLAG_L, LIFE, LIFE);
    tell(g_router, g_all_nodes);
    run_for(100u);
    nd->tick_args.now_ms = g_now;
    nd->prefix_args = (Nd6PrefixArgs){.prefix = near};
    Nd6.prefix_on_link(g_host[0].u.near.nd);
    TEST_ASSERT_TRUE(nd->on_link);
}

// RFC 9915 sec 18.2.9 has a server give another address in a Reply, and the interface then has that one alone.
void test_a_reply_with_another_address_takes_its_place(void)
{
    g_server.t1_s = 100u;
    bound_host(&g_plain);
    // The lease of the first address ends with a valid lifetime of 0, and the Reply has the second one.
    g_server.valid_s = 0u;
    g_server.preferred_s = 0u;
    run_for(110000u);
    TEST_ASSERT_NULL(global(0u));
    TEST_ASSERT_NOT_EQUAL_UINT8(0u, news() & IDEMIP_IP6_CONFIG_EV_REMOVED);
    g_server.valid_s = LIFE;
    g_server.preferred_s = LIFE;
    g_server.addr[15]++;
    run_for(60000u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_server.addr, global(0u), IDEMIP_IP6_ADDR_LEN);
}

// An interface with no place for the address tells the application, and the next Reply gives it another try.
void test_an_address_with_no_place_is_a_failure(void)
{
    g_server.t1_s = 100u;
    host_with(&g_plain, EMBED_FALSE);
    Addr6 fill = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0x77u, [15] = 1u};
    while (assign(0u, fill, LIFE, EMBED_FALSE) == IDEMIP_OK)
    {
        fill[15]++;
    }
    run_for(4000u);
    router_says(IDEMIP_ICMP6_RA_FLAG_M);
    run_for(4000u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP6_CONFIG_EV_LEASE | IDEMIP_IP6_CONFIG_EV_FAILED, news());
    fill[15]--;
    IDEMIP_NDP_IO(g_host[0].u.near.ndp)->addr_args = (NdpAddrArgs){.addr = fill, .now_ms = g_now};
    Ndp.remove(g_host[0].u.near.ndp);
    run_for(110000u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP6_CONFIG_EV_LEASE, news());
    IDEMIP_NDP_IO(g_host[0].u.near.ndp)->addr_args = (NdpAddrArgs){.addr = g_server.addr, .now_ms = g_now};
    Ndp.find(g_host[0].u.near.ndp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NDP_IO(g_host[0].u.near.ndp)->status);
}

// --- another link --------------------------------------------------------------------

// RFC 9915 sec 18.2.12: a client that "may have moved to a new link" and "has obtained addresses" "SHOULD initiate a
// Confirm/Reply message exchange". No address is in use before the answer. sec 18.2.3 has the client go on with its
// leases where no server answers.
//
// RFC 9915 sec 16.1: "A client SHOULD generate a random number that cannot easily be guessed or predicted to use as the
// transaction ID for each new message it sends."
void test_a_link_that_comes_back_has_a_confirm(void)
{
    bound_host(&g_plain);
    link_goes(EMBED_FALSE);
    run_for(1000u);
    TEST_ASSERT_NULL(global(0u));
    g_server.silent = EMBED_TRUE;
    link_goes(EMBED_TRUE);
    run_for(8000u);
    TEST_ASSERT_GREATER_THAN_UINT(0u, heard(IDEMIP_DHCP6_CONFIRM));
    TEST_ASSERT_NULL(global(0u));
    run_for(10000u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_server.addr, global(0u), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_SOLICIT));

    g_server.silent = EMBED_FALSE;
    const unsigned confirms = heard(IDEMIP_DHCP6_CONFIRM);
    link_goes(EMBED_FALSE);
    run_for(1000u);
    link_goes(EMBED_TRUE);
    run_for(8000u);
    TEST_ASSERT_EQUAL_UINT(confirms + 1u, heard(IDEMIP_DHCP6_CONFIRM));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_server.addr, global(0u), IDEMIP_IP6_ADDR_LEN);

    // sec 18.2.10.1: the server says that the address is of another link, and the client asks for one of this link.
    g_server.stranger = EMBED_TRUE;
    g_server.addr[5]++;
    link_goes(EMBED_FALSE);
    run_for(1000u);
    link_goes(EMBED_TRUE);
    run_for(12000u);
    TEST_ASSERT_EQUAL_UINT(2u, heard(IDEMIP_DHCP6_SOLICIT));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_server.addr, global(0u), IDEMIP_IP6_ADDR_LEN);
}

// The lease can end while the interface is down.
//
// RFC 9915 sec 18: "the client MUST stop using the addresses and delegated prefixes for the bindings that it had
// obtained from the previous server"
void test_a_lease_that_ended_with_the_link_down_is_no_lease(void)
{
    bound_host(&g_plain);
    link_goes(EMBED_FALSE);
    run_for((LIFE + 100u) * 1000u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, heard(IDEMIP_DHCP6_RENEW), "nothing goes out");
    link_goes(EMBED_TRUE);
    run_for(8000u);
    TEST_ASSERT_EQUAL_UINT(0u, heard(IDEMIP_DHCP6_CONFIRM));
    TEST_ASSERT_EQUAL_UINT(2u, heard(IDEMIP_DHCP6_SOLICIT));
    TEST_ASSERT_NOT_NULL(global(0u));
}

// An offer of a server on the last link has no use on this one. A Solicit goes on.
void test_a_client_with_no_lease_goes_on_after_the_link(void)
{
    host_with(&g_plain, EMBED_FALSE);
    g_server.silent = EMBED_TRUE;
    router_says(IDEMIP_ICMP6_RA_FLAG_M);
    run_for(3000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_SOLICITING, client()->state);
    link_goes(EMBED_FALSE);
    run_for(500u);
    link_goes(EMBED_TRUE);
    run_for(2500u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_SOLICITING, client()->state);
    g_server.silent = EMBED_FALSE;
    for (unsigned i = 0u; i < 60000u && heard(IDEMIP_DHCP6_REQUEST) == 0u; i++)
    {
        run_for(1u);
        g_server.silent = (embed_bool)(client()->state == IDEMIP_DHCP6_REQUESTING);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_REQUESTING, client()->state);
    link_goes(EMBED_FALSE);
    run_for(500u);
    link_goes(EMBED_TRUE);
    const unsigned before = heard(IDEMIP_DHCP6_SOLICIT);
    g_server.silent = EMBED_FALSE;
    run_for(10000u);
    TEST_ASSERT_EQUAL_UINT(before + 1u, heard(IDEMIP_DHCP6_SOLICIT));
    TEST_ASSERT_NOT_NULL(global(0u));
}

// RFC 7844 sec 4.2: such clients "SHOULD NOT send Confirm messages and instead SHOULD directly try to acquire addresses
// on the new link".
//
// RFC 7844 sec 4.4: "Clients MUST only include server identifier values that were received with the current link-layer
// address,"
void test_an_anonymous_client_starts_again_on_a_new_link(void)
{
#if IDEMIP_ENABLE_DHCP_ANONYMITY
    static IdemIpDhcp6Cfg hidden;
    hidden = g_plain;
    hidden.anonymous = EMBED_TRUE;
    hidden.pd_iaid = 0u;
    bound_host(&hidden);
    link_goes(EMBED_FALSE);
    run_for(1000u);
    link_goes(EMBED_TRUE);
    run_for(8000u);
    TEST_ASSERT_EQUAL_UINT(0u, heard(IDEMIP_DHCP6_CONFIRM));
    TEST_ASSERT_EQUAL_UINT(2u, heard(IDEMIP_DHCP6_SOLICIT));
    TEST_ASSERT_NOT_NULL(global(0u));
#endif
}

// RFC 9915 sec 18.2.12: a client that "has detected a significant change regarding the prefixes available on the link"
// "MUST rate-limit such initiation attempts". The address stays in use, since the link is the same.
void test_a_change_of_the_prefixes_of_the_link_has_a_confirm(void)
{
    bound_host(&g_plain);
    run_for(60000u);
    router_has(IDEMIP_ICMP6_RA_FLAG_M, 1u, IDEMIP_ICMP6_ND_PREFIX_FLAG_L, LIFE);
    run_for(3000u);
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_CONFIRM));
    TEST_ASSERT_NOT_NULL(global(0u));
    router_has(IDEMIP_ICMP6_RA_FLAG_M, 2u, IDEMIP_ICMP6_ND_PREFIX_FLAG_L, LIFE);
    run_for(5000u);
    router_has(IDEMIP_ICMP6_RA_FLAG_M, 2u, IDEMIP_ICMP6_ND_PREFIX_FLAG_L, 0u);
    run_for(15000u);
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_CONFIRM));
    run_for(15000u);
    TEST_ASSERT_EQUAL_UINT(2u, heard(IDEMIP_DHCP6_CONFIRM));
    run_for(60000u);
    TEST_ASSERT_EQUAL_UINT(2u, heard(IDEMIP_DHCP6_CONFIRM));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_server.addr, global(0u), IDEMIP_IP6_ADDR_LEN);
}

// A change that comes before the lease is no change of the link that the lease is for. One that comes during a Renew
// has its Confirm after the Renew.
void test_a_change_of_the_prefixes_waits_for_the_exchange(void)
{
    g_server.t1_s = 100u;
    g_server.silent = EMBED_TRUE;
    host_with(&g_plain, EMBED_FALSE);
    router_says(IDEMIP_ICMP6_RA_FLAG_M);
    run_for(3000u);
    router_has(IDEMIP_ICMP6_RA_FLAG_M, 1u, IDEMIP_ICMP6_ND_PREFIX_FLAG_L, LIFE);
    run_for(1000u);
    g_server.silent = EMBED_FALSE;
    run_for(50000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, client()->state);
    TEST_ASSERT_EQUAL_UINT(0u, heard(IDEMIP_DHCP6_CONFIRM));
    g_server.silent = EMBED_TRUE;
    run_for(70000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_RENEWING, client()->state);
    router_has(IDEMIP_ICMP6_RA_FLAG_M, 2u, IDEMIP_ICMP6_ND_PREFIX_FLAG_L, LIFE);
    run_for(1000u);
    TEST_ASSERT_EQUAL_UINT(0u, heard(IDEMIP_DHCP6_CONFIRM));
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_RENEWING, client()->state);
    g_server.silent = EMBED_FALSE;
    run_for(60000u);
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_CONFIRM));
    TEST_ASSERT_NOT_NULL(global(0u));
}

// --- the prefixes ---------------------------------------------------------------------

// A router that asks for a prefix by its configuration does that with no word of another router (RFC 9762 sec 7.3).
//
// RFC 9762 sec 7.3: "The absence of any PIOs with the P bit does not carry any kind of signal to the opposite and MUST
// NOT be processed to mean that DHCPv6-PD is absent."
// RFC 9762 sec 7.3: "MUST NOT disable DHCPv6-PD on the absence of PIOs with the P bit set."
// RFC 9096 sec 3: "CE routers SHOULD NOT automatically send DHCPv6-PD RELEASE messages upon restart events."
// RFC 9096 sec 3.1: "CE routers SHOULD NOT automatically send DHCPv6-PD RELEASE messages upon restart events."
void test_a_node_can_ask_for_a_prefix_by_its_configuration(void)
{
#if IDEMIP_ENABLE_DHCP6_PD
    static IdemIpDhcp6Cfg both;
    both = g_plain;
    both.prefix_delegation = EMBED_TRUE;
    g_server.t1_s = 2000u;
    g_server.t2_s = 3000u;
    g_server.preferred_s = 3500u;
    g_server.valid_s = 4000u;
    g_server.pd_valid_s = 4000u;
    host_with(&both, EMBED_TRUE);
    run_for(6000u);
    TEST_ASSERT_EQUAL_UINT8(1u, client()->prefix_count);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_server.addr, global(0u), IDEMIP_IP6_ADDR_LEN);
    // sec 18.2.12: with a delegated prefix "the client MUST initiate a Rebind/Reply message exchange" on a new link.
    link_goes(EMBED_FALSE);
    run_for(1000u);
    link_goes(EMBED_TRUE);
    run_for(8000u);
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_REBIND));
    TEST_ASSERT_EQUAL_UINT(0u, heard(IDEMIP_DHCP6_CONFIRM));
    TEST_ASSERT_EQUAL_UINT(0u, heard(IDEMIP_DHCP6_RELEASE));
    TEST_ASSERT_NOT_NULL(global(0u));
    // The lifetimes of the prefix end with no server.
    (void)news();
    g_server.silent = EMBED_TRUE;
    run_for((g_server.valid_s + 10u) * 1000u);
    TEST_ASSERT_EQUAL_UINT8(0u, client()->prefix_count);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP6_CONFIG_EV_REMOVED, news());

    // A node with the stateless service alone.
    setUp();
    static IdemIpDhcp6Cfg other;
    other = g_plain;
    other.stateless = EMBED_TRUE;
    host_with(&other, EMBED_TRUE);
    run_for(3000u);
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_INFORMATION_REQUEST));
#endif
}

// The prefix can end before the address, and the application hears of it. A Reply can also have the address alone. RFC
// 9915 sec 18.2.10.1 has the exchange go on for the other association, so the address waits for its end.
//
// RFC 9915 sec 18: "The client MUST NOT be using any of the addresses or delegated prefixes for which it tries to
// obtain the bindings by sending the Solicit message."
// RFC 9915 sec 18.2.13: "the client SHOULD stop using any addresses and delegated prefixes for which it has bindings"
void test_the_prefix_and_the_address_have_their_own_ends(void)
{
#if IDEMIP_ENABLE_DHCP6_PD
    static IdemIpDhcp6Cfg both;
    both = g_plain;
    both.prefix_delegation = EMBED_TRUE;
    g_server.pd_valid_s = 1000u;
    host_with(&both, EMBED_TRUE);
    run_for(6000u);
    TEST_ASSERT_EQUAL_UINT8(1u, client()->prefix_count);
    g_server.no_prefix = EMBED_TRUE;
    link_goes(EMBED_FALSE);
    run_for(1000u);
    link_goes(EMBED_TRUE);
    run_for(8000u);
    TEST_ASSERT_GREATER_THAN_UINT(0u, heard(IDEMIP_DHCP6_REBIND));
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_REBINDING, client()->state);
    TEST_ASSERT_NULL(global(0u));
    run_for(10000u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_server.addr, global(0u), IDEMIP_IP6_ADDR_LEN);
    (void)news();
    run_for(1000000u);
    TEST_ASSERT_EQUAL_UINT8(0u, client()->prefix_count);
    TEST_ASSERT_NOT_EQUAL_UINT8(0u, news() & IDEMIP_IP6_CONFIG_EV_REMOVED);
    TEST_ASSERT_NOT_NULL(global(0u));
#endif
}

// The list of the last link has no word on this one, so the Rebind comes before the hold.
void test_a_link_that_comes_back_with_no_p_flag_has_a_rebind(void)
{
#if IDEMIP_ENABLE_DHCP6_PD && IDEMIP_ENABLE_PD_PREFERRED
    g_config[0].pd_preferred = g_msg;
    host_with(&g_plain, EMBED_FALSE);
    router_has(0u, 1u, (embed_u8)(PREFIX_LA | P_FLAG), LIFE);
    run_for(6000u);
    router_has(0u, 1u, (embed_u8)(PREFIX_LA | P_FLAG), 0u);
    run_for(1000u);
    link_goes(EMBED_FALSE);
    run_for(1000u);
    link_goes(EMBED_TRUE);
    run_for(8000u);
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_REBIND));
    TEST_ASSERT_EQUAL_UINT8(1u, client()->prefix_count);
    run_for((g_server.t1_s + 1000u) * 1000u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, heard(IDEMIP_DHCP6_RENEW), "the client is on hold");
#endif
}

// The O flag alone, and a node that has the delegation in its configuration. It asks for a prefix and for no address.
// With neither flag it asks for nothing.
//
// RFC 7084 sec 4.2: "By default, the IPv6 CE router MUST initiate DHCPv6 prefix delegation when either the M or O flags
// are set to 1 in a received Router Advertisement (RA) message."
void test_a_router_with_the_o_flag_starts_the_delegation(void)
{
#if IDEMIP_ENABLE_DHCP6_PD
    IdemIpDhcp6Cfg cfg = g_plain;
    cfg.prefix_delegation = EMBED_TRUE;
    host_with(&cfg, EMBED_FALSE);
    router_says(0u);
    run_for(6000u);
    TEST_ASSERT_EQUAL_UINT(0u, heard(IDEMIP_DHCP6_SOLICIT));
    router_says(IDEMIP_ICMP6_RA_FLAG_O);
    run_for(6000u);
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_SOLICIT));
    TEST_ASSERT_EQUAL_UINT(0u, heard(IDEMIP_DHCP6_INFORMATION_REQUEST));
    TEST_ASSERT_NULL(asked(IDEMIP_DHCP6_OPT_IA_NA));
    TEST_ASSERT_EQUAL_UINT8(1u, client()->prefix_count);
    TEST_ASSERT_NULL(global(0u));
#endif
}

// RFC 9762 sec 7.1: with a prefix in its list, the client "SHOULD start requesting prefixes via DHCPv6 prefix
// delegation". "If the client has already received delegated prefix(es)", each change of the list has a Rebind, "unless
// the list is now empty".
//
// RFC 9915 sec 17.2: "it SHOULD be sent on the interface associated with the upstream router"
// RFC 8504 sec 6.2: "Nodes SHOULD support the capability to be assigned a prefix per host as documented in [RFC8273]."
// RFC 9762 sec 7.1: "it MUST use the prefix length hint (Section 18.2.4 of [RFC8415]) to request a prefix that is short
// enough to form addresses via SLAAC."
// RFC 9762 sec 7.1: "the client SHOULD NOT request individual IPv6 addresses from DHCPv6"
void test_a_router_with_the_p_flag_gives_a_prefix(void)
{
#if IDEMIP_ENABLE_DHCP6_PD && IDEMIP_ENABLE_PD_PREFERRED
    g_config[0].pd_preferred = g_msg; // the harness has the list
    g_server.t1_s = 1000u;
    g_server.t2_s = 2000u;
    host_with(&g_plain, EMBED_FALSE);
    router_has(0u, 1u, (embed_u8)(PREFIX_LA | P_FLAG), LIFE);
    run_for(6000u);
    TEST_ASSERT_EQUAL_UINT8(1u, client()->prefix_count);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(64u, g_server.hint, "a prefix that is short enough for SLAAC");
    TEST_ASSERT_NULL(asked(IDEMIP_DHCP6_OPT_IA_NA));
    TEST_ASSERT_NULL(global(0u));
    TEST_ASSERT_EQUAL_UINT(0u, heard(IDEMIP_DHCP6_REBIND));
    router_has(0u, 2u, (embed_u8)(PREFIX_LA | P_FLAG), LIFE);
    run_for(6000u);
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_REBIND));
    // The list goes to no prefix. "The lifetimes of any prefixes already obtained via DHCPv6 are unaffected."
    router_has(0u, 1u, (embed_u8)(PREFIX_LA | P_FLAG), 0u);
    run_for(6000u);
    TEST_ASSERT_EQUAL_UINT(2u, heard(IDEMIP_DHCP6_REBIND));
    router_has(0u, 2u, (embed_u8)(PREFIX_LA | P_FLAG), 0u);
    run_for(1200000u);
    TEST_ASSERT_EQUAL_UINT(2u, heard(IDEMIP_DHCP6_REBIND));
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, heard(IDEMIP_DHCP6_RENEW), "T1 is over, and the client is on hold");
    TEST_ASSERT_EQUAL_UINT8(1u, client()->prefix_count);
    // The flag comes back, and the client asks if its prefix is still right.
    router_has(0u, 1u, (embed_u8)(PREFIX_LA | P_FLAG), LIFE);
    run_for(6000u);
    TEST_ASSERT_EQUAL_UINT(3u, heard(IDEMIP_DHCP6_REBIND));
    // The M flag is no reason to ask for an address while each prefix has the P flag.
    const unsigned solicits = heard(IDEMIP_DHCP6_SOLICIT);
    router_says(IDEMIP_ICMP6_RA_FLAG_M);
    run_for(6000u);
    TEST_ASSERT_EQUAL_UINT(0u, heard(IDEMIP_DHCP6_RENEW));
    TEST_ASSERT_NULL(global(0u));
    // A prefix comes with no P flag. The client asks for an address too, and it keeps its prefix.
    router_has(IDEMIP_ICMP6_RA_FLAG_M, 3u, IDEMIP_ICMP6_ND_PREFIX_FLAG_L, LIFE);
    run_for(6000u);
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_RENEW));
    TEST_ASSERT_EQUAL_UINT(solicits, heard(IDEMIP_DHCP6_SOLICIT));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_server.addr, global(0u), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT8(1u, client()->prefix_count);
#endif
}

#if IDEMIP_ENABLE_DHCP6_PD && IDEMIP_ENABLE_PD_PREFERRED && IDEMIP_ENABLE_ND6_SOURCE_ROUTER
// Whether the prefix of the server is one of @p from.
static embed_bool gave(const embed_u8 *from)
{
    static const Addr6 addr = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0x66u, [15] = 1u};
    embed_u8 *const cache = IDEMIP_NDP_IO(g_host[0].u.near.ndp)->bind_args.nd6;
    Nd6Io *const nd = IDEMIP_ND6_IO(cache);
    nd->tick_args.now_ms = g_now;
    nd->prefix_args = (Nd6PrefixArgs){.router = from, .prefix = addr};
    Nd6.router_prefix_find(cache);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd->status);
    return nd->advertised;
}
#endif

// RFC 9762 sec 8: "When receiving multiple REPLYs carrying the same prefix from distinct link-local addresses, the host
// SHOULD associate that prefix with all of these addresses." An address that is not link-local is none of a router.
void test_a_prefix_belongs_to_each_sender_of_a_reply(void)
{
#if IDEMIP_ENABLE_DHCP6_PD && IDEMIP_ENABLE_PD_PREFERRED && IDEMIP_ENABLE_ND6_SOURCE_ROUTER
    static const Addr6 senders[2] = {{0xFEu, 0x80u, [15] = 0xB1u}, {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 0xB2u}};
    g_config[0].pd_preferred = g_msg;
    host_with(&g_plain, EMBED_FALSE);
    router_has(0u, 1u, (embed_u8)(PREFIX_LA | P_FLAG), LIFE);
    run_for(6000u);
    TEST_ASSERT_TRUE(gave(g_router));
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        TEST_ASSERT_FALSE(gave(senders[i]));
        g_server.from = senders[i];
        router_has(0u, (embed_u8)(i + 2u), (embed_u8)(PREFIX_LA | P_FLAG), LIFE);
        run_for(6000u);
        TEST_ASSERT_EQUAL_UINT((unsigned)i + 1u, heard(IDEMIP_DHCP6_REBIND));
        TEST_ASSERT_EQUAL_INT(i == 0u, gave(senders[i]));
        TEST_ASSERT_TRUE(gave(g_router));
    }
#endif
}

// RFC 6724 sec 5 rule 5.5 has the prefixes of a router. The one of a lease is preferred as long as the lease says.
void test_the_router_of_a_lease_has_its_preferred_lifetime(void)
{
#if IDEMIP_ENABLE_DHCP6_PD && IDEMIP_ENABLE_PD_PREFERRED && IDEMIP_ENABLE_ND6_SOURCE_ROUTER
    g_config[0].pd_preferred = g_msg;
    g_server.preferred_s = LIFE / 2u;
    host_with(&g_plain, EMBED_FALSE);
    router_has(0u, 1u, (embed_u8)(PREFIX_LA | P_FLAG), LIFE);
    Nd6Io *const nd = IDEMIP_ND6_IO(g_host[0].u.near.nd);
    embed_bool seen = EMBED_FALSE;
    unsigned turns = 0u;
    while (turns < 20000u && !seen)
    {
        turns++;
        nd->prefix_args = (Nd6PrefixArgs){0};
        run_for(1u);
        seen = (embed_bool)(nd->prefix_args.prefix_len == 56u);
    }
    TEST_ASSERT_TRUE(seen);
    TEST_ASSERT_EQUAL_UINT32(LIFE / 2u, nd->prefix_args.preferred_s);
#endif
}

// A client with an address asks for a prefix in its next message (RFC 9915 sec 18.2.4).
void test_a_client_with_an_address_takes_a_prefix_later(void)
{
#if IDEMIP_ENABLE_DHCP6_PD && IDEMIP_ENABLE_PD_PREFERRED
    g_config[0].pd_preferred = g_msg;
    bound_host(&g_plain);
    router_has(IDEMIP_ICMP6_RA_FLAG_M, 1u, (embed_u8)(PREFIX_LA | P_FLAG), LIFE);
    run_for(6000u);
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_RENEW));
    TEST_ASSERT_EQUAL_UINT8(1u, client()->prefix_count);
    TEST_ASSERT_NOT_NULL(global(0u));
#endif
}

// The P flag comes while the client has no lease yet. The Solicit then asks for both where another prefix has no P
// flag, and for a prefix alone where each one has it.
//
// RFC 9762 sec 7.1: "it SHOULD NOT include any IA_NA options in Solicit messages [RFC8415]."
void test_a_client_with_no_lease_asks_for_what_the_prefixes_say(void)
{
#if IDEMIP_ENABLE_DHCP6_PD && IDEMIP_ENABLE_PD_PREFERRED
    for (unsigned plain = 0u; plain < 2u; plain++)
    {
        setUp();
        g_config[0].pd_preferred = g_msg;
        g_server.silent = EMBED_TRUE;
        host_with(&g_plain, EMBED_FALSE);
        router_says(IDEMIP_ICMP6_RA_FLAG_M);
        run_for(3000u);
        TEST_ASSERT_NOT_NULL(asked(IDEMIP_DHCP6_OPT_IA_NA));
        router_has(IDEMIP_ICMP6_RA_FLAG_M, 1u, (embed_u8)(PREFIX_LA | P_FLAG), LIFE);
        if (plain != 0u)
        {
            router_has(IDEMIP_ICMP6_RA_FLAG_M, 3u, IDEMIP_ICMP6_ND_PREFIX_FLAG_L, LIFE);
        }
        run_for(1000u);
        // The client has no prefix yet, so a change of the list starts no Rebind.
        router_has(IDEMIP_ICMP6_RA_FLAG_M, 2u, (embed_u8)(PREFIX_LA | P_FLAG), LIFE);
        run_for(1000u);
        g_server.silent = EMBED_FALSE;
        run_for(30000u);
        TEST_ASSERT_EQUAL_UINT8(1u, client()->prefix_count);
        TEST_ASSERT_EQUAL_UINT8(64u, g_server.hint);
        TEST_ASSERT_EQUAL_INT(plain != 0u, asked(IDEMIP_DHCP6_OPT_IA_NA) != EMBED_NULL);
        TEST_ASSERT_EQUAL_INT(plain != 0u, global(0u) != EMBED_NULL);
        TEST_ASSERT_EQUAL_UINT(0u, heard(IDEMIP_DHCP6_RENEW));
        TEST_ASSERT_EQUAL_UINT(0u, heard(IDEMIP_DHCP6_REBIND));
    }
#endif
}

// RFC 9762 sec 7.1 has a client on hold ask for nothing. A router with the M flag is another reason to ask.
void test_a_client_on_hold_asks_for_an_address(void)
{
#if IDEMIP_ENABLE_DHCP6_PD && IDEMIP_ENABLE_PD_PREFERRED
    g_config[0].pd_preferred = g_msg;
    host_with(&g_plain, EMBED_FALSE);
    router_has(0u, 1u, (embed_u8)(PREFIX_LA | P_FLAG), LIFE);
    run_for(6000u);
    router_has(0u, 1u, (embed_u8)(PREFIX_LA | P_FLAG), 0u);
    run_for(60000u);
    router_has(0u, 3u, IDEMIP_ICMP6_ND_PREFIX_FLAG_L, LIFE);
    run_for(60000u);
    TEST_ASSERT_EQUAL_UINT(0u, heard(IDEMIP_DHCP6_RENEW));
    TEST_ASSERT_EQUAL_UINT(0u, heard(IDEMIP_DHCP6_REBIND));
    TEST_ASSERT_EQUAL_UINT8(1u, client()->prefix_count);
    router_says(IDEMIP_ICMP6_RA_FLAG_M);
    run_for(8000u);
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_REBIND));
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_SOLICIT));
    TEST_ASSERT_NOT_NULL(global(0u));
    TEST_ASSERT_EQUAL_UINT8(1u, client()->prefix_count);
#endif
}

// A node that asks for prefixes alone does that at the M flag, and its configuration is a reason to go on.
void test_a_node_for_prefixes_alone_has_no_address(void)
{
#if IDEMIP_ENABLE_DHCP6_PD
    static IdemIpDhcp6Cfg alone;
    alone = g_plain;
    alone.prefix_delegation = EMBED_TRUE;
    alone.prefix_only = EMBED_TRUE;
    g_server.t1_s = 100u;
    host_with(&alone, EMBED_FALSE);
    router_says(IDEMIP_ICMP6_RA_FLAG_M);
    run_for(6000u);
    TEST_ASSERT_EQUAL_UINT8(1u, client()->prefix_count);
    TEST_ASSERT_NULL(asked(IDEMIP_DHCP6_OPT_IA_NA));
    router_says(0u);
    run_for(110000u);
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_RENEW));
    TEST_ASSERT_NULL(global(0u));
#endif
}

// RFC 7844 sec 4.2 has no Confirm for an anonymous client, and a Rebind in its place shows the last link too. So a
// change of the list has a Renew.
//
// RFC 7844 sec 4.4: "DHCPv6 clients SHOULD use the Server Identifier option (code 2) as specified in [RFC3315]."
void test_an_anonymous_client_renews_its_prefix(void)
{
#if IDEMIP_ENABLE_DHCP6_PD && IDEMIP_ENABLE_PD_PREFERRED && IDEMIP_ENABLE_DHCP_ANONYMITY
    static IdemIpDhcp6Cfg hidden;
    hidden = g_plain;
    hidden.anonymous = EMBED_TRUE;
    hidden.pd_iaid = 0u;
    g_server.pd_iaid = 0u;
    g_config[0].pd_preferred = g_msg;
    host_with(&hidden, EMBED_FALSE);
    router_has(0u, 1u, (embed_u8)(PREFIX_LA | P_FLAG), LIFE);
    run_for(6000u);
    TEST_ASSERT_EQUAL_UINT8(1u, client()->prefix_count);
    router_has(0u, 2u, (embed_u8)(PREFIX_LA | P_FLAG), LIFE);
    run_for(6000u);
    TEST_ASSERT_EQUAL_UINT(0u, heard(IDEMIP_DHCP6_REBIND));
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_RENEW));
#endif
}

// --- the messages ------------------------------------------------------------------------

// RFC 9915 sec 18.2.7: "The client MUST stop using all of the leases being released before the client begins the
// Release message exchange process."
//
// RFC 9915 sec 18.2.7: "For an address, this means the address MUST have been removed from the interface."
// RFC 9915 sec 18.2.7: "The client MUST NOT use any of the addresses it is releasing as the source address in the
// Release message or in any subsequently transmitted message."
void test_a_release_takes_the_address_first(void)
{
    bound_host(&g_plain);
    conf()->tick_args = (Ip6ConfigTickArgs){.now_ms = g_now, .rand = draw()};
    Ip6Config.release(g_host[0].u.lease.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, conf()->status);
    TEST_ASSERT_NULL(global(0u));
    TEST_ASSERT_EQUAL_UINT(0u, heard(IDEMIP_DHCP6_RELEASE));
    run_for(60000u);
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_RELEASE));
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_SOLICIT));
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_IDLE, client()->state);
    Ip6Config.request(g_host[0].u.lease.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, conf()->status);
    // A release with no lease yet has no message.
    Ip6Config.release(g_host[0].u.lease.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, conf()->status);
    run_for(10000u);
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_RELEASE));
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_SOLICIT));
    Ip6Config.request(g_host[0].u.lease.conf);
    run_for(6000u);
    TEST_ASSERT_EQUAL_UINT(2u, heard(IDEMIP_DHCP6_SOLICIT));
    TEST_ASSERT_NOT_NULL(global(0u));
}

// A release has a message for a lease that the client can give back, and the first call has it alone.
void test_a_release_with_nothing_to_give_back(void)
{
    embed_u8 *const work = g_host[0].u.lease.conf;
    bound_host(&g_plain);
    conf()->tick_args = (Ip6ConfigTickArgs){.now_ms = g_now, .rand = draw()};
    g_server.silent = EMBED_TRUE;
    Ip6Config.release(work);
    run_for(100u);
    Ip6Config.release(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, conf()->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_RELEASING, client()->state);
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_RELEASE));

    // The link is down.
    setUp();
    bound_host(&g_plain);
    link_goes(EMBED_FALSE);
    run_for(100u);
    Ip6Config.release(g_host[0].u.lease.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_IDLE, client()->state);
    link_goes(EMBED_TRUE);
    run_for(9000u);
    TEST_ASSERT_EQUAL_UINT(0u, heard(IDEMIP_DHCP6_RELEASE));
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_SOLICIT));

    // The server has not heard the Decline yet.
    setUp();
    host_with(&g_plain, EMBED_FALSE);
    g_logged = 0u;
    router_says(IDEMIP_ICMP6_RA_FLAG_M);
    Addr6 taken;
    keep(taken, icmp_of(next_test(0u)) + IDEMIP_ICMP6_OFF_NS_TARGET);
    g_server.silent = EMBED_TRUE;
    answer(taken, IDEMIP_ICMP6_NA_FLAG_O, g_mac[ROUTER]);
    tell(taken, g_all_nodes);
    run_for(200u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_DECLINING, client()->state);
    Ip6Config.release(g_host[0].u.lease.conf);
    run_for(9000u);
    TEST_ASSERT_EQUAL_UINT(0u, heard(IDEMIP_DHCP6_RELEASE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_IDLE, client()->state);
}

// A message that finds no room in the send path goes when there is room, or it ends with the link.
void test_a_message_waits_for_room(void)
{
    host_with(&g_plain, EMBED_FALSE);
    router_says(IDEMIP_ICMP6_RA_FLAG_M);
    run_for(1u);
    g_host[0].room = 0u;
    // The send path holds IDEMIP_OUTPUT_DATAGRAMS of them, and the client has more tries in this time.
    for (unsigned i = 0u; i < 60000u; i++)
    {
        // The wait of a host with a message that is due is 0, so the harness cannot run its tick.
        g_now++;
        TickIo *const ti = IDEMIP_TICK_IO(g_host[0].u.tick);
        ti->open_args = (TickOpenArgs){.now_ms = g_now, .rand = draw()};
        for (Tick.open(g_host[0].u.tick); ti->phase != IDEMIP_TICK_PHASE_DONE;)
        {
            Tick.drain(g_host[0].u.tick);
            Tick.service(g_host[0].u.tick);
            Tick.flush(g_host[0].u.tick);
        }
    }
    TEST_ASSERT_EQUAL_UINT(0u, heard(IDEMIP_DHCP6_SOLICIT));
    g_host[0].room = 1000u;
    g_ticked = g_now;
    run_for(6000u);
    TEST_ASSERT_GREATER_THAN_UINT(IDEMIP_OUTPUT_DATAGRAMS, heard(IDEMIP_DHCP6_SOLICIT));
    TEST_ASSERT_NOT_NULL(global(0u));
}

// Dispatch counts a message that the client discards, and one with no right checksum never comes to the client.
void test_a_message_that_is_not_for_the_client(void)
{
    bound_host(&g_plain);
    const DispatchIo *const di = IDEMIP_DISPATCH_IO(g_host[0].u.dispatch);
    give_reply(0u); // the last Reply, again
    deliver_wire();
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NO_PCB, di->drop);
    give_reply(1u);
    deliver_wire();
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_CKSUM, di->drop);
    TEST_ASSERT_EQUAL_HEX8(0u, news());
    // A zero Checksum. The frame of the harness has it after the sum that makes it 0.
    static embed_u8 frame[FRAME];
    const Packet last = g_log[g_logged - 1u];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = frame, .src = last.bytes, .bytes = last.len);
    idemip_udp_set_cksum(frame + IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN, 0u);
    put_on_wire(ROUTER, frame, last.len);
    deliver_wire();
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_CKSUM, di->drop);
    // The link is down, so the client is on no link.
    link_goes(EMBED_FALSE);
    run_for(1u);
    conf()->dhcp_args =
        (Ip6ConfigDhcpArgs){.msg = g_server.reply, .len = g_server.reply_len, .src = g_router, .now_ms = g_now};
    Ip6Config.dhcp_in(g_host[0].u.lease.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, conf()->status);
}

// --- the entries ------------------------------------------------------------------------

void test_an_entry_with_no_borrow_or_no_bind_does_nothing(void)
{
    void (*const entries[])(embed_u8 *) = {Ip6Config.clear,   Ip6Config.bind, Ip6Config.release, Ip6Config.request,
                                           Ip6Config.dhcp_in, Ip6Config.tick, Ip6Config.wait};
    host_with(&g_plain, EMBED_FALSE);
    embed_u8 *const work = g_host[0].u.lease.conf;
    const Ip6ConfigBindArgs good = conf()->bind_args;
    for (embed_word i = 0u; i < EMBED_SIZEOF(entries) / EMBED_SIZEOF(entries[0]); i++)
    {
        entries[i](EMBED_NULL);
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = IDEMIP_IP6_CONFIG_BORROW);
    for (embed_word i = 1u; i < EMBED_SIZEOF(entries) / EMBED_SIZEOF(entries[0]); i++)
    {
        conf()->bind_args = good;
        conf()->status = IDEMIP_OK;
        entries[i](work);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, conf()->status, "no clear ran");
    }
    Ip6Config.clear(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, conf()->status);
    for (embed_word i = 2u; i < EMBED_SIZEOF(entries) / EMBED_SIZEOF(entries[0]); i++)
    {
        entries[i](work);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, conf()->status, "no bind ran");
    }
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, conf()->until_ms);
    static IdemIpDhcp6Cfg bad;
    bad = g_plain;
    bad.duid = EMBED_NULL;
    for (unsigned i = 0u; i < 4u; i++)
    {
        conf()->bind_args = good;
        conf()->bind_args.ndp = (i == 0u) ? EMBED_NULL : good.ndp;
        conf()->bind_args.dhcp6 = (i == 1u) ? EMBED_NULL : good.dhcp6;
        conf()->bind_args.cfg = (i == 2u) ? EMBED_NULL : ((i == 3u) ? &bad : good.cfg);
        Ip6Config.bind(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, conf()->status);
    }
    // The unit of the addresses has no bind, or it has another interface.
    NdpIo *const ndp = IDEMIP_NDP_IO(good.ndp);
    embed_u8 *const netif = ndp->bind_args.netif;
    conf()->bind_args = good;
    ndp->bind_args.netif = EMBED_NULL;
    Ip6Config.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, conf()->status);
    ndp->bind_args.netif = netif;
    ndp->bind_args.index = 1u;
    Ip6Config.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, conf()->status);
    ndp->bind_args.index = 0u;
    Ip6Config.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, conf()->status);
    Ip6Config.wait(work);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, conf()->until_ms, "the interface is up, and the unit does not know it yet");
    EMBED_CALL(memor.set, MemoriaCfg, .dst = netif, .val = 0, .bytes = IDEMIP_NETIF_BORROW);
    Ip6Config.wait(work);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(IDEMIP_TIMEOUT_FOREVER, conf()->until_ms, "there is no interface");
}

#if IDEMIP_ENABLE_DHCP6_RECONFIGURE
// --- the Reconfigure of a server ---------------------------------------------------

static const IdemIpDhcp6Cfg g_willing = {
    .duid = g_duid, .iaid = 7u, .pd_iaid = 9u, .duid_len = EMBED_SIZEOF(g_duid), .reconfigure = EMBED_TRUE};

// RFC 9915 sec 20.4.2: the server signs the message with the key that its Reply had.
static void reconfigure(embed_u8 asked, embed_u8 replay)
{
    static embed_u64 work[(IDEMIP_MD5_WORK_BYTES + 7u) / 8u];
    embed_u8 *const hash = (embed_u8 *)(void *)work;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_server.reply, .val = 0, .bytes = 4u);
    g_server.reply[0] = (embed_u8)IDEMIP_DHCP6_RECONFIGURE;
    g_server.reply_len = 4u;
    put_octets(IDEMIP_DHCP6_OPT_CLIENTID, g_duid, EMBED_SIZEOF(g_duid));
    put_octets(IDEMIP_DHCP6_OPT_SERVERID, g_server_duid, EMBED_SIZEOF(g_server_duid));
    *put(IDEMIP_DHCP6_OPT_RECONF_MSG, 1u) = asked;
    embed_u8 *const digest = put_auth(IDEMIP_DHCP6_AUTH_TYPE_DIGEST, replay);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = digest, .val = 0, .bytes = IDEMIP_DHCP6_AUTH_VALUE_LEN);
    md5.hmac_begin(hash, g_server_key, EMBED_SIZEOF(g_server_key));
    md5.take(hash, g_server.reply, g_server.reply_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = digest, .src = md5.hmac_finish(hash),
               .bytes = IDEMIP_DHCP6_AUTH_VALUE_LEN);
    give_reply(0u);
}

// The server has a new lifetime and a new server of names, and tells the host to ask. The host has its address the
// whole time.
void test_a_server_tells_the_host_to_ask_again(void)
{
    g_server.key = EMBED_TRUE;
    bound_host(&g_willing);
    g_server.names = EMBED_TRUE;
    reconfigure((embed_u8)IDEMIP_DHCP6_RENEW, 2u);
    run_for(3000u);
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_RENEW));
    TEST_ASSERT_EQUAL_UINT8(1u, client()->dns_count);
    TEST_ASSERT_NOT_NULL(global(0u));
    // The server is silent, so the exchange stays open. A link that goes and comes back has its Confirm.
    g_server.silent = EMBED_TRUE;
    reconfigure((embed_u8)IDEMIP_DHCP6_INFORMATION_REQUEST, 3u);
    run_for(5000u);
    TEST_ASSERT_GREATER_THAN_UINT(0u, heard(IDEMIP_DHCP6_INFORMATION_REQUEST));
    TEST_ASSERT_NOT_NULL_MESSAGE(global(0u), "the lease stays with an exchange for the configuration");
    g_server.silent = EMBED_FALSE;
    link_goes(EMBED_FALSE);
    run_for(1000u);
    link_goes(EMBED_TRUE);
    run_for(12000u);
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_CONFIRM));
    TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_SOLICIT));
    TEST_ASSERT_NOT_NULL(global(0u));
    // A release of the lease takes the place of the exchange too.
    g_server.silent = EMBED_TRUE;
    reconfigure((embed_u8)IDEMIP_DHCP6_INFORMATION_REQUEST, 4u);
    run_for(3000u);
    conf()->tick_args = (Ip6ConfigTickArgs){.now_ms = g_now};
    Ip6Config.release(g_host[0].u.lease.conf);
    run_for(500u);
    TEST_ASSERT_GREATER_THAN_UINT(0u, heard(IDEMIP_DHCP6_RELEASE));
}

// A duplicate takes the link-local address of the host while its interface starts again. The server knows the old one,
// and it sends a Reconfigure there.
//
// RFC 9915 sec 18.2.4: "A client MUST also initiate a Renew/Reply message exchange before time T1 if the client's
// link-local address used in previous interactions with the server is no longer valid and it is willing to receive
// Reconfigure messages."
void test_a_new_link_local_address_has_a_renew(void)
{
    for (unsigned willing = 0u; willing < 2u; willing++)
    {
        setUp();
        g_server.key = EMBED_TRUE;
        bound_host((willing != 0u) ? &g_willing : &g_plain);
        Addr6 old;
        keep(old, link_local(0u));
        set_flags(0u, 0u, (embed_u16)IDEMIP_NETIF_FLAG_UP);
        run_for(1000u);
        g_logged = 0u;
        set_flags(0u, (embed_u16)IDEMIP_NETIF_FLAG_UP, 0u);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(old, icmp_of(next_test(0u)) + IDEMIP_ICMP6_OFF_NS_TARGET, IDEMIP_IP6_ADDR_LEN);
        answer(old, IDEMIP_ICMP6_NA_FLAG_O, g_mac[ROUTER]);
        tell(old, g_all_nodes);
        run_for(20000u);
        TEST_ASSERT_NOT_NULL(link_local(0u));
        TEST_ASSERT_FALSE(idemip_bytes_eq(old, link_local(0u), IDEMIP_IP6_ADDR_LEN));
        TEST_ASSERT_EQUAL_UINT(1u, heard(IDEMIP_DHCP6_CONFIRM));
        TEST_ASSERT_EQUAL_UINT(willing, heard(IDEMIP_DHCP6_RENEW));
        TEST_ASSERT_NOT_NULL(global(0u));
    }
}
#endif
