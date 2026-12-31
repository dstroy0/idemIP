// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sixrd_if.c
 * @brief The row, the default route and the prefix of a 6rd tunnel.
 *
 * The unit keeps the domain and the IPv4 address of the site. All else is in the tables of the node.
 */

#include "src/netif/sixrd_if.h"

#if IDEMIP_RUNS_SIXRD_IF

#include "src/icmp/icmpv6_defines.h"
#include "src/ip/ipv6_defines.h"
#include "src/nd/nd6.h"
#include "src/nd/ra.h"
#include "src/netif/ip6_subnets.h"
#include "src/netif/netif.h"

EMBED_BEGIN_DECLS

// The mark that clear leaves in the context.
#define SIXRD_READY 0x36524449u
// RFC 4191 sec 2.3: a Route Information option with a prefix of no bits, which is the default route.
#define SIXRD_ROUTE_LEN 8u

typedef struct
{
    SixrdIfBindArgs cfg;
    SixrdDomain domain;
    embed_u32 site; // 0 while the tunnel is down
    embed_u32 ready;
} SixrdIfCtx;

IDEMIP_ASSERT_REGION(IDEMIP_SIXRD_IF_OFF_CTX, EMBED_SIZEOF(SixrdIfCtx), IDEMIP_SIXRD_IF_BORROW, "sixrd_if's context");

#define SIXRD_IO(w) IDEMIP_SIXRD_IF_IO(w)
#define SIXRD_CTX(w) ((SixrdIfCtx *)(void *)((w) + IDEMIP_SIXRD_IF_OFF_CTX))

static embed_bool sixrd_bound(embed_u8 *work)
{
    const SixrdIfCtx *const ctx = SIXRD_CTX(work);
    SIXRD_IO(work)->status = IDEMIP_ERR;
    return (embed_bool)(ctx->ready == SIXRD_READY && ctx->cfg.netif != EMBED_NULL);
}

static void sixrd_flags(embed_u8 *work, embed_bool up)
{
    const SixrdIfBindArgs *const cfg = &SIXRD_CTX(work)->cfg;
    const embed_u16 both = (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP);
    IDEMIP_NETIF_IO(cfg->netif)->if_args =
        (NetifIfArgs){.set = up ? both : 0u, .clear = up ? 0u : both, .index = cfg->index};
    Netif.set_flags(cfg->netif);
}

// The default route by the relay, or its end. The router is the relay with the link-local address of RFC 4213 sec 3.7,
// "the interface identifier is the IPv4 address, prepended by zeros." No packet has that address.
//
// RFC 5969 sec 7.1.1: "When 6rd is enabled, a typical CE router will install a default route to the BR, a black hole
// route for the 6rd delegated prefix, and routes for any LAN side assigned and advertised prefixes."
// RFC 5969 sec 8: "sending NUD or any periodic packets between 6rd CE devices beyond isolated troubleshooting of the
// 6rd mechanism is NOT RECOMMENDED."
static void sixrd_route(embed_u8 *work, embed_u32 relay, embed_bool in, embed_u32 now_ms)
{
    embed_u8 *const cache = SIXRD_CTX(work)->cfg.nd6;
    Nd6Io *const nd = IDEMIP_ND6_IO(cache);
    embed_u8 router[IDEMIP_IP6_ADDR_LEN] = {0xFEu, 0x80u};
    embed_u8 option[SIXRD_ROUTE_LEN] = {IDEMIP_ICMP6_ND_OPT_ROUTE_INFO, 1u};
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = router + 12u, .val = relay, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = option + IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_LIFETIME,
               .val = in ? IDEMIP_ND6_LIFETIME_INFINITE : 0u, .width = MMGR_ENDIAN_32);
    nd->tick_args.now_ms = now_ms;
    nd->route_args = (Nd6RouteArgs){.router = router, .option = option, .len = EMBED_SIZEOF(option)};
    Nd6.route_set(cache);
}

// The prefix of the site goes to the links of the router, or it leaves them.
//
// RFC 5969 sec 4: "This 6rd delegated prefix is used in the same manner as a prefix obtained via DHCPv6 prefix
// delegation [RFC3633]."
// RFC 5969 sec 4: "The prefix lifetimes advertised in Router Advertisements or used by DHCP on the CE LAN side MUST be
// equal to or shorter than the IPv4 address lease time. If the IPv4 lease time is not known, the lifetime of the 6rd
// delegated prefix SHOULD follow the defaults specified in [RFC4861]."
static void sixrd_give(embed_u8 *work, embed_u8 count, embed_u32 lease_s, embed_u32 now_ms)
{
#if IDEMIP_RUNS_IP6_SUBNETS
    const SixrdIfBindArgs *const cfg = &SIXRD_CTX(work)->cfg;
    if (cfg->subnets == EMBED_NULL)
    {
        return;
    }
    Dhcp6Prefix own;
    mmgr_buf_zero(&own, EMBED_SIZEOF(own));
    own.len = SIXRD_IO(work)->prefix_len;
    own.valid_s = (lease_s != 0u) ? lease_s : IDEMIP_RA_VALID_DEFAULT_S;
    own.preferred_s = (lease_s != 0u) ? lease_s : IDEMIP_RA_PREFERRED_DEFAULT_S;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = own.prefix, .src = SIXRD_IO(work)->prefix, .bytes = IDEMIP_IP6_ADDR_LEN);
    IDEMIP_IP6_SUBNETS_IO(cfg->subnets)->learn_args = (Ip6SubnetsLearnArgs){
        .prefixes = &own, .now_ms = now_ms, .count = count, .netif = cfg->index, .renewed = EMBED_TRUE};
    Ip6Subnets.learn(cfg->subnets);
#else
    (void)work;
    (void)count;
    (void)lease_s;
    (void)now_ms;
#endif
}

static void sixrd_end(embed_u8 *work, embed_u32 now_ms)
{
    SixrdIfCtx *const ctx = SIXRD_CTX(work);
    SixrdIfIo *const io = SIXRD_IO(work);
    if (ctx->site == 0u)
    {
        return;
    }
    sixrd_give(work, 0u, 0u, now_ms);
    sixrd_route(work, ctx->domain.relay, EMBED_FALSE, now_ms);
    sixrd_flags(work, EMBED_FALSE);
    ctx->site = 0u;
    io->site = 0u;
    io->prefix_len = 0u;
}

void idemip_sixrd_if_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = IDEMIP_SIXRD_IF_BORROW);
    SIXRD_CTX(work)->ready = SIXRD_READY;
    SIXRD_IO(work)->index = IDEMIP_SIXRD_IF_NONE;
    SIXRD_IO(work)->status = IDEMIP_OK;
}

// RFC 4213 sec 3.2: "the encapsulator MUST NOT treat the tunnel as an interface with an MTU of 64 kilobytes, but
// instead either use the fixed static MTU or OPTIONAL dynamic MTU determination based on the IPv4 path MTU to the
// tunnel endpoint."
// RFC 4213 sec 3.2.1: "By default, the MTU MUST be between 1280 and 1480 bytes (inclusive), but it SHOULD be 1280
// bytes."
// RFC 5969 sec 9.1: "Absent more specific information, the 6rd Tunnel MTU SHOULD default to 1280 bytes."
// RFC 4213 sec 3.2: "However, such a scheme would be inefficient or non-interoperable for three reasons and therefore
// MUST NOT be used"
// RFC 4213 sec 3.2.1: "If the default is not 1280 bytes, the implementation MUST have a configuration knob that can be
// used to change the MTU value."
// RFC 8504 sec 10.1.1: "If an IPv6 node implements dual stack and tunneling, then [RFC4213] MUST be supported."
void idemip_sixrd_if_bind(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    static const embed_u8 no_mac[IDEMIP_MAC_LEN] = {0u};
    SixrdIfIo *const io = SIXRD_IO(work);
    SixrdIfCtx *const ctx = SIXRD_CTX(work);
    const SixrdIfBindArgs *const args = &io->bind_args;
    io->status = IDEMIP_ERR;
    if (ctx->ready != SIXRD_READY || args->netif == EMBED_NULL || args->nd6 == EMBED_NULL ||
        args->link >= IDEMIP_NETIF_COUNT || args->link == args->index)
    {
        return;
    }
    // The table does not read the address of the link borrow, and a tunnel has none.
    NetifIo *const nf = IDEMIP_NETIF_IO(args->netif);
    nf->bind_args = (NetifBindArgs){.phy = work, .hwaddr = no_mac, .mtu = IDEMIP_SIXRD_MTU, .index = args->index};
    Netif.bind(args->netif);
    if (nf->status != IDEMIP_OK)
    {
        return;
    }
    nf->if_args = (NetifIfArgs){.set = IDEMIP_NETIF_FLAG_TUNNEL, .index = args->index};
    Netif.set_flags(args->netif);
#if IDEMIP_RUNS_IP6_SUBNETS
    if (args->subnets != EMBED_NULL)
    {
        Ip6SubnetsIo *const subs = IDEMIP_IP6_SUBNETS_IO(args->subnets);
        subs->if_args = (Ip6SubnetsIfArgs){.nd6 = args->nd6, .index = args->index, .uplink = EMBED_TRUE};
        Ip6Subnets.if_bind(args->subnets);
        if (subs->status != IDEMIP_OK)
        {
            return;
        }
    }
#endif
    ctx->cfg = *args;
    io->index = args->index;
    io->link = args->link;
    io->limited = args->limited;
    io->status = IDEMIP_OK;
}

// RFC 5969 sec 7.1.1: "By default, receipt of a valid 6rd DHCP option by a 6rd-capable CE results in configuration of
// the 6rd virtual interface and associated delegated prefix for use on the CE's LAN side."
// RFC 7084 sec 4.4.1: "The IPv6 CE router MAY use other mechanisms to configure 6rd parameters."
// RFC 4213 sec 3.5: "Therefore, it SHOULD be possible to administratively specify the source address of a tunnel."
// RFC 7084 sec 4.4.1: "If 6rd is supported, it MUST be implemented according to [RFC5969]."
// RFC 7084 sec 4.4.1: "The CE router SHOULD support 6rd functionality."
void idemip_sixrd_if_up(embed_u8 *work)
{
    if (!work || !sixrd_bound(work))
    {
        return;
    }
    SixrdIfIo *const io = SIXRD_IO(work);
    SixrdIfCtx *const ctx = SIXRD_CTX(work);
    const SixrdIfUpArgs *const args = &io->up_args;
    if (!sixrd_map.valid(&args->domain) || args->site == 0u)
    {
        sixrd_end(work, args->now_ms);
        return;
    }
    if (ctx->site != 0u && ctx->domain.relay != args->domain.relay)
    {
        sixrd_route(work, ctx->domain.relay, EMBED_FALSE, args->now_ms);
    }
    ctx->domain = args->domain;
    ctx->site = args->site;
    io->site = args->site;
    io->prefix_len = sixrd_map.delegated(&ctx->domain, ctx->site, io->prefix);
    sixrd_route(work, ctx->domain.relay, EMBED_TRUE, args->now_ms);
    sixrd_flags(work, EMBED_TRUE);
    sixrd_give(work, 1u, args->lease_s, args->now_ms);
    io->status = IDEMIP_OK;
}

void idemip_sixrd_if_down(embed_u8 *work)
{
    if (!work || !sixrd_bound(work))
    {
        return;
    }
    sixrd_end(work, SIXRD_IO(work)->down_args.now_ms);
    SIXRD_IO(work)->status = IDEMIP_OK;
}

// RFC 7084 sec 4.4.1: "6rd in "hub and spoke" requires all IPv6 traffic to go to the 6rd Border Relay."
void idemip_sixrd_if_peer(embed_u8 *work)
{
    if (!work || !sixrd_bound(work))
    {
        return;
    }
    SixrdIfIo *const io = SIXRD_IO(work);
    const SixrdIfCtx *const ctx = SIXRD_CTX(work);
    if (ctx->site == 0u || io->peer_args.dst == EMBED_NULL)
    {
        return;
    }
    io->endpoint = sixrd_map.endpoint(&ctx->domain, ctx->site, io->peer_args.dst, ctx->cfg.hub);
    io->status = IDEMIP_OK;
}

// RFC 4213 sec 3.6: "The decapsulator MUST verify that the tunnel source address is correct before further processing
// packets, to mitigate the problems with address spoofing"
// RFC 5969 sec 9.2: "If the two source addresses do not match, the packet MUST be dropped and a counter incremented to
// indicate that a potential spoofing attack may be underway."
void idemip_sixrd_if_take(embed_u8 *work)
{
    if (!work || !sixrd_bound(work))
    {
        return;
    }
    SixrdIfIo *const io = SIXRD_IO(work);
    const SixrdIfCtx *const ctx = SIXRD_CTX(work);
    const SixrdIfTakeArgs *const args = &io->take_args;
    if (ctx->site == 0u || args->to != ctx->site || args->packet == EMBED_NULL || args->len < IDEMIP_IPV6_HDR_LEN)
    {
        return;
    }
    io->verdict = sixrd_map.accepts(&ctx->domain, ctx->site, args->from, args->packet);
    io->spoofed += (io->verdict == IDEMIP_SIXRD_SPOOFED) ? 1u : 0u;
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS

#endif // IDEMIP_RUNS_SIXRD_IF
