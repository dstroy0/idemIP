// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip4_config.c
 * @brief The IPv4 addresses of one interface: static, from DHCP, and link-local.
 *
 * A row has one address from its test to its end, and it has the RFC 5227 machine of that address. Row 0 is the first
 * address of the interface: a static one, or the lease. Row 1 is the link-local one. The others are of assign.
 */

#include "src/netif/ip4_config.h"

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_IP4_CONFIG

#include "src/autoip/autoip.h"
#include "src/core/output.h"
#include "src/dhcp/dhcp4.h"
#include "src/igmp/igmp.h"
#include "src/ip/ip4_route.h"
#include "src/ip/ipv4_defines.h"
#include "src/ms.h"
#include "src/netif/netif.h"
#include "src/tcp/tcp_out.h"
#include "src/tcp/tcp_pcb.h"
#include "src/udp/udp.h"
#include "src/udp/udp_defines.h"

EMBED_BEGIN_DECLS

// The mark that clear leaves in the context.
#define CONF_READY 0x49344346u
#define CONF_ROWS ((embed_u8)IDEMIP_IP4_CONFIG_ROWS)
#define CONF_FIRST 0u // the row of the first address
#define CONF_LOCAL 1u // the row of the link-local address
#define CONF_MORE 2u  // the first row of the others
#define CONF_NONE 0xFFu
#define CONF_EACH_HOST 0xFFFFFFFFu // RFC 919 sec 7
// An advertisement with each address of the interface.
#define CONF_ADVERT_BYTES (IDEMIP_IRDP_HDR_LEN + (IDEMIP_IP4_ADDRESSES * IDEMIP_IRDP_ENTRY_BYTES))

// What a row is.
EMBED_ENUM_BYTE(ConfState,
                CONF_FREE = 0, // no address
                CONF_HELD,     // the address waits for its test: for the link, or for the limit of RFC 5227 sec 2.1.1
                CONF_TESTING,  // the address is in its test
                CONF_USED,     // the address is one of this interface
                CONF_FAILED,   // another host has the address, or the interface cannot have it
);

// The ARP packet that a row owes.
EMBED_ENUM_BYTE(ConfOwed, CONF_OWES_NONE = 0, CONF_OWES_PROBE, CONF_OWES_ANNOUNCE, );

// at_ms is the time of the next try of a row that is CONF_HELD.
typedef struct
{
    embed_u32 addr;
    embed_u32 netmask;
    embed_u32 gw;
    embed_u32 at_ms;
    ConfState state;
    ConfOwed owed;
    IdemIpAcdDefense defense;
    embed_u8 pad;
} ConfRow;

#if IDEMIP_ENABLE_IRDP_HOST
// The host side of RFC 1256.
typedef struct
{
    IrdpHostAddress own[IDEMIP_IP4_ADDRESSES]; // the addresses that a router can be a neighbor of
    IrdpHostCfg cfg;                           // what the default router list reads: the member above
    embed_u32 dst;                             // the destination of the solicitation that waits, or 0
    embed_u8 msg[IDEMIP_IRDP_HDR_LEN];
} ConfIrdpHost;
#endif

#if IDEMIP_ENABLE_IRDP_ROUTER
// The router side of RFC 1256.
typedef struct
{
    IrdpRouterAddress own[IDEMIP_IP4_ADDRESSES];  // the addresses that the router advertises
    IrdpRouterAddress gone[IDEMIP_IP4_ADDRESSES]; // those of the withdrawal that waits
    IrdpRouterCfg cfg;                            // what the router reads: the values of the caller, and own
    embed_u32 dst;                                // the destination of the advertisement that waits
    embed_u8 msg[CONF_ADVERT_BYTES];
    embed_u8 len;        // the octets of it, or 0
    embed_u8 gone_count; // the addresses in gone
    embed_bool on;       // advertise ran, and no cease
    embed_bool grouped;  // the interface is in the group of the routers
} ConfIrdpRouter;
#endif

#if IDEMIP_ENABLE_UDP
// The lease of DHCPv4, and its message that waits.
typedef struct
{
    embed_bool off;       // release ran, and no request
    embed_bool informs;   // inform ran, and no release
    embed_bool informed;  // the DHCPINFORM of the first address went out
    embed_u8 route_count; // the routes of the lease
    embed_bool routed;    // they are in the routing table
    embed_u16 msg_len;    // the octets of the DHCP message that waits, or 0
    embed_u32 msg_dst;    // its destination
    embed_u32 msg_src;    // its source, or 0
    embed_u32 remembered; // the lease before the interface went down (RFC 2131 sec 4.4.2)
#if IDEMIP_RUNS_RESOLVER
    embed_u32 dns[IDEMIP_DHCP4_DNS_MAX]; // the name servers of the lease
    embed_u8 dns_count;
#endif
#if IDEMIP_RUNS_SIXRD_IF
    SixrdDomain sixrd;  // the 6rd domain of the lease
    embed_u32 sixrd_s;  // the seconds of the lease, or 0 for the answer to an inform
    embed_u32 sixrd_ms; // the time of its DHCPACK
    embed_bool sixrd_given;
#endif
} ConfLease;
#endif

typedef struct
{
    Ip4ConfigBindArgs cfg;
    embed_u32 ready;
    embed_u32 now_ms;   // the clock of the call that runs
    embed_u32 pool[2];  // the state of the random words
    embed_u32 since_ms; // the time from which the interface has no first address
    embed_u32 keep_ms;  // the end of the link-local address, where the interface has a first one
    embed_bool up;      // the interface can send
    embed_bool keeping;
    embed_bool fixed; // row 0 is of assign
#if IDEMIP_ENABLE_IRDP_HOST
    ConfIrdpHost host;
#endif
#if IDEMIP_ENABLE_IRDP_ROUTER
    ConfIrdpRouter router;
#endif
#if IDEMIP_ENABLE_UDP
    ConfLease lease;
#endif
} ConfCtx;

IDEMIP_ASSERT_REGION(IDEMIP_IP4_CONFIG_OFF_CTX, EMBED_SIZEOF(ConfCtx), IDEMIP_IP4_CONFIG_OFF_ROWS,
                     "ip4_config's context");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(ConfRow) + IDEMIP_ACD_BORROW <= IDEMIP_IP4_CONFIG_ROW_BYTES,
                    "a row of ip4_config must have room for its address and its RFC 5227 machine");
#if IDEMIP_ENABLE_UDP
EMBED_STATIC_ASSERT(IDEMIP_IP4_CONFIG_MSG_BYTES >= IDEMIP_UDP_HDR_LEN + IDEMIP_DHCP4_MSG_SEND_MAX,
                    "IDEMIP_IP4_CONFIG_MSG_BYTES must hold the longest message of dhcp4 and its UDP header");
EMBED_STATIC_ASSERT(IDEMIP_IP4_CONFIG_ROUTES_BYTES >= IDEMIP_DHCP4_ROUTE_MAX * EMBED_SIZEOF(Dhcp4Route),
                    "IDEMIP_IP4_CONFIG_ROUTES_BYTES must hold the routes of a lease");
#endif
#if IDEMIP_ENABLE_IRDP_ROUTER
EMBED_STATIC_ASSERT(CONF_ADVERT_BYTES <= 0xFFu, "the length of an advertisement must fit one octet");
#endif
EMBED_STATIC_ASSERT(IDEMIP_IP4_CONFIG_OFF_END <= IDEMIP_IP4_CONFIG_BORROW,
                    "IDEMIP_IP4_CONFIG_BORROW is short of the map - raise IDEMIP_IP4_CONFIG_CTX_BYTES");

#define CONF_IO(w) IDEMIP_IP4_CONFIG_IO(w)
#define CONF_CTX(w) ((ConfCtx *)(void *)((w) + IDEMIP_IP4_CONFIG_OFF_CTX))
// The machine is first in a row, so it is on the alignment of the borrow.
#define CONF_ACD_AT(w, i) ((w) + IDEMIP_IP4_CONFIG_OFF_ROWS + ((embed_word)(i) * IDEMIP_IP4_CONFIG_ROW_BYTES))
#define CONF_ROW_AT(w, i) ((ConfRow *)(void *)(CONF_ACD_AT(w, i) + IDEMIP_ACD_BORROW))
#define CONF_STATE_BYTES ((embed_word)IDEMIP_IP4_CONFIG_OFF_END - (embed_word)IDEMIP_IP4_CONFIG_OFF_CTX)

// --- the call ------------------------------------------------------------------

// The next random word. Each call gives one word, and a call can need more than one, so the pool makes them from it.
static embed_u32 conf_random(embed_u8 *work)
{
    embed_u32 *const pool = CONF_CTX(work)->pool;
    pool[0] += 0x9E3779B9u;
    embed_u32 word = pool[0] ^ pool[1];
    word = (word ^ (word >> 16)) * 0x85EBCA6Bu;
    word = (word ^ (word >> 13)) * 0xC2B2AE35u;
    word ^= word >> 16;
    pool[1] = ((pool[1] << 7) | (pool[1] >> 25)) ^ word;
    return word;
}

static embed_bool conf_begin(embed_u8 *work, embed_u32 now_ms, embed_u32 rand)
{
    ConfCtx *const ctx = CONF_CTX(work);
    CONF_IO(work)->status = IDEMIP_ERR;
    if (ctx->ready != CONF_READY || ctx->cfg.netif == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    ctx->now_ms = now_ms;
    ctx->pool[1] ^= rand;
    return EMBED_TRUE;
}

// RFC 3927 sec 6.1: "Vendors producing IPv4 implementations supporting IPv4 Link-Local address configuration SHOULD
// expose address change events to applications."
static void conf_tell(embed_u8 *work, embed_u8 event)
{
    CONF_IO(work)->events |= event;
}

// The clock wraps, so the sign of the difference has the order.
static embed_bool conf_due(const ConfCtx *ctx, embed_u32 at_ms)
{
    return (embed_bool)((embed_i32)(ctx->now_ms - at_ms) >= 0);
}

static const NetifIo *conf_interface(embed_u8 *work)
{
    embed_u8 *const netif = CONF_CTX(work)->cfg.netif;
    IDEMIP_NETIF_IO(netif)->if_args.index = CONF_CTX(work)->cfg.index;
    Netif.get(netif);
    return IDEMIP_NETIF_IO(netif);
}

static embed_bool conf_link(embed_u8 *work)
{
    const embed_u16 both = (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP);
    const NetifIo *const nf = conf_interface(work);
    return (embed_bool)(nf->status == IDEMIP_OK && (nf->flags & both) == both);
}

// --- the interface table -------------------------------------------------------

// A build with one address for an interface has the link-local one in the first place.
static embed_bool conf_is_first(embed_u8 row)
{
    return (embed_bool)(row == CONF_FIRST || IDEMIP_IP4_ADDRESSES == 1u);
}

static embed_bool conf_put(embed_u8 *work, embed_u8 index)
{
    const ConfCtx *const ctx = CONF_CTX(work);
    const ConfRow *const row = CONF_ROW_AT(work, index);
    NetifIo *const nf = IDEMIP_NETIF_IO(ctx->cfg.netif);
    nf->addr4_args =
        (NetifAddr4Args){.addr = row->addr, .netmask = row->netmask, .gw = row->gw, .index = ctx->cfg.index};
    if (conf_is_first(index))
    {
        Netif.set_addr4(ctx->cfg.netif);
    }
    else
    {
        Netif.add_addr4(ctx->cfg.netif);
    }
    return (embed_bool)(nf->status == IDEMIP_OK);
}

static void conf_take(embed_u8 *work, embed_u8 index)
{
    const ConfCtx *const ctx = CONF_CTX(work);
    NetifIo *const nf = IDEMIP_NETIF_IO(ctx->cfg.netif);
    nf->addr4_args = (NetifAddr4Args){.addr = CONF_ROW_AT(work, index)->addr, .index = ctx->cfg.index};
    if (conf_is_first(index))
    {
        nf->addr4_args.addr = 0u;
        Netif.set_addr4(ctx->cfg.netif);
    }
    else
    {
        Netif.remove_addr4(ctx->cfg.netif);
    }
}

#if IDEMIP_ENABLE_UDP

static Dhcp4Route *conf_routes(embed_u8 *work)
{
    return (Dhcp4Route *)(void *)(work + IDEMIP_IP4_CONFIG_OFF_ROUTES);
}

// The servers of a lease (RFC 2132 sec 3.8) go to the resolver when its address comes into use. They leave with it.
static void conf_servers(embed_u8 *work, embed_bool in)
{
#if IDEMIP_RUNS_RESOLVER
    const ConfCtx *const ctx = CONF_CTX(work);
    embed_u8 addrs[IDEMIP_DHCP4_DNS_MAX * IDEMIP_DNS_A_RDLEN];
    if (ctx->cfg.resolver == EMBED_NULL)
    {
        return;
    }
    const embed_u8 count = in ? ctx->lease.dns_count : 0u;
    for (embed_u8 i = 0u; i < count; i++)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = addrs + ((embed_word)i * IDEMIP_DNS_A_RDLEN),
                   .val = ctx->lease.dns[i], .width = MMGR_ENDIAN_32);
    }
    IDEMIP_RESOLVER_IO(ctx->cfg.resolver)->learn_args =
        (ResolverLearnArgs){.addrs = addrs, .count = count, .netif = ctx->cfg.index, .source = IDEMIP_RESOLVER_DHCP};
    Resolver.learn(ctx->cfg.resolver);
#else
    (void)work;
    (void)in;
#endif
}

// The 6rd tunnel is up while the address of the lease is in use, and its prefix has no more time than the lease. A
// DHCPACK with no option 212 ends it.
//
// RFC 5969 sec 7.1.1: "The presence of the OPTION_6RD DHCP option is an indication of the availability of the 6rd
// service."
// RFC 5969 sec 7.1: "A CE that allows IPv4 configuration by DHCP SHOULD implement this option."
// RFC 7084 sec 4.4.1: "The IPv6 CE router MUST support 6rd configuration via the 6rd DHCPv4 Option 212."
// RFC 7084 sec 4.4.1: "If the CE router has obtained an IPv4 network address through some other means such as PPP, it
// SHOULD use the DHCPINFORM request message [RFC2131] to request the 6rd DHCPv4 Option."
static void conf_tunnel(embed_u8 *work, embed_bool in)
{
#if IDEMIP_RUNS_SIXRD_IF
    const ConfCtx *const ctx = CONF_CTX(work);
    embed_u8 *const unit = ctx->cfg.sixrd;
    if (unit == EMBED_NULL)
    {
        return;
    }
    SixrdIfIo *const io = IDEMIP_SIXRD_IF_IO(unit);
    const embed_u32 lease_s = ctx->lease.sixrd_s;
    const embed_u32 spent_s = (ctx->now_ms - ctx->lease.sixrd_ms) / 1000u;
    // Neither the value that has no end nor the one that is not known runs down.
    const embed_bool runs = (embed_bool)(lease_s != 0u && lease_s != 0xFFFFFFFFu);
    // A node that slept past the end of the lease has no second of it left. The client takes the address back then.
    if (in && ctx->lease.sixrd_given && (!runs || lease_s > spent_s))
    {
        io->up_args = (SixrdIfUpArgs){.domain = ctx->lease.sixrd,
                                      .site = CONF_ROW_AT(work, CONF_FIRST)->addr,
                                      .lease_s = runs ? lease_s - spent_s : lease_s,
                                      .now_ms = ctx->now_ms};
        SixrdIf.up(unit);
        return;
    }
    io->down_args.now_ms = ctx->now_ms;
    SixrdIf.down(unit);
#else
    (void)work;
    (void)in;
#endif
}

// RFC 3442: the routes of option 121 go into the routing table with the address of the lease, and leave it with that
// address. The default route is the gateway of the interface already.
static void conf_route(embed_u8 *work, embed_bool in)
{
    ConfCtx *const ctx = CONF_CTX(work);
    if (ctx->cfg.ip4_route == EMBED_NULL || ctx->lease.routed == in)
    {
        return;
    }
    Ip4RouteIo *const table = IDEMIP_IP4_ROUTE_IO(ctx->cfg.ip4_route);
    for (embed_u8 i = 0u; i < ctx->lease.route_count; i++)
    {
        const Dhcp4Route *const one = &conf_routes(work)[i];
        if (one->netmask == 0u)
        {
            continue;
        }
        table->now_ms = ctx->now_ms;
        if (in)
        {
            const embed_u8 through = (one->router != 0u) ? (embed_u8)IDEMIP_IP4_ROUTE_F_GATEWAY : 0u;
            // Explicit cast narrows the flags, which are of one octet.
            table->add_args = (Ip4RouteAddArgs){.dst = one->dest,
                                                .netmask = one->netmask,
                                                .gw = one->router,
                                                .netif = ctx->cfg.index,
                                                .flags = (embed_u8)(through | IDEMIP_IP4_ROUTE_F_STATIC)};
            Ip4Route.add(ctx->cfg.ip4_route);
        }
        else
        {
            table->remove_args = (Ip4RouteRemoveArgs){.dst = one->dest, .netmask = one->netmask, .gw = one->router};
            Ip4Route.remove(ctx->cfg.ip4_route);
        }
    }
    ctx->lease.routed = in;
}

#endif // IDEMIP_ENABLE_UDP

// --- the routers of the link ----------------------------------------------------------

#if IDEMIP_ENABLE_IRDP_HOST

static IrdpHostIo *conf_routers(embed_u8 *work)
{
    IrdpHostIo *const list = IDEMIP_IRDP_HOST_IO(CONF_CTX(work)->cfg.irdp_host);
    list->time_args = (IrdpHostTimeArgs){.now_ms = CONF_CTX(work)->now_ms, .rand = conf_random(work)};
    return list;
}

// RFC 1256 sec 5.3 has the best router first, and the rank of a router is the metric of its default route.
static embed_bool conf_defaults(embed_u8 *work)
{
    const ConfCtx *const ctx = CONF_CTX(work);
    const IrdpHostIo *const list = conf_routers(work);
    Ip4RouteIo *const table = IDEMIP_IP4_ROUTE_IO(ctx->cfg.ip4_route);
    embed_bool moved = EMBED_FALSE;
    // A row says one time that a router went, and one time that one came.
    for (embed_u16 turn = 0u; turn < 2u * IDEMIP_IRDP_HOST_ROUTERS; turn++)
    {
        IrdpHost.change(ctx->cfg.irdp_host);
        if (list->status != IDEMIP_OK)
        {
            break;
        }
        moved = EMBED_TRUE;
        table->now_ms = ctx->now_ms;
        if (list->gone)
        {
            table->remove_args = (Ip4RouteRemoveArgs){.gw = list->router};
            Ip4Route.remove(ctx->cfg.ip4_route);
        }
        else
        {
            table->add_args = (Ip4RouteAddArgs){
                .gw = list->router, .metric = list->rank, .netif = ctx->cfg.index, .flags = IDEMIP_IP4_ROUTE_F_GATEWAY};
            Ip4Route.add(ctx->cfg.ip4_route);
        }
    }
    return moved;
}

// RFC 1256 sec 5.3 has a router in the list only where it is a neighbor of an address of the interface. The host asks
// for the routers when it has its first address.
static void conf_rank(embed_u8 *work)
{
    ConfCtx *const ctx = CONF_CTX(work);
    embed_u8 *const unit = ctx->cfg.irdp_host;
    if (unit == EMBED_NULL)
    {
        return;
    }
    const embed_bool first = (embed_bool)(ctx->host.cfg.count == 0u);
    ctx->host.cfg.count = 0u;
    for (embed_u8 i = 0u; i < CONF_ROWS; i++)
    {
        const ConfRow *const row = CONF_ROW_AT(work, i);
        if (i != CONF_LOCAL && row->state == CONF_USED)
        {
            ctx->host.own[ctx->host.cfg.count] = (IrdpHostAddress){.addr = row->addr, .netmask = row->netmask};
            ctx->host.cfg.count++;
        }
    }
    (void)conf_routers(work);
    if (ctx->host.cfg.count == 0u)
    {
        ctx->host.dst = 0u;
        IrdpHost.stop(unit);
    }
    else if (first)
    {
        IrdpHost.start(unit);
    }
    IrdpHost.renumber(unit);
    (void)conf_defaults(work);
}

#endif // IDEMIP_ENABLE_IRDP_HOST

#if IDEMIP_ENABLE_IRDP_ROUTER

static IrdpRouterIo *conf_router(embed_u8 *work)
{
    IrdpRouterIo *const router = IDEMIP_IRDP_ROUTER_IO(CONF_CTX(work)->cfg.irdp_router);
    router->time_args = (IrdpRouterTimeArgs){.now_ms = CONF_CTX(work)->now_ms, .rand = conf_random(work)};
    return router;
}

// The address of a row, with the preference level and the Advertise flag that the caller gave it (RFC 1256 sec 4.1).
static IrdpRouterAddress conf_advertised(const ConfCtx *ctx, const ConfRow *row)
{
    IrdpRouterAddress one = {.addr = row->addr, .netmask = row->netmask};
    const IrdpRouterCfg *const wish = ctx->cfg.irdp_cfg;
    const embed_u8 count = (wish != EMBED_NULL) ? wish->count : 0u;
    for (embed_u8 i = 0u; i < count; i++)
    {
        if (wish->addresses[i].addr == row->addr)
        {
            one.preference = wish->addresses[i].preference;
            one.hidden = wish->addresses[i].hidden;
        }
    }
    return one;
}

// The router advertises each address in use. With no address, its tick ends a final message that has no way out, and
// it notes that the next address is the first one.
static void conf_enumerate(embed_u8 *work)
{
    ConfCtx *const ctx = CONF_CTX(work);
    embed_u8 *const unit = ctx->cfg.irdp_router;
    if (unit == EMBED_NULL)
    {
        return;
    }
    ctx->router.cfg.count = 0u;
    for (embed_u8 i = 0u; i < CONF_ROWS; i++)
    {
        const ConfRow *const row = CONF_ROW_AT(work, i);
        if (i != CONF_LOCAL && row->state == CONF_USED)
        {
            ctx->router.own[ctx->router.cfg.count] = conf_advertised(ctx, row);
            ctx->router.cfg.count++;
        }
    }
    (void)conf_router(work);
    if (ctx->router.cfg.count == 0u)
    {
        IrdpRouter.tick(unit);
    }
    else if (ctx->router.on)
    {
        // A router that advertises already refuses the start, and nothing changes.
        IrdpRouter.start(unit);
    }
}

// The message that is due goes to its place here, whole. False where none is.
static embed_bool conf_write(embed_u8 *work)
{
    ConfCtx *const ctx = CONF_CTX(work);
    IrdpRouterIo *const router = conf_router(work);
    IrdpRouter.tick(ctx->cfg.irdp_router);
    if (router->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    router->build_args = (IrdpRouterBuildArgs){.out = ctx->router.msg, .cap = EMBED_SIZEOF(ctx->router.msg)};
    IrdpRouter.build(ctx->cfg.irdp_router);
    // Explicit cast narrows the length, which CONF_ADVERT_BYTES bounds.
    ctx->router.len = (embed_u8)router->len;
    ctx->router.dst = router->dst;
    return EMBED_TRUE;
}

// RFC 1256 sec 3 has a Time-to-Live of 1. A message that finds no room in the send path waits here.
static embed_bool conf_post(embed_u8 *work)
{
    ConfCtx *const ctx = CONF_CTX(work);
    OutputIo *const out = IDEMIP_OUTPUT_IO(ctx->cfg.output);
    if (ctx->router.len == 0u)
    {
        return EMBED_FALSE;
    }
    out->now_ms = ctx->now_ms;
    out->send4_args = (OutputSend4Args){.payload = ctx->router.msg,
                                        .dst = ctx->router.dst,
                                        .payload_len = ctx->router.len,
                                        .proto = IDEMIP_IP4_PROTO_ICMP,
                                        .ttl = 1u,
                                        .netif = ctx->cfg.index};
    Output.send4(ctx->cfg.output);
    if (out->status == IDEMIP_BUSY)
    {
        return EMBED_FALSE;
    }
    ctx->router.len = 0u;
    ctx->router.gone_count = 0u;
    return EMBED_TRUE;
}

// RFC 1256 sec 4.3 has a message with a Lifetime of zero for an address that goes. It goes out before the address
// leaves, so the last one has its message too. It takes the place of a message that waits, which has that address. A
// router that ceases has the address in its final message.
static void conf_withdraw(embed_u8 *work, embed_u8 index)
{
    ConfCtx *const ctx = CONF_CTX(work);
    const ConfRow *const row = CONF_ROW_AT(work, index);
    if (ctx->cfg.irdp_router == EMBED_NULL || !ctx->up || index == CONF_LOCAL || row->state != CONF_USED)
    {
        return;
    }
    const IrdpRouterAddress one = conf_advertised(ctx, row);
    IrdpRouterIo *const router = conf_router(work);
    if (router->state == IDEMIP_IRDP_IDLE || one.hidden)
    {
        return;
    }
    // A new address needs its test, and the send path has room by then. So the list has a place for each one,
    // and the full list is not measured.
    if (ctx->router.gone_count < IDEMIP_IP4_ADDRESSES) // GCOVR_EXCL_BR_LINE
    {
        ctx->router.gone[ctx->router.gone_count] = one;
        ctx->router.gone_count++;
    }
    router->withdraw_args = (IrdpRouterWithdrawArgs){.addresses = ctx->router.gone, .count = ctx->router.gone_count};
    IrdpRouter.withdraw(ctx->cfg.irdp_router);
    (void)conf_write(work);
    (void)conf_post(work);
}

// One step of the router: a message that is due, or one that waits for room.
static embed_bool conf_advertise(embed_u8 *work)
{
    const ConfCtx *const ctx = CONF_CTX(work);
    if (ctx->cfg.irdp_router == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    const embed_bool written = (embed_bool)(ctx->router.len == 0u && conf_write(work));
    return (embed_bool)(conf_post(work) || written);
}

// RFC 1256 sec 4.3: "The router joins the all-routers IP multicast group (224.0.0.2) on all interfaces on which the
// router supports IP multicast."
static embed_bool conf_group_due(const ConfCtx *ctx)
{
    const embed_bool wanted = (embed_bool)(ctx->cfg.irdp_router != EMBED_NULL && ctx->up && !ctx->router.cfg.broadcast);
    return (embed_bool)(ctx->cfg.igmp != EMBED_NULL && wanted != ctx->router.grouped);
}

// RFC 1256 sec 4.3: "the system must also join the all-routers IP multicast group on all interfaces on which the router
// supports IP multicast"
//
// RFC 1256 sec 4.3: "the system must also depart from the all-routers IP multicast group on all interfaces on which the
// router supports IP multicast"
static embed_bool conf_group(embed_u8 *work)
{
    ConfCtx *const ctx = CONF_CTX(work);
    if (!conf_group_due(ctx))
    {
        return EMBED_FALSE;
    }
    IgmpIo *const table = IDEMIP_IGMP_IO(ctx->cfg.igmp);
    table->group_args = (IgmpGroupArgs){
        .group = IDEMIP_IRDP_ALL_ROUTERS, .rand = conf_random(work), .now_ms = ctx->now_ms, .netif = ctx->cfg.index};
    if (ctx->router.grouped)
    {
        Igmp.leave(ctx->cfg.igmp);
    }
    else
    {
        Igmp.join(ctx->cfg.igmp);
    }
    if (table->status == IDEMIP_BUSY)
    {
        return EMBED_FALSE;
    }
    ctx->router.grouped = (embed_bool)!ctx->router.grouped;
    return EMBED_TRUE;
}

#endif // IDEMIP_ENABLE_IRDP_ROUTER

// The addresses of the interface are others now. RFC 3927 sec 2.6.2 has no router for a link-local address.
static void conf_neighbors(embed_u8 *work)
{
#if IDEMIP_ENABLE_IRDP_HOST
    conf_rank(work);
#endif
#if IDEMIP_ENABLE_IRDP_ROUTER
    conf_enumerate(work);
#endif
    (void)work;
}

// One step of the default router list: a Lifetime that is over, or a solicitation. One that finds no room waits.
static embed_bool conf_discover(embed_u8 *work)
{
#if IDEMIP_ENABLE_IRDP_HOST
    ConfCtx *const ctx = CONF_CTX(work);
    OutputIo *const out = IDEMIP_OUTPUT_IO(ctx->cfg.output);
    if (ctx->cfg.irdp_host == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    IrdpHostIo *const list = conf_routers(work);
    IrdpHost.tick(ctx->cfg.irdp_host);
    const embed_bool due = (embed_bool)(list->status == IDEMIP_OK);
    if (due)
    {
        list->build_args = (IrdpHostBuildArgs){.out = ctx->host.msg, .cap = EMBED_SIZEOF(ctx->host.msg)};
        IrdpHost.build(ctx->cfg.irdp_host);
        ctx->host.dst = list->dst;
    }
    const embed_bool moved = conf_defaults(work);
    if (ctx->host.dst == 0u)
    {
        return moved;
    }
    out->now_ms = ctx->now_ms;
    out->send4_args = (OutputSend4Args){.payload = ctx->host.msg,
                                        .dst = ctx->host.dst,
                                        .payload_len = EMBED_SIZEOF(ctx->host.msg),
                                        .proto = IDEMIP_IP4_PROTO_ICMP,
                                        .ttl = 1u,
                                        .netif = ctx->cfg.index};
    Output.send4(ctx->cfg.output);
    if (out->status == IDEMIP_BUSY)
    {
        return due;
    }
    ctx->host.dst = 0u;
    return EMBED_TRUE;
#else
    (void)work;
    return EMBED_FALSE;
#endif
}

// --- the rows --------------------------------------------------------------------

// RFC 5227 sec 2.1: the test of an address starts, or its next try has a time (sec 2.1.1, RATE_LIMIT_INTERVAL).
//
// RFC 5227 sec 2.1: "a host implementing this specification MUST test to see if the address is already in use, by
// broadcasting ARP Probe packets."
// RFC 3927 sec 2.2: "a host MUST perform the probing test described below to achieve better confidence that using the
// IPv4 Link-Local address will not cause disruption."
// RFC 4039 sec 3.1: "The client SHOULD perform a final check on the parameters (e.g., ARP for allocated network
// address)"
static void conf_test(embed_u8 *work, embed_u8 index)
{
    const ConfCtx *const ctx = CONF_CTX(work);
    ConfRow *const row = CONF_ROW_AT(work, index);
    embed_u8 *const machine = CONF_ACD_AT(work, index);
    AcdIo *const acd = IDEMIP_ACD_IO(machine);
    row->state = CONF_HELD;
    row->owed = CONF_OWES_NONE;
    row->at_ms = ctx->now_ms;
    if (!ctx->up)
    {
        return;
    }
    acd->start_args = (AcdStartArgs){.mac = conf_interface(work)->hwaddr,
                                     .ipaddr = row->addr,
                                     .rand = conf_random(work),
                                     .now_ms = ctx->now_ms,
                                     .defense = row->defense};
    Acd.start(machine);
    row->state = (acd->status == IDEMIP_OK) ? CONF_TESTING : CONF_HELD;
    row->at_ms = acd->deadline_ms;
}

// A row with one address, which gets its test.
static void conf_set(embed_u8 *work, embed_u8 index, const ConfRow *with)
{
    *CONF_ROW_AT(work, index) = *with;
    conf_test(work, index);
}

// The address of a row leaves the interface, and the row stays in @p state.
static void conf_end(embed_u8 *work, embed_u8 index, ConfState state)
{
    ConfCtx *const ctx = CONF_CTX(work);
    ConfRow *const row = CONF_ROW_AT(work, index);
#if IDEMIP_ENABLE_IRDP_ROUTER
    conf_withdraw(work, index);
#endif
    if (row->state == CONF_USED)
    {
        conf_take(work, index);
        conf_tell(work, IDEMIP_IP4_CONFIG_EV_REMOVED);
        ctx->since_ms = (index == CONF_FIRST) ? ctx->now_ms : ctx->since_ms;
    }
#if IDEMIP_ENABLE_UDP
    if (index == CONF_FIRST)
    {
        conf_route(work, EMBED_FALSE);
        conf_servers(work, EMBED_FALSE);
        conf_tunnel(work, EMBED_FALSE);
        ctx->lease.informed = EMBED_FALSE;
    }
#endif
    Acd.stop(CONF_ACD_AT(work, index));
    const embed_bool used = (embed_bool)(row->state == CONF_USED);
    row->owed = CONF_OWES_NONE;
    row->state = state;
    if (state == CONF_FREE)
    {
        mmgr_buf_zero(row, EMBED_SIZEOF(*row));
    }
    if (used)
    {
        conf_neighbors(work);
    }
}

// The places of the interface table that the rows after the first one have.
static embed_u8 conf_places(embed_u8 *work)
{
    embed_u8 count = 0u;
    for (embed_u8 i = CONF_LOCAL; i < CONF_ROWS; i++)
    {
        count = (embed_u8)(count + ((CONF_ROW_AT(work, i)->state != CONF_FREE) ? 1u : 0u));
    }
    return count;
}

static embed_u8 conf_find(embed_u8 *work, embed_u32 addr)
{
    for (embed_u8 i = 0u; i < CONF_ROWS; i++)
    {
        const embed_bool ours = (embed_bool)(i >= CONF_MORE || (i == CONF_FIRST && CONF_CTX(work)->fixed));
        if (ours && CONF_ROW_AT(work, i)->state != CONF_FREE && CONF_ROW_AT(work, i)->addr == addr)
        {
            return i;
        }
    }
    return CONF_NONE;
}

// --- DHCP ----------------------------------------------------------------------

#if IDEMIP_ENABLE_UDP

static embed_bool conf_leases(const ConfCtx *ctx)
{
    return (embed_bool)(ctx->cfg.dhcp4 != EMBED_NULL && !ctx->fixed && !ctx->lease.off);
}

static embed_bool conf_has_lease(const Dhcp4Io *dhcp)
{
    return (embed_bool)(dhcp->state == IDEMIP_DHCP4_BOUND || dhcp->state == IDEMIP_DHCP4_RENEWING ||
                        dhcp->state == IDEMIP_DHCP4_REBINDING);
}

// RFC 2131 sec 4.1: the source is 0 until the client has its address. A message that finds no room in the send path
// waits here for the next tick.
static embed_bool conf_send(embed_u8 *work)
{
    ConfCtx *const ctx = CONF_CTX(work);
    OutputIo *const out = IDEMIP_OUTPUT_IO(ctx->cfg.output);
    if (ctx->lease.msg_len == 0u)
    {
        return EMBED_FALSE;
    }
    out->now_ms = ctx->now_ms;
    out->send4_args = (OutputSend4Args){.payload = work + IDEMIP_IP4_CONFIG_OFF_MSG,
                                        .dst = ctx->lease.msg_dst,
                                        .src = ctx->lease.msg_src,
                                        .payload_len = ctx->lease.msg_len,
                                        .proto = IDEMIP_IP4_PROTO_UDP,
                                        .netif = ctx->cfg.index,
                                        .no_source = (embed_bool)(ctx->lease.msg_src == 0u)};
    Output.send4(ctx->cfg.output);
    if (out->status == IDEMIP_BUSY)
    {
        return EMBED_FALSE;
    }
    ctx->lease.msg_len = 0u;
    return EMBED_TRUE;
}

// The message that the client owes, with its UDP header. A message that waits has no use after a newer one.
static embed_bool conf_build(embed_u8 *work)
{
    ConfCtx *const ctx = CONF_CTX(work);
    const ConfRow *const first = CONF_ROW_AT(work, CONF_FIRST);
    Dhcp4Io *const dhcp = IDEMIP_DHCP4_IO(ctx->cfg.dhcp4);
    embed_u8 *const datagram = work + IDEMIP_IP4_CONFIG_OFF_MSG;
    dhcp->build_args = (Dhcp4BuildArgs){.out = datagram + IDEMIP_UDP_HDR_LEN,
                                        .cap = (embed_word)IDEMIP_IP4_CONFIG_MSG_BYTES - IDEMIP_UDP_HDR_LEN,
                                        .mtu = conf_interface(work)->mtu};
    Dhcp4.build(ctx->cfg.dhcp4);
    if (dhcp->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    // Explicit cast narrows the length, which IDEMIP_IP4_CONFIG_MSG_BYTES bounds.
    ctx->lease.msg_len = (embed_u16)(dhcp->len + IDEMIP_UDP_HDR_LEN);
    ctx->lease.msg_dst = dhcp->dst;
    ctx->lease.msg_src = (first->state == CONF_USED) ? first->addr : 0u;
    // A message to the server alone is from the address of the lease. Where the interface cannot use that address, the
    // client goes on to REBINDING, which has a broadcast (RFC 2131 sec 4.4.5).
    if (ctx->lease.msg_src == 0u && ctx->lease.msg_dst != CONF_EACH_HOST)
    {
        ctx->lease.msg_len = 0u;
        return EMBED_TRUE;
    }
    udp_write.build(datagram, dhcp->src_port, dhcp->dst_port, ctx->lease.msg_len);
    udp_cksum.write(datagram, ctx->lease.msg_len, ctx->lease.msg_src, ctx->lease.msg_dst);
    (void)conf_send(work);
    return EMBED_TRUE;
}

// RFC 2131 sec 4.4.1: "If the network address appears to be in use, the client MUST send a DHCPDECLINE message to the
// server." The client takes one in BOUND alone. In RENEWING and REBINDING it stops, and it asks for a lease again.
//
// RFC 2131 sec 3.2: "If the client detects that the IP address in the DHCPACK message is already in use, the client
// MUST send a DHCPDECLINE message to the server"
// RFC 5227 sec 1: "the client MUST send a DHCPDECLINE message to the server"
// RFC 4039 sec 3.1: "the client MUST send a DHCPDECLINE message to the server, and it restarts the configuration
// process."
static void conf_decline(embed_u8 *work)
{
    embed_u8 *const client = CONF_CTX(work)->cfg.dhcp4;
    Dhcp4.decline(client);
    if (IDEMIP_DHCP4_IO(client)->status == IDEMIP_OK)
    {
        (void)conf_build(work);
        return;
    }
    Dhcp4.stop(client);
}

// The mask of a network by the class of its address (RFC 791 sec 3.2), for a server that gives none that an interface
// can have.
static embed_u32 conf_class_mask(embed_u32 addr)
{
    if ((addr & 0x80000000u) == 0u)
    {
        return 0xFF000000u;
    }
    return ((addr & 0x40000000u) == 0u) ? 0xFFFF0000u : 0xFFFFFF00u;
}

// The first row has the address of the lease. A new address gets its test (RFC 2131 sec 4.4.1), and the end of the
// lease ends its use (sec 4.4.5).
//
// RFC 2131 sec 2.2: "the client SHOULD probe the newly received address, e.g., with ARP."
// RFC 2131 sec 3.1: "The client SHOULD perform a final check on the parameters (e.g., ARP for allocated network
// address)"
// RFC 2131 sec 4.4.1: "The client SHOULD perform a check on the suggested address to ensure that the address is not
// already in use."
// RFC 2131 sec 4.4.5: "If the client then receives a DHCPACK allocating that client its previous network address, the
// client SHOULD continue network processing."
// RFC 2131 sec 4.4.5: "If the client is given a new network address, it MUST NOT continue using the previous network
// address and SHOULD notify the local users of the problem."
static embed_bool conf_follow(embed_u8 *work)
{
    ConfCtx *const ctx = CONF_CTX(work);
    ConfRow *const first = CONF_ROW_AT(work, CONF_FIRST);
    const Dhcp4Io *const dhcp = IDEMIP_DHCP4_IO(ctx->cfg.dhcp4);
    const embed_u32 addr = conf_has_lease(dhcp) ? dhcp->offered_ip : 0u;
    const embed_bool given = (embed_bool)(dhcp->subnet_mask != 0u && idemip_netif_mask_ok(dhcp->subnet_mask));
    const embed_u32 mask = given ? dhcp->subnet_mask : conf_class_mask(addr);
    if (addr != first->addr)
    {
        conf_end(work, CONF_FIRST, CONF_FREE);
        if (addr != 0u)
        {
            const ConfRow lease = {
                .addr = addr, .netmask = mask, .gw = dhcp->router, .defense = IDEMIP_ACD_DEFEND_ONCE};
            conf_set(work, CONF_FIRST, &lease);
        }
        return EMBED_TRUE;
    }
    if (addr == 0u || (first->netmask == mask && first->gw == dhcp->router))
    {
        return EMBED_FALSE;
    }
    first->netmask = mask;
    first->gw = dhcp->router;
    // An address that the interface refused with the mask before can be one that it takes now.
    if (first->state != CONF_USED)
    {
        conf_test(work, CONF_FIRST);
    }
    else if (!conf_put(work, CONF_FIRST))
    {
        conf_end(work, CONF_FIRST, CONF_FAILED);
        conf_tell(work, IDEMIP_IP4_CONFIG_EV_FAILED);
    }
    else
    {
        conf_neighbors(work);
    }
    return EMBED_TRUE;
}

#if IDEMIP_ENABLE_DHCP4_INFORM
// Whether the static first address has a use for the DHCP client.
static embed_bool conf_asks(embed_u8 *work)
{
    const ConfCtx *const ctx = CONF_CTX(work);
    return (embed_bool)(ctx->lease.informs && ctx->fixed && CONF_ROW_AT(work, CONF_FIRST)->state == CONF_USED);
}

// RFC 2131 sec 4.4.3: one step of the DHCPINFORM. "The client places its own network address in the 'ciaddr' field."
// The client gives up after its tries, and then it has no message to build.
//
// RFC 2131 sec 4.4.3: "then it SHOULD display a message informing the user of the problem, and then SHOULD begin
// network processing using suitable defaults as per Appendix A."
static embed_bool conf_ask(embed_u8 *work)
{
    ConfCtx *const ctx = CONF_CTX(work);
    Dhcp4Io *const dhcp = IDEMIP_DHCP4_IO(ctx->cfg.dhcp4);
    if (!ctx->lease.informed)
    {
        ctx->lease.informed = EMBED_TRUE;
        dhcp->offered_ip = CONF_ROW_AT(work, CONF_FIRST)->addr;
        dhcp->start_args = (Dhcp4StartArgs){.xid = conf_random(work), .now_ms = ctx->now_ms, .rand = conf_random(work)};
        Dhcp4.inform(ctx->cfg.dhcp4);
        return conf_build(work);
    }
    dhcp->tick_args = (Dhcp4TickArgs){.now_ms = ctx->now_ms, .rand = conf_random(work)};
    Dhcp4.tick(ctx->cfg.dhcp4);
    if (dhcp->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    if (!conf_build(work))
    {
        conf_tell(work, IDEMIP_IP4_CONFIG_EV_NO_ANSWER);
    }
    return EMBED_TRUE;
}
#endif

// RFC 2131 sec 4.4: one step of the client. In INIT it starts, and with an address that it had it starts in INIT-REBOOT
// (sec 4.4.2). The start is BUSY for the time that sec 3.1 and RFC 8925 sec 3.2 have.
//
// RFC 2131 sec 3.1: "The client SHOULD notify the user that the initialization process has failed and is restarting."
// RFC 2131 sec 4.1: "A DHCP client MUST choose 'xid's in such a way as to minimize the chance of using an 'xid'
// identical to one used by another client."
// RFC 3927 sec 1.9: "A host MUST NOT alter its behavior and use of other protocols such as DHCP because the host has
// assigned an IPv4 Link-Local address to an interface."
static embed_bool conf_dhcp(embed_u8 *work)
{
    ConfCtx *const ctx = CONF_CTX(work);
    if (ctx->lease.msg_len != 0u)
    {
        return EMBED_FALSE;
    }
#if IDEMIP_ENABLE_DHCP4_INFORM
    if (conf_asks(work))
    {
        return conf_ask(work);
    }
#endif
    if (!conf_leases(ctx))
    {
        return EMBED_FALSE;
    }
    embed_u8 *const client = ctx->cfg.dhcp4;
    Dhcp4Io *const dhcp = IDEMIP_DHCP4_IO(client);
    if (dhcp->state == IDEMIP_DHCP4_INIT)
    {
        dhcp->offered_ip = ctx->lease.remembered;
        dhcp->start_args = (Dhcp4StartArgs){.xid = conf_random(work), .now_ms = ctx->now_ms, .rand = conf_random(work)};
        Dhcp4.start(client);
        if (dhcp->status != IDEMIP_OK)
        {
            return EMBED_FALSE;
        }
        ctx->lease.remembered = 0u;
        return EMBED_TRUE;
    }
    // RFC 2131 sec 3.1: "The client SHOULD notify the user that the initialization process has failed and is
    // restarting."
    const embed_bool waits =
        (embed_bool)(dhcp->state == IDEMIP_DHCP4_REQUESTING || dhcp->state == IDEMIP_DHCP4_REBOOTING);
    dhcp->tick_args = (Dhcp4TickArgs){.now_ms = ctx->now_ms, .rand = conf_random(work)};
    Dhcp4.tick(client);
    if (waits && dhcp->state == IDEMIP_DHCP4_INIT)
    {
        conf_tell(work, IDEMIP_IP4_CONFIG_EV_NO_ANSWER);
    }
    const embed_bool moved = (embed_bool)(dhcp->status == IDEMIP_OK);
    const embed_bool followed = conf_follow(work);
    const embed_bool built = conf_build(work);
    // Each term is a flag, so the bitwise form is the same truth with no branch for each one.
    return (embed_bool)((unsigned)moved | (unsigned)followed | (unsigned)built);
}

#endif // IDEMIP_ENABLE_UDP

// --- the link-local address ------------------------------------------------------

// The address that autoip chose gets its test.
static void conf_claim(embed_u8 *work)
{
    const AutoIpIo *const local = IDEMIP_AUTOIP_IO(CONF_CTX(work)->cfg.autoip);
    if (local->claim)
    {
        const ConfRow row = {
            .addr = local->ipaddr, .netmask = IDEMIP_AUTOIP_NETMASK, .defense = IDEMIP_ACD_DEFEND_ONCE};
        conf_set(work, CONF_LOCAL, &row);
    }
}

// RFC 3927 sec 1.9: "the host MUST use the routable address when initiating new communications,"
//
// RFC 3927 sec 1.9: "and MUST cease advertising the availability of the IPv4 Link-Local address through whatever
// mechanisms that address had been made known to others."
// RFC 3927 sec 1.9: "The host SHOULD continue to use the IPv4 Link-Local address for communications already underway,"
// RFC 3927 sec 2.6.2: "then the host SHOULD use an appropriate routable IPv4 source address, if it can."
static void conf_end_local(embed_u8 *work)
{
    AutoIp.stop(CONF_CTX(work)->cfg.autoip);
    conf_end(work, CONF_LOCAL, CONF_FREE);
    CONF_CTX(work)->keeping = EMBED_FALSE;
}

// The time that the interface waits for a first address before it takes a link-local one.
static embed_u32 conf_patience(const ConfCtx *ctx)
{
#if IDEMIP_ENABLE_UDP
    if (conf_leases(ctx))
    {
        return IDEMIP_IP4_CONFIG_LOCAL_WAIT_MS;
    }
#endif
    return ctx->fixed ? IDEMIP_IP4_CONFIG_LOCAL_WAIT_MS : 0u;
}

// Whether the link-local address can have a place in the interface table.
static embed_bool conf_has_place(embed_u8 *work)
{
    return (embed_bool)(IDEMIP_IP4_ADDRESSES == 1u || conf_places(work) + 1u < IDEMIP_IP4_ADDRESSES);
}

// RFC 3927 sec 1.9: "a host SHOULD NOT have both an operable routable address and an IPv4 Link-Local address configured
// on the same interface." In the change to a routable one, "The host SHOULD continue to use the IPv4 Link-Local address
// for communications already underway". A build with one address for an interface has no place for the two.
//
// RFC 3927 sec 1.9: "When an operable routable address is available on an interface, the host SHOULD NOT also assign an
// IPv4 Link-Local address on that interface."
static embed_bool conf_local(embed_u8 *work)
{
    ConfCtx *const ctx = CONF_CTX(work);
    if (ctx->cfg.autoip == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    AutoIpIo *const local = IDEMIP_AUTOIP_IO(ctx->cfg.autoip);
    if (CONF_ROW_AT(work, CONF_FIRST)->state == CONF_USED)
    {
        if (local->state == IDEMIP_AUTOIP_STATE_OFF)
        {
            return EMBED_FALSE;
        }
        if (CONF_ROW_AT(work, CONF_LOCAL)->state != CONF_USED || (ctx->keeping && conf_due(ctx, ctx->keep_ms)))
        {
            conf_end_local(work);
            return EMBED_TRUE;
        }
        if (ctx->keeping)
        {
            return EMBED_FALSE;
        }
        ctx->keeping = EMBED_TRUE;
        ctx->keep_ms = ctx->now_ms + IDEMIP_IP4_CONFIG_LOCAL_KEEP_MS;
        return EMBED_TRUE;
    }
    ctx->keeping = EMBED_FALSE;
    if (local->state == IDEMIP_AUTOIP_STATE_OFF)
    {
        if (!conf_due(ctx, ctx->since_ms + conf_patience(ctx)))
        {
            return EMBED_FALSE;
        }
        // The clock wraps, so the time that ended stays just before now.
        ctx->since_ms = ctx->now_ms - conf_patience(ctx);
        if (!conf_has_place(work))
        {
            return EMBED_FALSE;
        }
        local->start_args =
            (AutoIpStartArgs){.mac = conf_interface(work)->hwaddr, .rand = conf_random(work), .now_ms = ctx->now_ms};
        AutoIp.start(ctx->cfg.autoip);
        conf_claim(work);
        return local->claim;
    }
    if (CONF_ROW_AT(work, CONF_LOCAL)->state != CONF_FREE)
    {
        return EMBED_FALSE;
    }
    // RFC 3927 sec 2.2.1: the next choice waits for RATE_LIMIT_INTERVAL.
    local->tick_args = (AutoIpTickArgs){.now_ms = ctx->now_ms, .rand = conf_random(work)};
    AutoIp.tick(ctx->cfg.autoip);
    conf_claim(work);
    return local->claim;
}

// --- the test and the defense of an address ----------------------------------------

// RFC 5227 sec 2.3: "The host may begin legitimately using the IP address immediately after sending the first of the
// two ARP Announcements".
static void conf_use(embed_u8 *work, embed_u8 index)
{
    const ConfCtx *const ctx = CONF_CTX(work);
    ConfRow *const row = CONF_ROW_AT(work, index);
    // A build with one address for an interface has one place for the two.
    if (IDEMIP_IP4_ADDRESSES == 1u && index == CONF_FIRST && ctx->cfg.autoip != EMBED_NULL)
    {
        conf_end_local(work);
    }
    if (!conf_put(work, index))
    {
        conf_end(work, index, CONF_FAILED);
        conf_tell(work, IDEMIP_IP4_CONFIG_EV_FAILED);
        return;
    }
    row->state = CONF_USED;
    conf_tell(work, IDEMIP_IP4_CONFIG_EV_ADDRESS);
    conf_neighbors(work);
    if (index == CONF_LOCAL)
    {
        AutoIp.bound(ctx->cfg.autoip);
    }
#if IDEMIP_ENABLE_UDP
    if (index == CONF_FIRST)
    {
        conf_route(work, EMBED_TRUE);
        conf_servers(work, EMBED_TRUE);
        conf_tunnel(work, EMBED_TRUE);
    }
#endif
}

// RFC 5227 sec 2.4: "Before abandoning an address due to a conflict, hosts SHOULD actively attempt to reset any
// existing connections using that address." RFC 3927 sec 2.5 has the same words. The reset goes while the host has the
// address.
static void conf_reset(embed_u8 *work, embed_u32 addr)
{
#if IDEMIP_ENABLE_TCP
    const ConfCtx *const ctx = CONF_CTX(work);
    if (ctx->cfg.tcp_out == EMBED_NULL)
    {
        return;
    }
    TcpPcbIo *const table = IDEMIP_TCP_PCB_IO(ctx->cfg.tcp_pcb);
    for (embed_u16 i = 0u; i < IDEMIP_TCP_PCBS; i++)
    {
        // Explicit cast narrows the read to its width.
        table->pcb_args.index = i;
        TcpPcb.load(ctx->cfg.tcp_pcb);
        if (table->status != IDEMIP_OK || table->info.ip_version != IDEMIP_IP4_VERSION ||
            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = table->info.local_ip,
                                  .width = MMGR_ENDIAN_32) != addr)
        {
            continue;
        }
        IDEMIP_TCP_OUT_IO(ctx->cfg.tcp_out)->run_args = (TcpOutRunArgs){.pcb = i, .now_ms = ctx->now_ms};
        TcpOut.abort(ctx->cfg.tcp_out);
    }
#else
    (void)work;
    (void)addr;
#endif
}

// RFC 5227 sec 2.4: the host ceases to use the address, and its configuring agent hears of it. The agent is DHCP for a
// lease, autoip for a link-local address, and the caller for one of assign.
//
// RFC 3927 sec 1.5: "Implementations of IPv4 Link-Local address autoconfiguration MUST expect address conflicts,"
// RFC 3927 sec 1.5: "and MUST be prepared to handle them gracefully by automatically selecting a new address whenever a
// conflict is detected, as described in Section 2."
static void conf_lose(embed_u8 *work, embed_u8 index)
{
    const ConfCtx *const ctx = CONF_CTX(work);
    CONF_IO(work)->conflict = CONF_ROW_AT(work, index)->addr;
    conf_reset(work, CONF_ROW_AT(work, index)->addr);
    conf_tell(work, IDEMIP_IP4_CONFIG_EV_CONFLICT);
    if (index == CONF_LOCAL)
    {
        conf_end(work, index, CONF_FREE);
        IDEMIP_AUTOIP_IO(ctx->cfg.autoip)->conflict_args =
            (AutoIpConflictArgs){.rand = conf_random(work), .now_ms = ctx->now_ms};
        AutoIp.conflict(ctx->cfg.autoip);
        conf_claim(work);
        return;
    }
#if IDEMIP_ENABLE_UDP
    if (index == CONF_FIRST && !ctx->fixed)
    {
        conf_end(work, index, CONF_FREE);
        conf_decline(work);
        return;
    }
#endif
    conf_end(work, index, CONF_FAILED);
    conf_tell(work, IDEMIP_IP4_CONFIG_EV_FAILED);
}

// The probe or the announcement that a row owes. One that finds no room in the ring stays.
//
// RFC 2131 sec 4.4.1: "The client SHOULD broadcast an ARP reply to announce the client's new IP address and clear any
// outdated ARP cache entries in hosts on the client's subnet."
static embed_bool conf_arp(embed_u8 *work, embed_u8 index)
{
    const ConfCtx *const ctx = CONF_CTX(work);
    ConfRow *const row = CONF_ROW_AT(work, index);
    OutputIo *const out = IDEMIP_OUTPUT_IO(ctx->cfg.output);
    out->now_ms = ctx->now_ms;
    out->arp_args = (OutputArpArgs){.tpa = row->addr,
                                    .spa = row->addr,
                                    .netif = ctx->cfg.index,
                                    .probe = (embed_bool)(row->owed == CONF_OWES_PROBE)};
    Output.arp(ctx->cfg.output);
    if (out->status == IDEMIP_BUSY)
    {
        return EMBED_FALSE;
    }
    row->owed = CONF_OWES_NONE;
    return EMBED_TRUE;
}

// What the machine of a row reports after a call.
static void conf_read(embed_u8 *work, embed_u8 index)
{
    ConfRow *const row = CONF_ROW_AT(work, index);
    const AcdIo *const acd = IDEMIP_ACD_IO(CONF_ACD_AT(work, index));
    if (acd->abandon)
    {
        conf_lose(work, index);
        return;
    }
    if (acd->send_announce && row->state == CONF_TESTING)
    {
        conf_use(work, index);
    }
    // An address that the interface refused has a machine that stopped, and it reports neither.
    if (acd->send_probe || acd->send_announce)
    {
        row->owed = acd->send_probe ? CONF_OWES_PROBE : CONF_OWES_ANNOUNCE;
        (void)conf_arp(work, index);
    }
}

// The machine of an address in ONGOING has no deadline.
static embed_bool conf_timed(embed_u8 *work, embed_u8 index)
{
    const ConfState state = CONF_ROW_AT(work, index)->state;
    const AcdIo *const acd = IDEMIP_ACD_IO(CONF_ACD_AT(work, index));
    return (embed_bool)(state == CONF_TESTING || (state == CONF_USED && acd->state == IDEMIP_ACD_STATE_ANNOUNCING));
}

// RFC 5227 sec 2.1: "A host MUST NOT perform this check periodically as a matter of course."
//
// RFC 3927 sec 4: "Hosts SHOULD NOT send periodic gratuitous ARPs."
static embed_bool conf_run(embed_u8 *work, embed_u8 index)
{
    const ConfCtx *const ctx = CONF_CTX(work);
    const ConfRow *const row = CONF_ROW_AT(work, index);
    embed_u8 *const machine = CONF_ACD_AT(work, index);
    AcdIo *const acd = IDEMIP_ACD_IO(machine);
    if (row->owed != CONF_OWES_NONE)
    {
        return conf_arp(work, index);
    }
    if (row->state == CONF_HELD && conf_due(ctx, row->at_ms))
    {
        conf_test(work, index);
        return (embed_bool)(row->state == CONF_TESTING);
    }
    if (!conf_timed(work, index) || !conf_due(ctx, acd->deadline_ms))
    {
        return EMBED_FALSE;
    }
    acd->tick_args = (AcdTickArgs){.now_ms = ctx->now_ms, .rand = conf_random(work)};
    Acd.tick(machine);
    conf_read(work, index);
    return EMBED_TRUE;
}

// --- the interface -----------------------------------------------------------------

#if IDEMIP_ENABLE_UDP
// The routes and the servers of the last DHCPACK have no more use.
static void conf_forget(ConfCtx *ctx)
{
    ctx->lease.route_count = 0u;
#if IDEMIP_RUNS_RESOLVER
    ctx->lease.dns_count = 0u;
#endif
}
#endif

// RFC 5227 sec 2.1 has the test again "when a network interface transitions from an inactive to an active state". So no
// address of this unit outlives the link.
//
// RFC 2131 sec 3.7: "A client SHOULD use DHCP to reacquire or verify its IP address and network parameters whenever the
// local network parameters may have changed"
static void conf_down(embed_u8 *work)
{
    ConfCtx *const ctx = CONF_CTX(work);
    ctx->up = EMBED_FALSE;
#if IDEMIP_ENABLE_IRDP_ROUTER
    ctx->router.len = 0u;
    ctx->router.gone_count = 0u;
#endif
#if IDEMIP_ENABLE_UDP
    const ConfRow *const first = CONF_ROW_AT(work, CONF_FIRST);
    if (ctx->cfg.dhcp4 != EMBED_NULL)
    {
        const IdemIpDhcp4Cfg *const cfg = IDEMIP_DHCP4_IO(ctx->cfg.dhcp4)->bind_args.cfg;
        // RFC 7844 sec 3.3: an anonymous client does not ask for an address that it had.
        const embed_bool again = (embed_bool)(first->state == CONF_USED && !ctx->fixed && !cfg->anonymous);
        ctx->lease.remembered = again ? first->addr : 0u;
        Dhcp4.stop(ctx->cfg.dhcp4);
    }
    ctx->lease.msg_len = 0u;
#endif
    if (ctx->cfg.autoip != EMBED_NULL)
    {
        conf_end_local(work);
    }
    for (embed_u8 i = 0u; i < CONF_ROWS; i++)
    {
        const ConfRow *const row = CONF_ROW_AT(work, i);
        const embed_bool ours = (embed_bool)(row->state != CONF_FREE && (i != CONF_FIRST || ctx->fixed));
        conf_end(work, i, ours ? CONF_HELD : CONF_FREE);
    }
#if IDEMIP_ENABLE_UDP
    // RFC 2131 sec 3.7: the values of the network can be others when the link comes back.
    conf_forget(ctx);
#endif
}

// RFC 2131 sec 4.4.1 and RFC 5227 sec 2.1: each address starts from its beginning.
static void conf_up(embed_u8 *work)
{
    ConfCtx *const ctx = CONF_CTX(work);
    ctx->up = EMBED_TRUE;
    ctx->since_ms = ctx->now_ms;
    for (embed_u8 i = 0u; i < CONF_ROWS; i++)
    {
        if (CONF_ROW_AT(work, i)->state != CONF_FREE)
        {
            conf_test(work, i);
        }
    }
}

static embed_bool conf_watch(embed_u8 *work)
{
    const embed_bool link = conf_link(work);
    if (link == CONF_CTX(work)->up)
    {
        return EMBED_FALSE;
    }
    if (link)
    {
        conf_up(work);
    }
    else
    {
        conf_down(work);
    }
    return EMBED_TRUE;
}

static embed_bool conf_step(embed_u8 *work)
{
    if (conf_watch(work))
    {
        return EMBED_TRUE;
    }
#if IDEMIP_ENABLE_IRDP_ROUTER
    if (conf_group(work))
    {
        return EMBED_TRUE;
    }
#endif
    if (!CONF_CTX(work)->up)
    {
        return EMBED_FALSE;
    }
    for (embed_u8 i = 0u; i < CONF_ROWS; i++)
    {
        if (conf_run(work, i))
        {
            return EMBED_TRUE;
        }
    }
    if (conf_discover(work))
    {
        return EMBED_TRUE;
    }
#if IDEMIP_ENABLE_IRDP_ROUTER
    if (conf_advertise(work))
    {
        return EMBED_TRUE;
    }
#endif
#if IDEMIP_ENABLE_UDP
    if (conf_send(work) || conf_dhcp(work))
    {
        return EMBED_TRUE;
    }
#endif
    return conf_local(work);
}

// --- the entries -------------------------------------------------------------------

void idemip_ip4_config_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_IP4_CONFIG_OFF_CTX, .val = 0, .bytes = CONF_STATE_BYTES);
    for (embed_u8 i = 0u; i < CONF_ROWS; i++)
    {
        Acd.clear(CONF_ACD_AT(work, i));
    }
    CONF_CTX(work)->ready = CONF_READY;
    CONF_IO(work)->status = IDEMIP_OK;
}

void idemip_ip4_config_bind(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4ConfigIo *const io = CONF_IO(work);
    const Ip4ConfigBindArgs *const args = &io->bind_args;
    io->status = IDEMIP_ERR;
    if (CONF_CTX(work)->ready != CONF_READY || args->netif == EMBED_NULL || args->output == EMBED_NULL ||
        args->index >= IDEMIP_NETIF_COUNT)
    {
        return;
    }
#if IDEMIP_ENABLE_IRDP_HOST
    if (args->irdp_host != EMBED_NULL && args->ip4_route == EMBED_NULL)
    {
        return;
    }
#endif
#if IDEMIP_ENABLE_TCP
    if ((args->tcp_out == EMBED_NULL) != (args->tcp_pcb == EMBED_NULL))
    {
        return;
    }
#endif
#if IDEMIP_ENABLE_UDP
    // RFC 2131 sec 4.1: "A client that cannot receive unicast IP datagrams until its protocol software has been
    // configured with an IP address SHOULD set the BROADCAST bit in the 'flags' field to 1".
    if (args->dhcp4 != EMBED_NULL)
    {
        const IdemIpDhcp4Cfg *const cfg = IDEMIP_DHCP4_IO(args->dhcp4)->bind_args.cfg;
        if (cfg == EMBED_NULL || !cfg->broadcast || cfg->netif != args->index)
        {
            return;
        }
    }
#endif
    if (args->autoip != EMBED_NULL)
    {
        // A clear leaves the report of autoip as it was. This unit reads the state there, so the bind makes it true.
        AutoIp.stop(args->autoip);
        if (IDEMIP_AUTOIP_IO(args->autoip)->status != IDEMIP_OK)
        {
            return;
        }
    }
#if IDEMIP_ENABLE_IRDP_ROUTER
    if (args->irdp_router != EMBED_NULL)
    {
        ConfCtx *const ctx = CONF_CTX(work);
        mmgr_buf_zero(&ctx->router.cfg, EMBED_SIZEOF(ctx->router.cfg));
        if (args->irdp_cfg != EMBED_NULL)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &ctx->router.cfg, .src = args->irdp_cfg,
                       .bytes = EMBED_SIZEOF(ctx->router.cfg));
        }
        ctx->router.cfg.addresses = ctx->router.own;
        ctx->router.cfg.count = 0u;
        ctx->router.on = EMBED_FALSE;
        IrdpRouterIo *const router = IDEMIP_IRDP_ROUTER_IO(args->irdp_router);
        router->bind_args.cfg = &ctx->router.cfg;
        IrdpRouter.bind(args->irdp_router);
        if (router->status != IDEMIP_OK)
        {
            return;
        }
    }
#endif
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &CONF_CTX(work)->cfg, .src = args,
               .bytes = EMBED_SIZEOF(CONF_CTX(work)->cfg));
#if IDEMIP_ENABLE_IRDP_HOST
    if (args->irdp_host != EMBED_NULL)
    {
        ConfCtx *const ctx = CONF_CTX(work);
        ctx->host.cfg = (IrdpHostCfg){.addresses = ctx->host.own, .broadcast = args->irdp_broadcast};
        IDEMIP_IRDP_HOST_IO(args->irdp_host)->bind_args.cfg = &ctx->host.cfg;
        IrdpHost.bind(args->irdp_host);
    }
#endif
    io->events = 0u;
    io->status = IDEMIP_OK;
}

// RFC 1122 sec 3.3.1.6: "A manual method of entering this configuration data MUST be provided."
void idemip_ip4_config_assign(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4ConfigIo *const io = CONF_IO(work);
    const Ip4ConfigAddrArgs args = io->addr_args;
    if (!conf_begin(work, args.now_ms, 0u) || args.addr == 0u)
    {
        return;
    }
    ConfCtx *const ctx = CONF_CTX(work);
    embed_u8 index = conf_find(work, args.addr);
    const embed_bool there = (embed_bool)(index != CONF_NONE && args.first == (index == CONF_FIRST));
    const embed_bool moves = (embed_bool)(index != CONF_NONE && !there);
    if (moves)
    {
        return; // the caller removes the address from its place first
    }
    if (!there && args.first)
    {
        index = CONF_FIRST;
    }
    const embed_bool room = (embed_bool)(conf_places(work) + 1u < IDEMIP_IP4_ADDRESSES);
    for (embed_u8 i = CONF_MORE; i < CONF_ROWS; i++)
    {
        index = (index == CONF_NONE && room && CONF_ROW_AT(work, i)->state == CONF_FREE) ? i : index;
    }
    if (index == CONF_NONE)
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    ConfRow *const row = CONF_ROW_AT(work, index);
    if (there && row->state != CONF_FAILED)
    {
        const ConfRow before = *row;
        row->netmask = args.netmask;
        row->gw = args.first ? args.gw : 0u;
        if (row->state == CONF_USED && !conf_put(work, index))
        {
            *row = before;
            return;
        }
        conf_neighbors(work);
        io->status = IDEMIP_OK;
        return;
    }
    if (index == CONF_FIRST)
    {
        conf_end(work, CONF_FIRST, CONF_FREE);
#if IDEMIP_ENABLE_UDP
        if (ctx->cfg.dhcp4 != EMBED_NULL)
        {
            Dhcp4.stop(ctx->cfg.dhcp4);
        }
        ctx->lease.msg_len = 0u;
        conf_forget(ctx);
#endif
        ctx->fixed = EMBED_TRUE;
    }
    const ConfRow with = {
        .addr = args.addr, .netmask = args.netmask, .gw = args.first ? args.gw : 0u, .defense = args.defense};
    conf_set(work, index, &with);
    io->status = IDEMIP_OK;
}

void idemip_ip4_config_remove(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4ConfigIo *const io = CONF_IO(work);
    if (!conf_begin(work, io->addr_args.now_ms, 0u) || io->addr_args.addr == 0u)
    {
        return;
    }
    const embed_u8 index = conf_find(work, io->addr_args.addr);
    if (index == CONF_NONE)
    {
        return;
    }
    conf_end(work, index, CONF_FREE);
    if (index == CONF_FIRST)
    {
        ConfCtx *const ctx = CONF_CTX(work);
        ctx->fixed = EMBED_FALSE;
        ctx->since_ms = ctx->now_ms;
#if IDEMIP_ENABLE_UDP
        // The client goes on to a lease, with nothing of the address that left.
        if (ctx->cfg.dhcp4 != EMBED_NULL)
        {
            Dhcp4.stop(ctx->cfg.dhcp4);
        }
        ctx->lease.msg_len = 0u;
        conf_forget(ctx);
#endif
    }
    io->status = IDEMIP_OK;
}

#if IDEMIP_ENABLE_UDP

void idemip_ip4_config_release(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4ConfigIo *const io = CONF_IO(work);
    if (!conf_begin(work, io->tick_args.now_ms, io->tick_args.rand) || CONF_CTX(work)->cfg.dhcp4 == EMBED_NULL)
    {
        return;
    }
    ConfCtx *const ctx = CONF_CTX(work);
    // RFC 2131 sec 4.4.6: "the correct operation of DHCP does not depend on the transmission of DHCPRELEASE messages",
    // so one that finds no room in the send path does not wait.
    Dhcp4.release(ctx->cfg.dhcp4);
    if (IDEMIP_DHCP4_IO(ctx->cfg.dhcp4)->status == IDEMIP_OK)
    {
        (void)conf_build(work);
    }
    Dhcp4.stop(ctx->cfg.dhcp4);
    ctx->lease.msg_len = 0u;
    ctx->lease.remembered = 0u;
    ctx->lease.off = EMBED_TRUE;
    ctx->lease.informs = EMBED_FALSE;
    if (!ctx->fixed)
    {
        conf_end(work, CONF_FIRST, CONF_FREE);
    }
    io->status = IDEMIP_OK;
}

void idemip_ip4_config_request(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4ConfigIo *const io = CONF_IO(work);
    if (conf_begin(work, io->tick_args.now_ms, io->tick_args.rand) && CONF_CTX(work)->cfg.dhcp4 != EMBED_NULL)
    {
        CONF_CTX(work)->lease.off = EMBED_FALSE;
        io->status = IDEMIP_OK;
    }
}

#if IDEMIP_ENABLE_DHCP4_INFORM
// RFC 2131 sec 3.4: "If a client has obtained a network address through some other means (e.g., manual configuration),
// it may use a DHCPINFORM request message to obtain other local configuration parameters."
void idemip_ip4_config_inform(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4ConfigIo *const io = CONF_IO(work);
    if (conf_begin(work, io->tick_args.now_ms, io->tick_args.rand) && CONF_CTX(work)->cfg.dhcp4 != EMBED_NULL)
    {
        CONF_CTX(work)->lease.informs = EMBED_TRUE;
        CONF_CTX(work)->lease.informed = EMBED_FALSE;
        io->status = IDEMIP_OK;
    }
}
#endif

void idemip_ip4_config_dhcp_in(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4ConfigIo *const io = CONF_IO(work);
    const Ip4ConfigDhcpArgs *const args = &io->dhcp_args;
    if (!conf_begin(work, args->now_ms, args->rand) || !CONF_CTX(work)->up)
    {
        return;
    }
    ConfCtx *const ctx = CONF_CTX(work);
#if IDEMIP_ENABLE_DHCP4_INFORM
    const embed_bool informed = conf_asks(work);
#else
    const embed_bool informed = EMBED_FALSE;
#endif
    if (!informed && !conf_leases(ctx))
    {
        return;
    }
    Dhcp4Io *const dhcp = IDEMIP_DHCP4_IO(ctx->cfg.dhcp4);
    dhcp->input_args = (Dhcp4InputArgs){
        .msg = args->msg, .len = args->len, .src = args->src, .rand = conf_random(work), .unicast = args->unicast};
    Dhcp4.input(ctx->cfg.dhcp4);
    if (dhcp->status != IDEMIP_OK)
    {
        return;
    }
    if (dhcp->msg_type == (embed_u8)IDEMIP_DHCP4_ACK && (informed || conf_has_lease(dhcp)))
    {
        // The routes of each DHCPACK take the place of those before it.
        conf_route(work, EMBED_FALSE);
        // Explicit cast narrows the count, which IDEMIP_DHCP4_ROUTE_MAX bounds.
        ctx->lease.route_count = (embed_u8)dhcp->route_count;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = conf_routes(work), .src = dhcp->routes,
                   .bytes = (embed_word)dhcp->route_count * EMBED_SIZEOF(Dhcp4Route));
#if IDEMIP_RUNS_RESOLVER
        // Explicit cast narrows the count, which IDEMIP_DHCP4_DNS_MAX bounds.
        ctx->lease.dns_count = (embed_u8)dhcp->dns_count;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ctx->lease.dns, .src = dhcp->dns,
                   .bytes = EMBED_SIZEOF(ctx->lease.dns));
#endif
#if IDEMIP_RUNS_SIXRD_IF
        ctx->lease.sixrd = dhcp->sixrd;
        ctx->lease.sixrd_given = dhcp->sixrd_given;
        ctx->lease.sixrd_s = informed ? 0u : dhcp->lease_s;
        ctx->lease.sixrd_ms = ctx->now_ms;
#endif
        conf_tell(work, IDEMIP_IP4_CONFIG_EV_LEASE);
    }
    // The address, the mask and the router of a static address stay as its user gave them.
    if (!informed)
    {
        (void)conf_follow(work);
    }
    if (CONF_ROW_AT(work, CONF_FIRST)->state == CONF_USED)
    {
        conf_route(work, EMBED_TRUE);
        conf_servers(work, EMBED_TRUE);
        conf_tunnel(work, EMBED_TRUE);
    }
    io->status = IDEMIP_OK;
}

#endif // IDEMIP_ENABLE_UDP

#if IDEMIP_ENABLE_IRDP_HOST || IDEMIP_ENABLE_IRDP_ROUTER

// RFC 1256 sec 5.2 and sec 5.3, over the default router list.
//
// RFC 1256 sec 2: "it must discover the address of at least one operational router on that subnet."
static IdemIpStatus conf_hear(embed_u8 *work, const Ip4ConfigRouterArgs *args)
{
#if IDEMIP_ENABLE_IRDP_HOST
    embed_u8 *const unit = CONF_CTX(work)->cfg.irdp_host;
    if (unit != EMBED_NULL)
    {
        IrdpHostIo *const list = conf_routers(work);
        list->receive_args = (IrdpHostReceiveArgs){.msg = args->msg, .len = args->len};
        IrdpHost.receive(unit);
        const IdemIpStatus status = list->status;
        (void)conf_defaults(work);
        return status;
    }
#endif
    (void)work;
    (void)args;
    return IDEMIP_ERR;
}

// RFC 1256 sec 4.2 and sec 4.3, over the router. A solicitation by broadcast to a router that has a multicast "should
// be logged for possible corrective action by the network administrator."
static IdemIpStatus conf_solicited(embed_u8 *work, const Ip4ConfigRouterArgs *args)
{
#if IDEMIP_ENABLE_IRDP_ROUTER
    embed_u8 *const unit = CONF_CTX(work)->cfg.irdp_router;
    if (unit != EMBED_NULL)
    {
        IrdpRouterIo *const router = conf_router(work);
        router->solicit_args =
            (IrdpRouterSolicitArgs){.msg = args->msg, .len = args->len, .src = args->src, .dst = args->dst};
        IrdpRouter.solicit(unit);
        conf_tell(work, router->mismatch ? IDEMIP_IP4_CONFIG_EV_MISMATCH : 0u);
        return router->status;
    }
#endif
    (void)work;
    (void)args;
    return IDEMIP_ERR;
}

// RFC 1256 sec 5.2: "A host must silently discard any received Router Solicitation messages."
void idemip_ip4_config_router_in(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4ConfigIo *const io = CONF_IO(work);
    const Ip4ConfigRouterArgs args = io->router_args;
    if (!conf_begin(work, args.now_ms, 0u) || args.msg == EMBED_NULL || args.len < IDEMIP_IRDP_HDR_LEN)
    {
        return;
    }
    io->status = (args.msg[0] == IDEMIP_IRDP_SOLICITATION) ? conf_solicited(work, &args) : conf_hear(work, &args);
}

#endif

#if IDEMIP_ENABLE_IRDP_ROUTER

void idemip_ip4_config_advertise(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4ConfigIo *const io = CONF_IO(work);
    if (!conf_begin(work, io->tick_args.now_ms, io->tick_args.rand) || CONF_CTX(work)->cfg.irdp_router == EMBED_NULL)
    {
        return;
    }
    if (conf_router(work)->state == IDEMIP_IRDP_CEASING)
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    // With no address yet, the start comes with the first one.
    CONF_CTX(work)->router.on = EMBED_TRUE;
    IrdpRouter.start(CONF_CTX(work)->cfg.irdp_router);
    io->status = IDEMIP_OK;
}

void idemip_ip4_config_cease(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4ConfigIo *const io = CONF_IO(work);
    if (!conf_begin(work, io->tick_args.now_ms, io->tick_args.rand) || CONF_CTX(work)->cfg.irdp_router == EMBED_NULL)
    {
        return;
    }
    CONF_CTX(work)->router.on = EMBED_FALSE;
    (void)conf_router(work);
    IrdpRouter.stop(CONF_CTX(work)->cfg.irdp_router);
    io->status = IDEMIP_OK;
}

#endif // IDEMIP_ENABLE_IRDP_ROUTER

// RFC 5227 sec 2.1.1 and sec 2.4: each ARP packet goes past the machine of each address.
void idemip_ip4_config_arp_in(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4ConfigIo *const io = CONF_IO(work);
    const Ip4ConfigArpArgs args = io->arp_args;
    if (!conf_begin(work, args.now_ms, args.rand) || args.packet == EMBED_NULL)
    {
        return;
    }
    io->status = IDEMIP_OK;
    for (embed_u8 i = 0u; i < CONF_ROWS; i++)
    {
        const ConfState state = CONF_ROW_AT(work, i)->state;
        AcdIo *const acd = IDEMIP_ACD_IO(CONF_ACD_AT(work, i));
        if (state != CONF_TESTING && state != CONF_USED)
        {
            continue;
        }
        acd->arp_in_args = (AcdArpInArgs){.packet = args.packet, .now_ms = args.now_ms, .rand = conf_random(work)};
        Acd.arp_in(CONF_ACD_AT(work, i));
        if (acd->status != IDEMIP_OK)
        {
            io->status = IDEMIP_ERR;
            return;
        }
        conf_read(work, i);
    }
}

void idemip_ip4_config_tick(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4ConfigIo *const io = CONF_IO(work);
    if (conf_begin(work, io->tick_args.now_ms, io->tick_args.rand))
    {
        io->status = conf_step(work) ? IDEMIP_OK : IDEMIP_BUSY;
    }
}

// The time to the next step of the rows.
static embed_u32 conf_until_rows(embed_u8 *work)
{
    const embed_u32 now = CONF_CTX(work)->now_ms;
    embed_u32 until = IDEMIP_TIMEOUT_FOREVER;
    for (embed_u8 i = 0u; i < CONF_ROWS; i++)
    {
        const ConfRow *const row = CONF_ROW_AT(work, i);
        if (row->owed != CONF_OWES_NONE)
        {
            return 0u;
        }
        if (row->state == CONF_HELD)
        {
            until = ms.sooner(until, now, row->at_ms);
        }
        if (conf_timed(work, i))
        {
            until = ms.sooner(until, now, IDEMIP_ACD_IO(CONF_ACD_AT(work, i))->deadline_ms);
        }
    }
    return until;
}

// The time to the next step of the link-local address.
static embed_u32 conf_until_local(embed_u8 *work)
{
    const ConfCtx *const ctx = CONF_CTX(work);
    if (ctx->cfg.autoip == EMBED_NULL)
    {
        return IDEMIP_TIMEOUT_FOREVER;
    }
    const AutoIpIo *const local = IDEMIP_AUTOIP_IO(ctx->cfg.autoip);
    const embed_bool off = (embed_bool)(local->state == IDEMIP_AUTOIP_STATE_OFF);
    if (CONF_ROW_AT(work, CONF_FIRST)->state == CONF_USED)
    {
        const embed_bool stays = (embed_bool)(ctx->keeping && CONF_ROW_AT(work, CONF_LOCAL)->state == CONF_USED);
        const embed_u32 end = stays ? ctx->keep_ms : ctx->now_ms;
        return off ? IDEMIP_TIMEOUT_FOREVER : ms.sooner(IDEMIP_TIMEOUT_FOREVER, ctx->now_ms, end);
    }
    if (off)
    {
        const embed_u32 start = ctx->since_ms + conf_patience(ctx);
        return conf_has_place(work) ? ms.sooner(IDEMIP_TIMEOUT_FOREVER, ctx->now_ms, start) : IDEMIP_TIMEOUT_FOREVER;
    }
    return (CONF_ROW_AT(work, CONF_LOCAL)->state == CONF_FREE)
               ? ms.sooner(IDEMIP_TIMEOUT_FOREVER, ctx->now_ms, local->deadline_ms)
               : IDEMIP_TIMEOUT_FOREVER;
}

#if IDEMIP_ENABLE_UDP
// The time to the next step of the DHCP client. In INIT, no wait is the time of a start.
static embed_u32 conf_until_dhcp(embed_u8 *work)
{
    const ConfCtx *const ctx = CONF_CTX(work);
    if (ctx->lease.msg_len != 0u)
    {
        return 0u;
    }
#if IDEMIP_ENABLE_DHCP4_INFORM
    const embed_bool informs = conf_asks(work);
#else
    const embed_bool informs = EMBED_FALSE;
#endif
    if (!informs && !conf_leases(ctx))
    {
        return IDEMIP_TIMEOUT_FOREVER;
    }
    if (informs && !ctx->lease.informed)
    {
        return 0u;
    }
    Dhcp4Io *const dhcp = IDEMIP_DHCP4_IO(ctx->cfg.dhcp4);
    dhcp->tick_args.now_ms = ctx->now_ms;
    Dhcp4.wait(ctx->cfg.dhcp4);
    const embed_bool starts =
        (embed_bool)(!informs && dhcp->state == IDEMIP_DHCP4_INIT && dhcp->until_ms == IDEMIP_TIMEOUT_FOREVER);
    return starts ? 0u : dhcp->until_ms;
}
#endif

#if IDEMIP_ENABLE_IRDP_ROUTER
// The time to the next message of the router.
static embed_u32 conf_until_advert(embed_u8 *work)
{
    const ConfCtx *const ctx = CONF_CTX(work);
    if (ctx->cfg.irdp_router == EMBED_NULL)
    {
        return IDEMIP_TIMEOUT_FOREVER;
    }
    const IrdpRouterIo *const router = conf_router(work);
    IrdpRouter.wait(ctx->cfg.irdp_router);
    return (ctx->router.len != 0u) ? 0u : router->until_ms;
}
#endif

// The time to the next change of the link or of the groups.
static embed_bool conf_changed(embed_u8 *work)
{
#if IDEMIP_ENABLE_IRDP_ROUTER
    if (conf_group_due(CONF_CTX(work)))
    {
        return EMBED_TRUE;
    }
#endif
    return (embed_bool)(conf_link(work) != CONF_CTX(work)->up);
}

void idemip_ip4_config_wait(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4ConfigIo *const io = CONF_IO(work);
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (!conf_begin(work, io->tick_args.now_ms, 0u))
    {
        return;
    }
    io->status = IDEMIP_OK;
    if (conf_changed(work))
    {
        io->until_ms = 0u;
        return;
    }
    if (!CONF_CTX(work)->up)
    {
        return;
    }
    const embed_u32 rows = conf_until_rows(work);
    const embed_u32 local = conf_until_local(work);
    io->until_ms = (rows < local) ? rows : local;
#if IDEMIP_ENABLE_IRDP_HOST
    if (CONF_CTX(work)->cfg.irdp_host != EMBED_NULL)
    {
        const IrdpHostIo *const list = conf_routers(work);
        IrdpHost.wait(CONF_CTX(work)->cfg.irdp_host);
        const embed_u32 routers = (CONF_CTX(work)->host.dst != 0u) ? 0u : list->until_ms;
        io->until_ms = (routers < io->until_ms) ? routers : io->until_ms;
    }
#endif
#if IDEMIP_ENABLE_IRDP_ROUTER
    const embed_u32 advert = conf_until_advert(work);
    io->until_ms = (advert < io->until_ms) ? advert : io->until_ms;
#endif
#if IDEMIP_ENABLE_UDP
    const embed_u32 lease = conf_until_dhcp(work);
    io->until_ms = (lease < io->until_ms) ? lease : io->until_ms;
#endif
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_IP4_CONFIG
