// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip6_config.c
 * @brief The DHCPv6 client of one interface: when it runs, its messages, and the address that it gets.
 *
 * conf6_choose reads the routers, the client and the interface, and it names the one step that is due. The tick does
 * that step, and the wait is 0 for as long as there is one. dhcp6.h has the exchanges and their times.
 */

#include "src/netif/ip6_config.h"

#if IDEMIP_RUNS_IP6_CONFIG

#include "src/core/output.h"
#include "src/dns/resolver.h"
#include "src/ip/ip6_addr.h"
#include "src/ip/ipv6.h"
#include "src/ms.h"
#include "src/nd/nd6.h"
#include "src/nd/ndp.h"
#include "src/nd/pd_preferred.h"
#include "src/netif/ip6_subnets.h"
#include "src/netif/netif.h"
#include "src/udp/udp.h"
#include "src/udp/udp_defines.h"

EMBED_BEGIN_DECLS

// The mark that clear leaves in the context.
#define CONF6_READY 0x49364346u

// The states of the client with a lease that a Reply gave, one bit each.
#define CONF6_BIT(state_) (1u << (unsigned)(state_))
#define CONF6_USED                                                                                                     \
    (CONF6_BIT(IDEMIP_DHCP6_BOUND) | CONF6_BIT(IDEMIP_DHCP6_RENEWING) | CONF6_BIT(IDEMIP_DHCP6_REBINDING))
// A client with a lease asks for its configuration alone where a Reconfigure told it to. One with no lease has no
// address and no prefix in that state, so nothing reads the bit for it.
#define CONF6_LEASED (CONF6_USED | CONF6_BIT(IDEMIP_DHCP6_CONFIRMING) | CONF6_BIT(IDEMIP_DHCP6_INFO_REQUESTING))

// The step that is due.
EMBED_ENUM_BYTE(Conf6Step, CONF6_NOTHING = 0,
                CONF6_DECLINE, // another node has the address
                CONF6_START,   // the client starts, or it starts again for leases
                CONF6_WIDEN,   // the client also asks for the other association
                CONF6_ASK,     // the Renew that asks for it
                CONF6_HOLD,    // no router has the P flag any more
                CONF6_REBIND,  // the list of the prefixes with the P flag changed
                CONF6_REFRESH, // the prefixes of the link changed
                CONF6_TELL,    // the server has an old link-local address of the client
                CONF6_NOTE,    // a change that has no exchange
);

// What the node takes from a server now.
typedef struct
{
    embed_bool address;
    embed_bool prefix;
    embed_bool other;
} Conf6Want;

typedef struct
{
    Ip6ConfigBindArgs cfg;
    IdemIpDhcp6Cfg mode; // what the client reads: the configuration, with the associations that it asks for now
    embed_u32 ready;
    embed_u32 now_ms;    // the clock of the call that runs
    embed_u32 pool[2];   // the state of the random words
    embed_u32 asked_ms;  // the time of the last exchange that this unit started
    embed_u16 msg_len;   // the octets of the message that waits, or 0
    embed_bool up;       // the interface can send, and its link-local address is in use
    embed_bool off;      // release ran, and no request
    embed_bool held;     // the client renews nothing (RFC 9762 sec 7.1)
    embed_bool lacks;    // the client has not asked for the association of a CONF6_WIDEN yet
    embed_bool check;    // the interface came up, and no server said yet that the leases suit the link
    embed_bool leased;   // addr is the address of the lease
    embed_bool assigned; // the interface has it
    embed_bool fresh;    // the address has lifetimes that the interface does not know yet
    embed_u8 prefixes;   // the delegated prefixes at the last look
    embed_u8 links;      // NdpIo::links at the last exchange
    embed_u8 delegates;  // NdpIo::delegates at the last one
    embed_u8 addr[IDEMIP_IP6_ADDR_LEN];
#if IDEMIP_ENABLE_DHCP6_RECONFIGURE
    embed_u8 local[IDEMIP_IP6_ADDR_LEN]; // the source of the last message that a server keeps an address of
#endif
} Conf6Ctx;

IDEMIP_ASSERT_REGION(IDEMIP_IP6_CONFIG_OFF_CTX, EMBED_SIZEOF(Conf6Ctx), IDEMIP_IP6_CONFIG_OFF_MSG,
                     "ip6_config's context");
EMBED_STATIC_ASSERT(IDEMIP_IP6_CONFIG_MSG_BYTES >= IDEMIP_UDP_HDR_LEN + IDEMIP_DHCP6_MSG_SEND_MAX,
                    "IDEMIP_IP6_CONFIG_MSG_BYTES must hold the longest message of dhcp6 and its UDP header");
EMBED_STATIC_ASSERT(IDEMIP_IP6_CONFIG_OFF_END <= IDEMIP_IP6_CONFIG_BORROW,
                    "IDEMIP_IP6_CONFIG_BORROW is short of the map - raise IDEMIP_IP6_CONFIG_CTX_BYTES");

#define CONF6_IO(w) IDEMIP_IP6_CONFIG_IO(w)
#define CONF6_CTX(w) ((Conf6Ctx *)(void *)((w) + IDEMIP_IP6_CONFIG_OFF_CTX))
#define CONF6_STATE_BYTES ((embed_word)IDEMIP_IP6_CONFIG_OFF_END - (embed_word)IDEMIP_IP6_CONFIG_OFF_CTX)

// --- the call ------------------------------------------------------------------

// The next random word. Each call gives one word, and a call can need more than one, so the pool makes them from it.
static embed_u32 conf6_random(embed_u8 *work)
{
    embed_u32 *const pool = CONF6_CTX(work)->pool;
    pool[0] += 0x9E3779B9u;
    embed_u32 word = pool[0] ^ pool[1];
    word = (word ^ (word >> 16)) * 0x85EBCA6Bu;
    word = (word ^ (word >> 13)) * 0xC2B2AE35u;
    word ^= word >> 16;
    pool[1] = ((pool[1] << 7) | (pool[1] >> 25)) ^ word;
    return word;
}

static embed_bool conf6_begin(embed_u8 *work, embed_u32 now_ms, embed_u32 rand)
{
    Conf6Ctx *const ctx = CONF6_CTX(work);
    CONF6_IO(work)->status = IDEMIP_ERR;
    if (ctx->ready != CONF6_READY || ctx->cfg.ndp == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    ctx->now_ms = now_ms;
    ctx->pool[1] ^= rand;
    return EMBED_TRUE;
}

static void conf6_tell(embed_u8 *work, embed_u8 event)
{
    CONF6_IO(work)->events |= event;
}

// --- the units -----------------------------------------------------------------

static Dhcp6Io *conf6_client(embed_u8 *work)
{
    return IDEMIP_DHCP6_IO(CONF6_CTX(work)->cfg.dhcp6);
}

static const NdpBindArgs *conf6_interface(embed_u8 *work)
{
    return &IDEMIP_NDP_IO(CONF6_CTX(work)->cfg.ndp)->bind_args;
}

// The servers of a Reply (RFC 3646 sec 3) go to the resolver. They leave it with the link, and with a release.
//
// RFC 6333 sec 4.3: "A directly connected DS-Lite device SHOULD send its DNS requests over IPv6 to the IPv6 DNS server
// it has been configured to use."
static void conf6_servers(embed_u8 *work, const embed_u8 *addrs, embed_u8 count)
{
#if IDEMIP_RUNS_RESOLVER
    embed_u8 *const unit = CONF6_CTX(work)->cfg.resolver;
    if (unit != EMBED_NULL)
    {
        IDEMIP_RESOLVER_IO(unit)->learn_args = (ResolverLearnArgs){.addrs = addrs,
                                                                   .count = count,
                                                                   .netif = conf6_interface(work)->index,
                                                                   .source = IDEMIP_RESOLVER_DHCP,
                                                                   .ipv6 = EMBED_TRUE};
        Resolver.learn(unit);
    }
#else
    (void)work;
    (void)addrs;
    (void)count;
#endif
}

// The name of the AFTR that a Reply has goes to the tunnel. It leaves it with the link, and with a release.
//
// RFC 7084 sec 4.4.2: "The CE router MUST support configuration of DS-Lite via the DS-Lite DHCPv6 option [RFC6334]."
// RFC 6333 sec 5.4: "In order to guarantee interoperability, a B4 element SHOULD implement the DHCPv6 option defined in
// [RFC6334]."
static void conf6_aftr(embed_u8 *work, const embed_u8 *name, embed_u8 len)
{
#if IDEMIP_RUNS_DSLITE_IF
    embed_u8 *const unit = CONF6_CTX(work)->cfg.dslite;
    if (unit != EMBED_NULL)
    {
        IDEMIP_DSLITE_IF_IO(unit)->tick_args.now_ms = CONF6_CTX(work)->now_ms;
        IDEMIP_DSLITE_IF_IO(unit)->learn_args = (DsliteIfLearnArgs){.name = name, .len = len};
        DsliteIf.learn(unit);
    }
#else
    (void)work;
    (void)name;
    (void)len;
#endif
}

// One step of the tunnel.
static embed_bool conf6_tunnel(embed_u8 *work)
{
#if IDEMIP_RUNS_DSLITE_IF
    embed_u8 *const unit = CONF6_CTX(work)->cfg.dslite;
    if (unit == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    IDEMIP_DSLITE_IF_IO(unit)->tick_args =
        (DsliteIfTickArgs){.now_ms = CONF6_CTX(work)->now_ms, .rand = conf6_random(work)};
    DsliteIf.tick(unit);
    return (embed_bool)(IDEMIP_DSLITE_IF_IO(unit)->status == IDEMIP_OK);
#else
    (void)work;
    return EMBED_FALSE;
#endif
}

// The delegated prefixes go to the unit that has the subnets of the node. They stay there while the link is down: RFC
// 7084 sec 4.3 L-3 has this router advertise them "independent of having or not having IPv6 connectivity on the WAN
// interface".
static void conf6_subnets(embed_u8 *work, embed_u8 count, embed_bool renewed)
{
#if IDEMIP_RUNS_IP6_SUBNETS
    const Conf6Ctx *const ctx = CONF6_CTX(work);
    if (ctx->cfg.subnets != EMBED_NULL)
    {
        IDEMIP_IP6_SUBNETS_IO(ctx->cfg.subnets)->learn_args =
            (Ip6SubnetsLearnArgs){.prefixes = conf6_client(work)->prefixes,
                                  .now_ms = ctx->now_ms,
                                  .count = count,
                                  .netif = conf6_interface(work)->index,
                                  .renewed = renewed};
        Ip6Subnets.learn(ctx->cfg.subnets);
    }
#else
    (void)work;
    (void)count;
    (void)renewed;
#endif
}

static embed_bool conf6_in(const Dhcp6Io *dhcp, unsigned states)
{
    return (embed_bool)((CONF6_BIT(dhcp->state) & states) != 0u);
}

// The clock of the client. It sees each wrap of the clock of the caller, since no wait is longer than half of one.
static void conf6_sync(embed_u8 *work)
{
    conf6_client(work)->tick_args.now_ms = CONF6_CTX(work)->now_ms;
    Dhcp6.wait(CONF6_CTX(work)->cfg.dhcp6);
}

// The link-local address, or null for an interface that cannot send from it. RFC 9915 sec 5: "The client uses a
// link-local source address or addresses determined through other mechanisms for transmitting and receiving DHCP
// messages." So the client has the address of this link at each message, and it waits for the test of that address.
//
// RFC 9915 sec 18.2.7: "The client MUST NOT use any of the addresses it is releasing as the source address in the
// Release message or in any subsequently transmitted message."
// RFC 9915 sec 18.2.8: "The client MUST NOT use any of the addresses it is declining as the source address in the
// Decline message or in any subsequently transmitted message."
static const embed_u8 *conf6_local(embed_u8 *work)
{
    const embed_u16 both = (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP);
    const NdpBindArgs *const interface = conf6_interface(work);
    NetifIo *const nf = IDEMIP_NETIF_IO(interface->netif);
    nf->if_args.index = interface->index;
    Netif.get(interface->netif);
    if (nf->status != IDEMIP_OK || (nf->flags & both) != both)
    {
        return EMBED_NULL;
    }
    embed_u8 *const ndp = CONF6_CTX(work)->cfg.ndp;
    NdpIo *const io = IDEMIP_NDP_IO(ndp);
    io->addr_args = (NdpAddrArgs){.addr = EMBED_NULL, .now_ms = CONF6_CTX(work)->now_ms};
    Ndp.find(ndp);
    return (io->status == IDEMIP_OK) ? io->found : EMBED_NULL;
}

// The delegated prefixes that the client has. Those of a Request are offered only.
static embed_u8 conf6_prefixes(const Dhcp6Io *dhcp)
{
#if IDEMIP_ENABLE_DHCP6_PD
    return conf6_in(dhcp, CONF6_LEASED | CONF6_BIT(IDEMIP_DHCP6_DECLINING)) ? dhcp->prefix_count : 0u;
#else
    (void)dhcp;
    return 0u;
#endif
}

// Those, and the ones that the last message ended. RFC 9096 sec 3.5 has the router tell its hosts of each.
static embed_u8 conf6_named_prefixes(const Dhcp6Io *dhcp)
{
#if IDEMIP_ENABLE_DHCP6_PD
    const embed_bool offered = (embed_bool)(dhcp->prefix_count != 0u && conf6_prefixes(dhcp) == 0u);
    // Explicit cast narrows the count, IDEMIP_DHCP6_PD_MAX at most.
    return offered ? 0u : (embed_u8)(dhcp->prefix_count + dhcp->ended_count);
#else
    (void)dhcp;
    return 0u;
#endif
}

// RFC 4862 sec 5.5.3 (d) has an identifier of 64 bits behind the prefix of an address.
#define CONF6_SLAAC_BITS 64u

// The length of the prefix that the client asks for: the one of a person, else the one that the interfaces of the node
// need, else the one of one link.
//
// RFC 7084 sec 4.2: "and SHOULD be configurable to ask for more."
// RFC 9762 sec 7.1: "it MUST use the prefix length hint (Section 18.2.4 of [RFC8415]) to request a prefix that is short
// enough to form addresses via SLAAC."
static embed_u8 conf6_hint(embed_u8 *work)
{
    const Ip6ConfigBindArgs *const cfg = &CONF6_CTX(work)->cfg;
    embed_u8 hint = cfg->cfg->pd_hint_len;
#if IDEMIP_RUNS_IP6_SUBNETS
    if (hint == 0u && cfg->subnets != EMBED_NULL)
    {
        hint = IDEMIP_IP6_SUBNETS_IO(cfg->subnets)->hint_len;
    }
#endif
    return (hint == 0u || hint > CONF6_SLAAC_BITS) ? (embed_u8)CONF6_SLAAC_BITS : hint;
}

// A router has a prefix with the P flag. RFC 9762 sec 7.1: "the client SHOULD start requesting prefixes via DHCPv6
// prefix delegation".
static embed_bool conf6_listed(embed_u8 *work)
{
#if IDEMIP_ENABLE_DHCP6_PD && IDEMIP_ENABLE_PD_PREFERRED
    embed_u8 *const list = conf6_interface(work)->pd_preferred;
    return (embed_bool)(list != EMBED_NULL && IDEMIP_PD_PREFERRED_IO(list)->prefixes != 0u);
#else
    (void)work;
    return EMBED_FALSE;
#endif
}

// Each prefix of the routers has the P flag, so the addresses of this node come from its own prefix. RFC 9762 sec 7.1:
// the client "MAY continue to use addresses that are already configured."
//
// RFC 9762 sec 7.1: "the client SHOULD NOT request individual IPv6 addresses from DHCPv6"
static embed_bool conf6_delegates_all(embed_u8 *work)
{
#if IDEMIP_ENABLE_DHCP6_PD && IDEMIP_ENABLE_PD_PREFERRED
    return (embed_bool)(conf6_listed(work) && !IDEMIP_PD_PREFERRED_IO(conf6_interface(work)->pd_preferred)->plain);
#else
    (void)work;
    return EMBED_FALSE;
#endif
}

// RFC 4861 sec 4.2 has the M flag and the O flag. The terms are flags, so the bitwise form is the same truth with no
// branch for each one.
//
// RFC 7084 sec 4.2: "the IPv6 CE router MUST do DHCPv6 address assignment (request an IA_NA option)."
// RFC 7084 sec 4.2: "By default, the IPv6 CE router MUST initiate DHCPv6 prefix delegation when either the M or O flags
// are set to 1 in a received Router Advertisement (RA) message."
// RFC 7084 sec 4.2: "When the router is attached to the WAN interface link, it MUST act as an IPv6 host for the
// purposes of stateless [RFC4862] or stateful [RFC3315] interface address assignment."
// RFC 9762 sec 7.3: "The absence of any PIOs with the P bit does not carry any kind of signal to the opposite and MUST
// NOT be processed to mean that DHCPv6-PD is absent."
// RFC 9762 sec 7.3: "MUST NOT disable DHCPv6-PD on the absence of PIOs with the P bit set."
static Conf6Want conf6_want(embed_u8 *work)
{
    const Ip6ConfigBindArgs *const cfg = &CONF6_CTX(work)->cfg;
    embed_u8 *const cache = conf6_interface(work)->nd6;
    Nd6.params_get(cache);
    const unsigned managed = (IDEMIP_ND6_IO(cache)->managed && !conf6_delegates_all(work)) ? 1u : 0u;
    const unsigned flagged = IDEMIP_ND6_IO(cache)->managed ? 1u : 0u;
    const unsigned always = cfg->always ? 1u : 0u;
    const unsigned stateless = cfg->cfg->stateless ? 1u : 0u;
    const unsigned delegation = cfg->cfg->prefix_delegation ? 1u : 0u;
    const unsigned only = cfg->cfg->prefix_only ? 1u : 0u;
    const unsigned listed = conf6_listed(work) ? 1u : 0u;
    const unsigned other = IDEMIP_ND6_IO(cache)->other ? 1u : 0u;
    return (Conf6Want){.address = (embed_bool)(((managed | (always & ~stateless)) & ~only & 1u) != 0u),
                       .prefix = (embed_bool)((listed | (delegation & (flagged | other | always))) != 0u),
                       .other = (embed_bool)((other | (always & stateless)) != 0u)};
}

// --- the messages --------------------------------------------------------------

// A message that finds no room in the send path waits here for the next tick.
//
// RFC 9915 sec 17.1: "it SHOULD send the message through the interface for which configuration information (including
// the addresses) is being requested."
// RFC 9915 sec 17.2: "it SHOULD be sent on the interface associated with the upstream router"
static embed_bool conf6_send(embed_u8 *work)
{
    Conf6Ctx *const ctx = CONF6_CTX(work);
    const NdpBindArgs *const interface = conf6_interface(work);
    OutputIo *const out = IDEMIP_OUTPUT_IO(interface->output);
    if (ctx->msg_len == 0u)
    {
        return EMBED_FALSE;
    }
    out->now_ms = ctx->now_ms;
    out->send6_args = (OutputSend6Args){.payload = work + IDEMIP_IP6_CONFIG_OFF_MSG,
                                        .dst = conf6_client(work)->dst,
                                        .src = conf6_local(work),
                                        .payload_len = ctx->msg_len,
                                        .proto = IDEMIP_UDP_PROTO,
                                        .netif = interface->index};
    Output.send6(interface->output);
    if (out->status == IDEMIP_BUSY)
    {
        return EMBED_FALSE;
    }
    ctx->msg_len = 0u;
    return EMBED_TRUE;
}

// The message that the client owes, with its UDP header.
//
// RFC 9915 sec 7.2: "clients MUST send DHCP messages to UDP destination port 547."
// RFC 9915 sec 7.2: "It is RECOMMENDED for clients to send messages from UDP source port 546"
static embed_bool conf6_build(embed_u8 *work)
{
    Conf6Ctx *const ctx = CONF6_CTX(work);
    Dhcp6Io *const dhcp = conf6_client(work);
    embed_u8 *const datagram = work + IDEMIP_IP6_CONFIG_OFF_MSG;
    dhcp->build_args =
        (Dhcp6BuildArgs){.out = datagram + IDEMIP_UDP_HDR_LEN, .cap = IDEMIP_IP6_CONFIG_MSG_BYTES - IDEMIP_UDP_HDR_LEN};
    Dhcp6.build(ctx->cfg.dhcp6);
    if (dhcp->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
#if IDEMIP_ENABLE_DHCP6_RECONFIGURE
    // A server answers a Confirm and changes no binding, so it does not learn the address from one.
    if (datagram[IDEMIP_UDP_HDR_LEN] != (embed_u8)IDEMIP_DHCP6_CONFIRM)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ctx->local, .src = conf6_local(work), .bytes = IDEMIP_IP6_ADDR_LEN);
    }
#endif
    // Explicit cast narrows the length, which IDEMIP_IP6_CONFIG_MSG_BYTES bounds.
    ctx->msg_len = (embed_u16)(dhcp->len + IDEMIP_UDP_HDR_LEN);
    udp_write.build(datagram, dhcp->src_port, dhcp->dst_port, ctx->msg_len);
    // The Checksum of the header is 0 here. RFC 8200 sec 8.1 has a sum of 0 go as all ones, which is 0 less 1.
    const embed_u32 part = idemip_ip6_pseudo_accum(0u, conf6_local(work), dhcp->dst, ctx->msg_len, IDEMIP_UDP_PROTO);
    const embed_u16 sum = idemip_cksum_final(idemip_cksum_accum(part, datagram, ctx->msg_len));
    // Explicit cast narrows the difference back to the width of the field.
    idemip_udp_set_cksum(datagram, (embed_u16)(sum - (unsigned)(sum == 0u)));
    (void)conf6_send(work);
    return EMBED_TRUE;
}

// --- the address ---------------------------------------------------------------

static void conf6_take(embed_u8 *work)
{
    Conf6Ctx *const ctx = CONF6_CTX(work);
    if (ctx->assigned)
    {
        IDEMIP_NDP_IO(ctx->cfg.ndp)->addr_args = (NdpAddrArgs){.addr = ctx->addr, .now_ms = ctx->now_ms};
        Ndp.remove(ctx->cfg.ndp);
        ctx->assigned = EMBED_FALSE;
    }
}

// RFC 9915 sec 18.2.10.1: "The client performs the duplicate address detection before using the received addresses for
// any traffic." ndp.h has that test, and the lifetimes start again for an address that is there.
//
// RFC 9915 sec 18.2.10.1: "The client MUST perform duplicate address detection as per Section 5.4 of [RFC4862]"
// RFC 9915 sec 18.2.10.1: "the client MUST NOT assume that any addresses are reachable on-link as a result of
// receiving"
// RFC 9915 sec 18.2.10.1: "Addresses obtained from an IA Address option MUST NOT be used to form an implicit prefix
// with a length other than 128."
// RFC 9915 sec 21.6: "A client MUST NOT form an implicit prefix with a length other than 128 for this address."
static void conf6_give(embed_u8 *work)
{
    Conf6Ctx *const ctx = CONF6_CTX(work);
    conf6_sync(work);
    const Dhcp6Io *const dhcp = conf6_client(work);
    IDEMIP_NDP_IO(ctx->cfg.ndp)->addr_args = (NdpAddrArgs){
        .addr = ctx->addr, .preferred_s = dhcp->left_preferred_s, .valid_s = dhcp->left_valid_s, .now_ms = ctx->now_ms};
    Ndp.assign(ctx->cfg.ndp);
    ctx->assigned = (embed_bool)(IDEMIP_NDP_IO(ctx->cfg.ndp)->status == IDEMIP_OK);
    conf6_tell(work, ctx->assigned ? 0u : IDEMIP_IP6_CONFIG_EV_FAILED);
}

// The interface has the address of the lease, and no other one of the client.
//
// RFC 9915 sec 18: "The client MUST NOT be using any of the addresses or delegated prefixes for which it tries to
// obtain the bindings by sending the Solicit message."
// RFC 9915 sec 18: "the client MUST stop using the addresses and delegated prefixes for the bindings that it had
// obtained from the previous server"
// RFC 9915 sec 18.2.13: "the client SHOULD stop using any addresses and delegated prefixes for which it has bindings"
static embed_bool conf6_follow(embed_u8 *work)
{
    Conf6Ctx *const ctx = CONF6_CTX(work);
    const Dhcp6Io *const dhcp = conf6_client(work);
    const embed_bool address = (embed_bool)(conf6_in(dhcp, CONF6_LEASED) && dhcp->valid_s != 0u);
    const embed_bool same = (embed_bool)(address && idemip_bytes_eq(ctx->addr, dhcp->addr, IDEMIP_IP6_ADDR_LEN));
    const embed_bool lost = (embed_bool)(ctx->leased && !same);
    const embed_u8 prefixes = conf6_prefixes(dhcp);
    const embed_bool less = (embed_bool)(lost || prefixes < ctx->prefixes);
    // The Confirm, or the Rebind in its place, ended.
    if (ctx->check && !conf6_in(dhcp, CONF6_BIT(IDEMIP_DHCP6_CONFIRMING) | CONF6_BIT(IDEMIP_DHCP6_REBINDING)))
    {
        ctx->check = EMBED_FALSE;
        ctx->fresh = EMBED_TRUE;
    }
    if (lost)
    {
        conf6_take(work);
        ctx->leased = EMBED_FALSE;
    }
    conf6_tell(work, less ? IDEMIP_IP6_CONFIG_EV_REMOVED : 0u);
    if (prefixes != ctx->prefixes)
    {
        conf6_subnets(work, prefixes, EMBED_FALSE);
    }
    ctx->prefixes = prefixes;
    if (address && !ctx->leased)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ctx->addr, .src = dhcp->addr, .bytes = IDEMIP_IP6_ADDR_LEN);
        ctx->leased = EMBED_TRUE;
        ctx->fresh = EMBED_TRUE;
    }
    if (!ctx->leased || !ctx->fresh || ctx->check)
    {
        return less;
    }
    ctx->fresh = EMBED_FALSE;
    conf6_give(work);
    return EMBED_TRUE;
}

// --- the exchanges -------------------------------------------------------------

// The exchange that starts now asks about the prefixes of the link as they are.
static void conf6_note(embed_u8 *work)
{
    Conf6Ctx *const ctx = CONF6_CTX(work);
    const NdpIo *const ndp = IDEMIP_NDP_IO(ctx->cfg.ndp);
    ctx->links = ndp->links;
    ctx->delegates = ndp->delegates;
    ctx->asked_ms = ctx->now_ms;
}

// A client that is IDLE starts for what its configuration has now.
static void conf6_start(embed_u8 *work)
{
    Conf6Ctx *const ctx = CONF6_CTX(work);
    conf6_client(work)->start_args =
        (Dhcp6StartArgs){.xid = conf6_random(work), .now_ms = ctx->now_ms, .rand = conf6_random(work)};
    Dhcp6.start(ctx->cfg.dhcp6);
    ctx->held = EMBED_FALSE;
    ctx->lacks = EMBED_FALSE;
    ctx->check = EMBED_FALSE;
    conf6_note(work);
}

// RFC 9915 sec 18.2.12 has a Confirm for a client that "may have moved to a new link", or a Rebind with a delegated
// prefix held. RFC 7844 sec 4.2 has neither for an anonymous client.
static embed_bool conf6_confirm(embed_u8 *work)
{
    Conf6Ctx *const ctx = CONF6_CTX(work);
    Dhcp6.confirm(ctx->cfg.dhcp6);
    ctx->held = EMBED_FALSE;
    conf6_note(work);
    return (embed_bool)(conf6_client(work)->status == IDEMIP_OK);
}

// RFC 9915 sec 18.2.8, for the address that another node has.
static void conf6_decline(embed_u8 *work)
{
    Conf6Ctx *const ctx = CONF6_CTX(work);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = CONF6_IO(work)->conflict, .src = ctx->addr, .bytes = IDEMIP_IP6_ADDR_LEN);
    conf6_tell(work, IDEMIP_IP6_CONFIG_EV_CONFLICT);
    ctx->assigned = EMBED_FALSE;
    ctx->leased = EMBED_FALSE;
    ctx->held = EMBED_FALSE;
    Dhcp6.decline(ctx->cfg.dhcp6);
}

static embed_bool conf6_recent(const Conf6Ctx *ctx)
{
    return (embed_bool)(ctx->now_ms - ctx->asked_ms < IDEMIP_IP6_CONFIG_REFRESH_MS);
}

// The step for a change of the prefixes of the link. RFC 9915 sec 18.2.12 limits the rate of these exchanges. An
// exchange that runs ends first, and one that has no lease yet asks about the link as it is.
//
// RFC 9915 sec 18.2.12: "the client MUST initiate an Information-request/Reply message exchange as described in Section
// 18.2.6."
static Conf6Step conf6_choose_refresh(embed_u8 *work)
{
    const Conf6Ctx *const ctx = CONF6_CTX(work);
    const Dhcp6Io *const dhcp = conf6_client(work);
    if (IDEMIP_NDP_IO(ctx->cfg.ndp)->links == ctx->links)
    {
        return CONF6_NOTHING;
    }
    const embed_bool asks = (embed_bool)(ctx->mode.stateless && dhcp->state == IDEMIP_DHCP6_INFO_REQUESTING);
    if (ctx->held || asks || !conf6_in(dhcp, CONF6_LEASED))
    {
        return CONF6_NOTE;
    }
    return (dhcp->state == IDEMIP_DHCP6_BOUND && !conf6_recent(ctx)) ? CONF6_REFRESH : CONF6_NOTHING;
}

// The step for a change of the list of the prefixes with the P flag. RFC 9762 sec 7.1: with a delegated prefix, "the
// client MUST perform a REBIND, unless the list is now empty".
//
// RFC 9915 sec 18.2.12: "the client SHOULD initiate one of the Renew/Reply, Confirm/ Reply, or
// Information-request/Reply exchanges."
// RFC 9762 sec 7.1: "the client MUST consider this to be a change in configuration information as described in Section
// 18.2.12 of [RFC8415]."
static Conf6Step conf6_choose_list(embed_u8 *work)
{
    const Conf6Ctx *const ctx = CONF6_CTX(work);
    if (IDEMIP_NDP_IO(ctx->cfg.ndp)->delegates == ctx->delegates)
    {
        return conf6_choose_refresh(work);
    }
    return (conf6_listed(work) && conf6_prefixes(conf6_client(work)) != 0u) ? CONF6_REBIND : CONF6_NOTE;
}

// The step that is due, for a client that can send. A flag of a router that goes away stops nothing: RFC 9762 sec 7.1
// has the one rule for that, and it is about a client with no other reason to ask for a prefix.
// Whether the server has to hear the link-local address, to which it sends a Reconfigure.
//
// RFC 9915 sec 18.2.4: "A client MUST also initiate a Renew/Reply message exchange before time T1 if the client's
// link-local address used in previous interactions with the server is no longer valid and it is willing to receive
// Reconfigure messages."
static embed_bool conf6_moved(embed_u8 *work)
{
#if IDEMIP_ENABLE_DHCP6_RECONFIGURE
    const Conf6Ctx *const ctx = CONF6_CTX(work);
    return (embed_bool)(ctx->mode.reconfigure && conf6_client(work)->state == IDEMIP_DHCP6_BOUND &&
                        !idemip_bytes_eq(ctx->local, conf6_local(work), IDEMIP_IP6_ADDR_LEN));
#else
    (void)work;
    return EMBED_FALSE;
#endif
}

static Conf6Step conf6_choose(embed_u8 *work)
{
    const Conf6Ctx *const ctx = CONF6_CTX(work);
    const Dhcp6Io *const dhcp = conf6_client(work);
    const embed_u8 *const duplicate = IDEMIP_NDP_IO(ctx->cfg.ndp)->duplicate;
    if (ctx->assigned && idemip_bytes_eq(duplicate, ctx->addr, IDEMIP_IP6_ADDR_LEN))
    {
        return CONF6_DECLINE;
    }
    if (ctx->off || conf6_in(dhcp, CONF6_BIT(IDEMIP_DHCP6_RELEASING) | CONF6_BIT(IDEMIP_DHCP6_DECLINING)))
    {
        return CONF6_NOTHING;
    }
    const Conf6Want want = conf6_want(work);
    const embed_bool leases = (embed_bool)(want.address || want.prefix);
    if (dhcp->state == IDEMIP_DHCP6_IDLE)
    {
        return (leases || want.other) ? CONF6_START : CONF6_NOTHING;
    }
    if (ctx->mode.stateless)
    {
        return leases ? CONF6_START : conf6_choose_refresh(work);
    }
    if ((want.address && ctx->mode.prefix_only) || (want.prefix && !ctx->mode.prefix_delegation))
    {
        return CONF6_WIDEN;
    }
    if (ctx->lacks && dhcp->state == IDEMIP_DHCP6_BOUND)
    {
        return CONF6_ASK;
    }
    if (conf6_moved(work))
    {
        return CONF6_TELL;
    }
    if (ctx->mode.prefix_only && !leases && !ctx->cfg.cfg->prefix_delegation && !ctx->held && !ctx->check)
    {
        return CONF6_HOLD;
    }
    return conf6_choose_list(work);
}

// The start of the client for what the routers have now. The time limit of a server is for one kind of exchange (RFC
// 9915 sec 21.24 and sec 21.25), so a stop drops it where the kind changes.
static void conf6_begin_client(embed_u8 *work)
{
    Conf6Ctx *const ctx = CONF6_CTX(work);
    const Conf6Want want = conf6_want(work);
    const embed_bool stateless = (embed_bool)(!want.address && !want.prefix);
    const embed_bool other_kind = (embed_bool)(stateless != ctx->mode.stateless);
    ctx->mode.stateless = stateless;
    ctx->mode.prefix_delegation = want.prefix;
    ctx->mode.prefix_only = (embed_bool)(want.prefix && !want.address);
    ctx->mode.pd_hint_len = conf6_hint(work);
    if (other_kind)
    {
        Dhcp6.stop(ctx->cfg.dhcp6);
    }
    conf6_start(work);
}

// The client asks for both associations. RFC 9915 sec 18.2.4 has a Renew ask for one with no lease. A client that has
// no offer yet starts again with what it wants now, so its Solicit has no association that it does not want.
//
// RFC 9762 sec 7.1: "it SHOULD NOT include any IA_NA options in Solicit messages [RFC8415]."
static void conf6_widen(embed_u8 *work)
{
    Conf6Ctx *const ctx = CONF6_CTX(work);
    if (conf6_client(work)->state == IDEMIP_DHCP6_SOLICITING)
    {
        Dhcp6.stop(ctx->cfg.dhcp6);
        conf6_begin_client(work);
        return;
    }
    ctx->mode.prefix_only = EMBED_FALSE;
    ctx->mode.prefix_delegation = EMBED_TRUE;
    ctx->mode.pd_hint_len = conf6_hint(work);
    ctx->lacks = EMBED_TRUE;
    if (ctx->held)
    {
        (void)conf6_confirm(work);
    }
}

// The exchange before this step can have the lease already.
static void conf6_ask(embed_u8 *work)
{
    Conf6Ctx *const ctx = CONF6_CTX(work);
    ctx->lacks = EMBED_FALSE;
    if (!ctx->leased || ctx->prefixes == 0u)
    {
        Dhcp6.renew(ctx->cfg.dhcp6);
        conf6_note(work);
    }
}

static void conf6_do(embed_u8 *work, Conf6Step step)
{
    Conf6Ctx *const ctx = CONF6_CTX(work);
    if (step == CONF6_DECLINE)
    {
        conf6_decline(work);
    }
    else if (step == CONF6_START)
    {
        conf6_begin_client(work);
    }
    else if (step == CONF6_WIDEN)
    {
        conf6_widen(work);
    }
    else if (step == CONF6_ASK)
    {
        conf6_ask(work);
    }
    else if (step == CONF6_HOLD)
    {
        Dhcp6.hold(ctx->cfg.dhcp6);
        ctx->held = EMBED_TRUE;
    }
    else if (step == CONF6_REFRESH || (step == CONF6_REBIND && !conf6_confirm(work)))
    {
        // An anonymous client has a Renew in place of the Rebind.
        Dhcp6.refresh(ctx->cfg.dhcp6);
        conf6_note(work);
    }
    else if (step == CONF6_TELL)
    {
#if IDEMIP_ENABLE_DHCP6_RECONFIGURE
        // A client on hold sends no Renew, and it takes no Reconfigure (RFC 9762 sec 7.1). So this is one try.
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ctx->local, .src = conf6_local(work), .bytes = IDEMIP_IP6_ADDR_LEN);
        Dhcp6.renew(ctx->cfg.dhcp6);
        conf6_note(work);
#endif
    }
    else if (step == CONF6_NOTE)
    {
        ctx->links = IDEMIP_NDP_IO(ctx->cfg.ndp)->links;
        ctx->delegates = IDEMIP_NDP_IO(ctx->cfg.ndp)->delegates;
    }
    else
    {
        // CONF6_REBIND, and its exchange runs.
    }
}

// --- the link ------------------------------------------------------------------

// An interface that went down drops its addresses. The leases stay with the client (RFC 9915 sec 18.2.12).
static void conf6_down(embed_u8 *work)
{
    Conf6Ctx *const ctx = CONF6_CTX(work);
    ctx->up = EMBED_FALSE;
    ctx->msg_len = 0u;
    conf6_take(work);
    conf6_servers(work, EMBED_NULL, 0u);
    conf6_aftr(work, EMBED_NULL, 0u);
}

// The link can be a new one. RFC 9915 sec 18.2.12 has the exchange for a client with leases. One that has none yet
// starts again, because the server that made an offer can be on the last link.
//
// RFC 9096 sec 3: "CE routers SHOULD NOT automatically send DHCPv6-PD RELEASE messages upon restart events."
// RFC 9096 sec 3.1: "CE routers SHOULD NOT automatically send DHCPv6-PD RELEASE messages upon restart events."
static void conf6_up(embed_u8 *work)
{
    Conf6Ctx *const ctx = CONF6_CTX(work);
    embed_u8 *const client = ctx->cfg.dhcp6;
    Dhcp6Io *const dhcp = conf6_client(work);
    ctx->up = EMBED_TRUE;
    if (conf6_in(dhcp,
                 CONF6_BIT(IDEMIP_DHCP6_IDLE) | CONF6_BIT(IDEMIP_DHCP6_RELEASING) | CONF6_BIT(IDEMIP_DHCP6_DECLINING)))
    {
        return;
    }
    if (ctx->mode.stateless)
    {
        // An exchange that goes on stays as it is: refresh begins one from the state BOUND alone.
        Dhcp6.refresh(client);
        conf6_note(work);
        return;
    }
    // A lease can have ended with the link down, and then the tick takes it out.
    dhcp->tick_args = (Dhcp6TickArgs){.now_ms = ctx->now_ms, .rand = conf6_random(work)};
    Dhcp6.tick(client);
    if (conf6_in(dhcp, CONF6_LEASED) && conf6_confirm(work))
    {
        ctx->check = EMBED_TRUE;
        return;
    }
    Dhcp6.stop(client);
    conf6_start(work);
}

static embed_bool conf6_step(embed_u8 *work)
{
    Conf6Ctx *const ctx = CONF6_CTX(work);
    const embed_bool ready = (embed_bool)(conf6_local(work) != EMBED_NULL);
    if (ready != ctx->up)
    {
        if (ready)
        {
            conf6_up(work);
        }
        else
        {
            conf6_down(work);
        }
        (void)conf6_follow(work);
        return EMBED_TRUE;
    }
    if (!ready)
    {
        return EMBED_FALSE;
    }
    if (conf6_send(work) || conf6_tunnel(work))
    {
        return EMBED_TRUE;
    }
    if (ctx->msg_len != 0u)
    {
        return EMBED_FALSE;
    }
    const Conf6Step step = conf6_choose(work);
    if (step != CONF6_NOTHING)
    {
        conf6_do(work, step);
        (void)conf6_follow(work);
        return EMBED_TRUE;
    }
    Dhcp6Io *const dhcp = conf6_client(work);
    dhcp->tick_args = (Dhcp6TickArgs){.now_ms = ctx->now_ms, .rand = conf6_random(work)};
    Dhcp6.tick(ctx->cfg.dhcp6);
    const embed_bool moved = (embed_bool)(dhcp->status == IDEMIP_OK);
    const embed_bool followed = conf6_follow(work);
    const embed_bool built = conf6_build(work);
    // Each term is a flag, so the bitwise form is the same truth with no branch for each one.
    return (embed_bool)((unsigned)moved | (unsigned)followed | (unsigned)built);
}

// --- the entries ---------------------------------------------------------------

void idemip_ip6_config_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_IP6_CONFIG_OFF_CTX, .val = 0, .bytes = CONF6_STATE_BYTES);
    CONF6_CTX(work)->ready = CONF6_READY;
    CONF6_IO(work)->status = IDEMIP_OK;
}

void idemip_ip6_config_bind(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6ConfigIo *const io = CONF6_IO(work);
    const Ip6ConfigBindArgs *const args = &io->bind_args;
    io->status = IDEMIP_ERR;
    if (CONF6_CTX(work)->ready != CONF6_READY || args->ndp == EMBED_NULL || args->dhcp6 == EMBED_NULL ||
        args->cfg == EMBED_NULL)
    {
        return;
    }
    const NdpBindArgs *const interface = &IDEMIP_NDP_IO(args->ndp)->bind_args;
    if (interface->netif == EMBED_NULL || interface->index != args->cfg->netif)
    {
        return;
    }
    idemip_ip6_config_clear(work);
    io->status = IDEMIP_ERR;
    Conf6Ctx *const ctx = CONF6_CTX(work);
    ctx->mode = *args->cfg;
    IDEMIP_DHCP6_IO(args->dhcp6)->bind_args.cfg = &ctx->mode;
    Dhcp6.bind(args->dhcp6);
    if (IDEMIP_DHCP6_IO(args->dhcp6)->status != IDEMIP_OK)
    {
        return;
    }
    ctx->cfg = *args;
    io->events = 0u;
    io->status = IDEMIP_OK;
}

// RFC 9915 sec 18.2.7: "The client MUST stop using all of the leases being released before the client begins the
// Release message exchange process." A client with no lease, or with one that it declines, has no Release.
//
// RFC 9915 sec 18.2.7: "For an address, this means the address MUST have been removed from the interface."
// RFC 9915 sec 18.2.7: "For a delegated prefix, this means the prefix MUST have been advertised with a Preferred
// Lifetime and a Valid Lifetime of 0 in a Router Advertisement message"
void idemip_ip6_config_release(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6ConfigIo *const io = CONF6_IO(work);
    if (!conf6_begin(work, io->tick_args.now_ms, io->tick_args.rand))
    {
        return;
    }
    Conf6Ctx *const ctx = CONF6_CTX(work);
    io->status = IDEMIP_OK;
    if (ctx->off)
    {
        return; // the Release of the first call goes on
    }
    conf6_take(work);
    conf6_servers(work, EMBED_NULL, 0u);
    conf6_aftr(work, EMBED_NULL, 0u);
    conf6_subnets(work, 0u, EMBED_FALSE);
    ctx->off = EMBED_TRUE;
    ctx->leased = EMBED_FALSE;
    ctx->prefixes = 0u;
    ctx->msg_len = 0u;
    conf6_sync(work);
    Dhcp6Io *const dhcp = conf6_client(work);
    dhcp->status = IDEMIP_ERR;
    if (ctx->up && conf6_in(dhcp, CONF6_LEASED))
    {
        Dhcp6.release(ctx->cfg.dhcp6);
    }
    if (dhcp->status != IDEMIP_OK)
    {
        Dhcp6.stop(ctx->cfg.dhcp6);
    }
}

void idemip_ip6_config_request(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6ConfigIo *const io = CONF6_IO(work);
    if (conf6_begin(work, io->tick_args.now_ms, io->tick_args.rand))
    {
        CONF6_CTX(work)->off = EMBED_FALSE;
        io->status = IDEMIP_OK;
    }
}

// The prefixes of a Reply are those of its sender, for rule 5.5 of RFC 6724 sec 5. Another sender of the same prefix
// has its own row. A table with no room leaves the rule with no word on the prefix.
//
// RFC 9762 sec 8: "it SHOULD associate each prefix with the link-local address of the DHCPv6 server or relay from which
// it received the REPLY packet."
// RFC 9762 sec 8: "the host SHOULD associate that prefix with all of these addresses."
static void conf6_associate(embed_u8 *work, const embed_u8 *from)
{
#if IDEMIP_ENABLE_DHCP6_PD && IDEMIP_ENABLE_ND6_SOURCE_ROUTER
    const Dhcp6Io *const dhcp = conf6_client(work);
    embed_u8 *const cache = conf6_interface(work)->nd6;
    Nd6Io *const nd = IDEMIP_ND6_IO(cache);
    const embed_u8 count = conf6_named_prefixes(dhcp);
    if (idemip_ip6_addr_type(from) != IDEMIP_IP6_TYPE_LINK_LOCAL)
    {
        return;
    }
    nd->tick_args.now_ms = CONF6_CTX(work)->now_ms;
    for (embed_u8 i = 0u; i < count; i++)
    {
        const Dhcp6Prefix *const prefix = &dhcp->prefixes[i];
        nd->prefix_args = (Nd6PrefixArgs){.router = from,
                                          .prefix = prefix->prefix,
                                          .lifetime_s = prefix->valid_s,
                                          .preferred_s = prefix->preferred_s,
                                          .prefix_len = prefix->len};
        Nd6.router_prefix_set(cache);
    }
#else
    (void)work;
    (void)from;
#endif
}

// RFC 9915 sec 18.2.10: "the client SHOULD make use of that updated value as soon as possible for its configuration
// information."
//
// RFC 9915 sec 18.2.10.5: "the client SHOULD stop using the previously received configuration information."
void idemip_ip6_config_dhcp_in(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6ConfigIo *const io = CONF6_IO(work);
    const Ip6ConfigDhcpArgs *const args = &io->dhcp_args;
    if (!conf6_begin(work, args->now_ms, args->rand) || !CONF6_CTX(work)->up)
    {
        return;
    }
    Conf6Ctx *const ctx = CONF6_CTX(work);
    Dhcp6Io *const dhcp = conf6_client(work);
    conf6_sync(work); // the lifetimes of a Reply start at the clock of this call
    dhcp->input_args =
        (Dhcp6InputArgs){.msg = args->msg, .len = args->len, .src = args->src, .multicast = args->multicast};
    Dhcp6.input(ctx->cfg.dhcp6);
    if (dhcp->status != IDEMIP_OK)
    {
        return;
    }
    if (dhcp->configured)
    {
        ctx->fresh = EMBED_TRUE;
        conf6_servers(work, dhcp->dns, dhcp->dns_count);
#if IDEMIP_RUNS_DSLITE
        conf6_aftr(work, dhcp->aftr, dhcp->aftr_len);
#endif
        conf6_tell(work, IDEMIP_IP6_CONFIG_EV_LEASE);
    }
    if (dhcp->configured)
    {
        conf6_associate(work, args->src);
    }
    conf6_subnets(work, conf6_named_prefixes(dhcp), dhcp->configured);
    (void)conf6_follow(work);
    io->status = IDEMIP_OK;
}

// RFC 8504 sec 6.2: "Nodes SHOULD support the capability to be assigned a prefix per host as documented in [RFC8273]."
//
// RFC 8504 sec 6.5: "all hosts SHOULD implement address configuration via DHCPv6."
// RFC 8504 sec 8.1: "If a host implementation supports applications or other protocols that require configuration that
// is only available via DHCP, hosts SHOULD implement DHCP."
void idemip_ip6_config_tick(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6ConfigIo *const io = CONF6_IO(work);
    if (conf6_begin(work, io->tick_args.now_ms, io->tick_args.rand))
    {
        io->status = conf6_step(work) ? IDEMIP_OK : IDEMIP_BUSY;
    }
}

void idemip_ip6_config_wait(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6ConfigIo *const io = CONF6_IO(work);
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (!conf6_begin(work, io->tick_args.now_ms, 0u))
    {
        return;
    }
    const Conf6Ctx *const ctx = CONF6_CTX(work);
    const Dhcp6Io *const dhcp = conf6_client(work);
    const embed_bool ready = (embed_bool)(conf6_local(work) != EMBED_NULL);
    io->status = IDEMIP_OK;
    conf6_sync(work);
    if (ready != ctx->up)
    {
        io->until_ms = 0u;
        return;
    }
    if (!ready)
    {
        // The clock of the leases runs, and nothing goes out.
        io->until_ms = (dhcp->state == IDEMIP_DHCP6_IDLE) ? IDEMIP_TIMEOUT_FOREVER : IDEMIP_MS_WAIT_MAX;
        return;
    }
    if (ctx->msg_len != 0u || conf6_choose(work) != CONF6_NOTHING)
    {
        io->until_ms = 0u;
        return;
    }
    io->until_ms = dhcp->until_ms;
#if IDEMIP_RUNS_DSLITE_IF
    if (ctx->cfg.dslite != EMBED_NULL)
    {
        DsliteIfIo *const tunnel = IDEMIP_DSLITE_IF_IO(ctx->cfg.dslite);
        tunnel->tick_args.now_ms = ctx->now_ms;
        DsliteIf.wait(ctx->cfg.dslite);
        io->until_ms = (tunnel->until_ms < io->until_ms) ? tunnel->until_ms : io->until_ms;
    }
#endif
    // A change of the link that waits for the limit of its rate.
    if (dhcp->state == IDEMIP_DHCP6_BOUND && IDEMIP_NDP_IO(ctx->cfg.ndp)->links != ctx->links)
    {
        io->until_ms = ms.sooner(io->until_ms, ctx->now_ms, ctx->asked_ms + IDEMIP_IP6_CONFIG_REFRESH_MS);
    }
}

EMBED_END_DECLS

#endif // IDEMIP_RUNS_IP6_CONFIG
