// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dslite_if.c
 * @brief The row, the address and the default gateway of a DS-Lite tunnel.
 *
 * The unit keeps the address of the AFTR. All else is in the interface table.
 */

#include "src/netif/dslite_if.h"

#if IDEMIP_RUNS_DSLITE_IF

#include "src/dns/resolver.h"
#include "src/ip/ip6_addr.h"
#include "src/ip/ipv4_defines.h"
#include "src/netif/netif.h"

EMBED_BEGIN_DECLS

// The mark that clear leaves in the context.
#define DSLITE_READY 0x44534C54u
// RFC 1035 sec 3.1 has 255 octets for a name. Its text has one less for the root, and the end of the text.
#define DSLITE_NAME_MAX 255u
// The octets of a text that a search reads by whole words.
#define DSLITE_NAME_ROOM (DSLITE_NAME_MAX + EMBED_SIZEOF(embed_word))

typedef struct
{
    DsliteIfBindArgs cfg;
    embed_u32 ready;
    embed_u32 at_ms;            // when the next question for the name goes
    char name[DSLITE_NAME_MAX]; // the name of the AFTR with a separator behind each label but the last, or no octet
} DsliteIfCtx;

IDEMIP_ASSERT_REGION(IDEMIP_DSLITE_IF_OFF_CTX, EMBED_SIZEOF(DsliteIfCtx), IDEMIP_DSLITE_IF_BORROW,
                     "dslite_if's context");

#define DSLITE_IO(w) IDEMIP_DSLITE_IF_IO(w)
#define DSLITE_CTX(w) ((DsliteIfCtx *)(void *)((w) + IDEMIP_DSLITE_IF_OFF_CTX))

static embed_bool dslite_bound(embed_u8 *work)
{
    const DsliteIfCtx *const ctx = DSLITE_CTX(work);
    DSLITE_IO(work)->status = IDEMIP_ERR;
    return (embed_bool)(ctx->ready == DSLITE_READY && ctx->cfg.netif != EMBED_NULL);
}

// The two flags of the row, and the address with the default route by the AFTR. A row that is down has neither.
//
// RFC 6333 sec 5.7: "192.0.0.1 is reserved for the AFTR element, and 192.0.0.2 is reserved for the B4 element."
static void dslite_row(embed_u8 *work, embed_bool up)
{
    const DsliteIfBindArgs *const cfg = &DSLITE_CTX(work)->cfg;
    const embed_u16 both = (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP);
    NetifIo *const nf = IDEMIP_NETIF_IO(cfg->netif);
    nf->if_args = (NetifIfArgs){.set = up ? both : 0u, .clear = up ? 0u : both, .index = cfg->index};
    Netif.set_flags(cfg->netif);
    nf->addr4_args = (NetifAddr4Args){.addr = up ? cfg->addr : 0u,
                                      .netmask = IDEMIP_DSLITE_NETMASK,
                                      .gw = up ? IDEMIP_DSLITE_AFTR4 : 0u,
                                      .index = cfg->index};
    Netif.set_addr4(cfg->netif);
    DSLITE_IO(work)->live = up;
}

// Whether the interface to the provider has an address of IPv4.
static embed_bool dslite_native(embed_u8 *work)
{
    const DsliteIfCtx *const ctx = DSLITE_CTX(work);
    NetifIo *const nf = IDEMIP_NETIF_IO(ctx->cfg.netif);
    nf->if_args.index = ctx->cfg.link;
    Netif.get(ctx->cfg.netif);
    return (embed_bool)(nf->addr != 0u);
}

void idemip_dslite_if_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = IDEMIP_DSLITE_IF_BORROW);
    DSLITE_CTX(work)->ready = DSLITE_READY;
    DSLITE_IO(work)->index = IDEMIP_DSLITE_IF_NONE;
    DSLITE_IO(work)->status = IDEMIP_OK;
}

// The MTU of the row is the one of a link of the site, because the send path divides the packet of IPv6 and not the
// datagram in it.
//
// RFC 6333 sec 5.3: "The inner IPv4 packet MUST NOT be fragmented."
void idemip_dslite_if_bind(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    static const embed_u8 no_mac[IDEMIP_MAC_LEN] = {0u};
    DsliteIfIo *const io = DSLITE_IO(work);
    DsliteIfCtx *const ctx = DSLITE_CTX(work);
    DsliteIfBindArgs args = io->bind_args;
    args.addr = (args.addr != 0u) ? args.addr : IDEMIP_DSLITE_B4;
    io->status = IDEMIP_ERR;
    if (ctx->ready != DSLITE_READY || args.netif == EMBED_NULL || args.link >= IDEMIP_NETIF_COUNT ||
        args.link == args.index || (args.addr & IDEMIP_DSLITE_NETMASK) != (IDEMIP_DSLITE_B4 & IDEMIP_DSLITE_NETMASK) ||
        args.addr == IDEMIP_DSLITE_AFTR4)
    {
        return;
    }
    // The table does not read the address of the link borrow, and a tunnel has none.
    NetifIo *const nf = IDEMIP_NETIF_IO(args.netif);
    nf->bind_args = (NetifBindArgs){.phy = work, .hwaddr = no_mac, .mtu = IDEMIP_DSLITE_MTU, .index = args.index};
    Netif.bind(args.netif);
    if (nf->status != IDEMIP_OK)
    {
        return;
    }
    nf->if_args =
        (NetifIfArgs){.set = (embed_u16)(IDEMIP_NETIF_FLAG_TUNNEL | IDEMIP_NETIF_FLAG_IP6_OFF), .index = args.index};
    Netif.set_flags(args.netif);
    ctx->cfg = args;
    io->index = args.index;
    io->link = args.link;
    io->live = EMBED_FALSE;
    io->status = IDEMIP_OK;
}

// RFC 7084 sec 4.4.2: "If the IPv6 CE router is configured with an IPv4 address on its WAN interface, then the IPv6 CE
// router SHOULD disable the DS-Lite Basic Bridging BroadBand (B4) element."
// RFC 6333 sec 5.6: "if the CPE selects to start in native dual-stack mode, it SHOULD NOT initialize the B4 element."
// RFC 6333 sec 5.6: "The host and the CPE SHOULD select to start only one technology during initialization."
void idemip_dslite_if_up(embed_u8 *work)
{
    if (!work || !dslite_bound(work))
    {
        return;
    }
    DsliteIfIo *const io = DSLITE_IO(work);
    const embed_u8 *const aftr = io->up_args.aftr;
    const IdemIpIp6Type type = (aftr != EMBED_NULL) ? idemip_ip6_addr_type(aftr) : IDEMIP_IP6_TYPE_UNSPECIFIED;
    const embed_bool native = dslite_native(work);
    if (native || type != IDEMIP_IP6_TYPE_GLOBAL)
    {
        dslite_row(work, EMBED_FALSE);
        io->status = native ? IDEMIP_BUSY : IDEMIP_ERR;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = io->aftr, .src = aftr, .bytes = IDEMIP_IP6_ADDR_LEN);
    dslite_row(work, EMBED_TRUE);
    io->status = IDEMIP_OK;
}

void idemip_dslite_if_down(embed_u8 *work)
{
    if (!work || !dslite_bound(work))
    {
        return;
    }
    dslite_row(work, EMBED_FALSE);
    DSLITE_IO(work)->status = IDEMIP_OK;
}

// The text of a name: each label, and a separator between two of them. False for a name with an octet in a label that
// the text cannot tell from a separator or from its end. memor.chr reads whole words, and the name can end where its
// buffer does. So each label goes to @p out first, which has DSLITE_NAME_ROOM octets, and the search is there.
static embed_bool dslite_text(const embed_u8 *name, embed_u8 len, char *out)
{
    embed_word at = 0u;
    while (at + 1u < len)
    {
        const embed_word label = name[at];
        if (label == 0u || at + 1u + label >= len)
        {
            return EMBED_FALSE;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + at, .src = name + at + 1u, .bytes = label);
        if (EMBED_CALL(memor.chr, MemoriaCfg, .src = out + at, .val = (embed_u8)'.', .bytes = label) != EMBED_NULL ||
            EMBED_CALL(memor.chr, MemoriaCfg, .src = out + at, .val = 0u, .bytes = label) != EMBED_NULL)
        {
            return EMBED_FALSE;
        }
        at += label;
        at++;
        out[at - 1u] = '.';
    }
    if (at == 0u || name[at] != 0u)
    {
        return EMBED_FALSE;
    }
    out[at - 1u] = '\0'; // the last separator is the end of the text
    return EMBED_TRUE;
}

// RFC 6334 sec 5: "The B4 system MUST NOT establish more than one DS-Lite tunnel at the same time per interface."
void idemip_dslite_if_learn(embed_u8 *work)
{
    if (!work || !dslite_bound(work))
    {
        return;
    }
    DsliteIfIo *const io = DSLITE_IO(work);
    DsliteIfCtx *const ctx = DSLITE_CTX(work);
    char text[DSLITE_NAME_ROOM];
    mmgr_buf_zero(text, DSLITE_NAME_ROOM);
    const embed_bool named = (embed_bool)(io->learn_args.name != EMBED_NULL);
    const embed_bool good = (embed_bool)(named && dslite_text(io->learn_args.name, io->learn_args.len, text));
    io->status = (named && !good) ? IDEMIP_ERR : IDEMIP_OK;
    if (!good)
    {
        mmgr_buf_zero(text, DSLITE_NAME_MAX);
    }
    if (idemip_bytes_eq((const embed_u8 *)text, (const embed_u8 *)ctx->name, DSLITE_NAME_MAX))
    {
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ctx->name, .src = text, .bytes = DSLITE_NAME_MAX);
    ctx->at_ms = io->tick_args.now_ms;
    dslite_row(work, EMBED_FALSE);
}

// Whether the tunnel has a name, and no address for it yet.
static embed_bool dslite_seeks(embed_u8 *work)
{
#if IDEMIP_RUNS_RESOLVER
    const DsliteIfCtx *const ctx = DSLITE_CTX(work);
    return (embed_bool)(ctx->cfg.resolver != EMBED_NULL && ctx->name[0] != '\0' && !DSLITE_IO(work)->live);
#else
    (void)work;
    return EMBED_FALSE;
#endif
}

// RFC 6334 sec 5: "If any DNS response contains more than one IPv6 address, the B4 system picks only one IPv6 address
// and uses it as a remote tunnel endpoint for the interface being configured in the current message exchange."
static void dslite_ask(embed_u8 *work)
{
#if IDEMIP_RUNS_RESOLVER
    DsliteIfIo *const io = DSLITE_IO(work);
    DsliteIfCtx *const ctx = DSLITE_CTX(work);
    ResolverIo *const names = IDEMIP_RESOLVER_IO(ctx->cfg.resolver);
    names->name_args = (ResolverNameArgs){
        .name = ctx->name, .type = IDEMIP_DNS_TYPE_AAAA, .now_ms = io->tick_args.now_ms, .rand = io->tick_args.rand};
    Resolver.resolve(ctx->cfg.resolver);
    ctx->at_ms =
        io->tick_args.now_ms + ((names->status == IDEMIP_BUSY) ? IDEMIP_DSLITE_LOOK_MS : IDEMIP_DSLITE_RETRY_MS);
    if (names->status == IDEMIP_OK)
    {
        embed_u8 aftr[IDEMIP_IP6_ADDR_LEN];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = aftr, .src = names->addr, .bytes = IDEMIP_IP6_ADDR_LEN);
        io->up_args.aftr = aftr;
        idemip_dslite_if_up(work);
        io->up_args.aftr = EMBED_NULL;
    }
#else
    (void)work;
#endif
}

void idemip_dslite_if_tick(embed_u8 *work)
{
    if (!work || !dslite_bound(work))
    {
        return;
    }
    DsliteIfIo *const io = DSLITE_IO(work);
    const DsliteIfCtx *const ctx = DSLITE_CTX(work);
    const embed_bool native = dslite_native(work);
    io->status = IDEMIP_BUSY;
    if (native && io->live)
    {
        dslite_row(work, EMBED_FALSE);
        io->status = IDEMIP_OK;
    }
    else if (!native && dslite_seeks(work) && (embed_i32)(io->tick_args.now_ms - ctx->at_ms) >= 0)
    {
        dslite_ask(work);
        io->status = IDEMIP_OK;
    }
    else
    {
        // Nothing is due.
    }
}

void idemip_dslite_if_wait(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    DsliteIfIo *const io = DSLITE_IO(work);
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (!dslite_bound(work))
    {
        return;
    }
    const embed_bool native = dslite_native(work);
    const embed_u32 left = DSLITE_CTX(work)->at_ms - io->tick_args.now_ms;
    io->status = IDEMIP_OK;
    if (native)
    {
        io->until_ms = io->live ? 0u : IDEMIP_TIMEOUT_FOREVER;
    }
    else if (dslite_seeks(work))
    {
        io->until_ms = ((embed_i32)left > 0) ? left : 0u;
    }
    else
    {
        // The tunnel is up, or it has no name.
    }
}

// A packet of the tunnel is from its AFTR. The IPv6 destination is an address of this node, or the packet would not be
// here. A packet of another node counts, and it is of a protocol that nothing here has.
//
// RFC 6333 sec 5.2: "The tunnel is a multipoint-to-point IPv4-in-IPv6 tunnel ending on a service provider AFTR."
void idemip_dslite_if_take(embed_u8 *work)
{
    if (!work || !dslite_bound(work))
    {
        return;
    }
    DsliteIfIo *const io = DSLITE_IO(work);
    const DsliteIfTakeArgs *const args = &io->take_args;
    if (!io->live || args->datagram == EMBED_NULL || args->from == EMBED_NULL || args->len < IDEMIP_IPV4_HDR_LEN)
    {
        return;
    }
    if (!idemip_bytes_eq(args->from, io->aftr, IDEMIP_IP6_ADDR_LEN))
    {
        io->refused++;
        return;
    }
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS

#endif // IDEMIP_RUNS_DSLITE_IF
