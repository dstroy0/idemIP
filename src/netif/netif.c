// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file netif.c
 * @brief The interface table, and the IPv6 address table behind it.
 *
 * The context is this file's. Every entry is a function of the one pointer it is handed: the operand
 * block, the context and both tables are regions of that borrow, at compile-time offsets, and no
 * entry reads or writes a byte outside it. Two borrows therefore share nothing, and the same call on
 * the same borrow does the same thing.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/common_defines.h"
#include "src/ethernet/ethernet_defines.h"
#include "src/ip/ipv6_defines.h"
#include "src/netif/netif.h"

#if IDEMIP_ENABLE_ETHERNET

EMBED_BEGIN_DECLS

// The stamp clear writes into the context. Every other entry refuses a borrow without it, so bytes
// that were never cleared are refused rather than read as a table.
#define NETIF_READY 0x4E544946u

// The one definition, private to this TU.
typedef struct
{
    embed_u32 ready;   // NETIF_READY once clear has run
    embed_u32 tick_ms; // the last reading of the caller's 32-bit millisecond clock
    embed_u32 tick_hi; // its high word, raised each time that reading wraps
} NetifCtx;

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_NETIF_OFF_CTX, EMBED_SIZEOF(NetifCtx), IDEMIP_NETIF_OFF_TAB, "netif's context");

// One interface. RFC 1122 sec 3.3.1.1 routes by addr and mask, sec 3.3.1.2 by gw. hwaddr is the
// RFC 894 48-bit address, phy is the borrow this interface's link was bound in, mtu6 is what an
// RFC 4861 sec 4.6.4 MTU option revised the link MTU to.
#define NETIF_SECURITY_BYTES (EMBED_SIZEOF(embed_u8 *) * IDEMIP_ENABLE_IPV4 * IDEMIP_ENABLE_IP4_SECURITY)
typedef struct
{
    embed_u8 *phy;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    const Ip4SecurityPort *security; // the RFC 1108 parameters, EMBED_NULL for none
#endif
    embed_u32 addr;
    embed_u32 netmask;
    embed_u32 gw;
    embed_u16 mtu;
    embed_u16 mtu6;
    embed_u16 flags;
    embed_u16 chksum;
    embed_u8 hwaddr[IDEMIP_MAC_LEN];
    embed_u8 pad[(1u << IDEMIP_NETIF_ENTRY_SHIFT) -
                 (EMBED_SIZEOF(embed_u8 *) + NETIF_SECURITY_BYTES + (3u * 4u) + (4u * 2u) + IDEMIP_MAC_LEN)];
} NetifEntry;

EMBED_STATIC_ASSERT(
    EMBED_SIZEOF(NetifEntry) == (1u << IDEMIP_NETIF_ENTRY_SHIFT),
    "a NetifEntry is not 1 << IDEMIP_NETIF_ENTRY_SHIFT octets wide - raise the shift in idemip_config.h");

// One IPv4 address behind the first one of an interface. A free slot has the address 0.
typedef struct
{
    embed_u32 addr;
    embed_u32 netmask;
} NetifAddr4Entry;

EMBED_STATIC_ASSERT(EMBED_SIZEOF(NetifAddr4Entry) == (1u << IDEMIP_NETIF_ADDR4_ENTRY_SHIFT),
                    "a NetifAddr4Entry is not 1 << IDEMIP_NETIF_ADDR4_ENTRY_SHIFT octets wide");

#if IDEMIP_ENABLE_IPV6

// One IPv6 address on one interface. state holds an IdemIpNetifAddr6State, INVALID being the free
// slot. The two lifetimes are the RFC 4861 sec 4.6.2 fields in seconds as they arrived, kept for the
// caller to read back, and the two _at are the millisecond of the interface clock each runs out at.
// Turning a lifetime into a deadline is done once, where it is taken; the sweep that reads them
// compares two clock values and scales nothing. The clock is milliseconds in sixty-four bits, so the
// whole 32-bit range the fields can name is reachable and nothing is rounded to a second.
typedef struct
{
    embed_u8 addr[IDEMIP_IP6_ADDR_LEN];
    embed_u32 preferred_s;
    embed_u32 valid_s;
    embed_stored_u64 valid_at;
    embed_stored_u64 preferred_at;
    embed_u8 state;
    embed_bool temporary;
    embed_u8 pad[(1u << IDEMIP_NETIF_ADDR6_ENTRY_SHIFT) -
                 (IDEMIP_IP6_ADDR_LEN + (2u * 4u) + (2u * EMBED_SIZEOF(IdemIpMs)) + 1u + EMBED_SIZEOF(embed_bool))];
} NetifAddr6Entry;

EMBED_STATIC_ASSERT(EMBED_SIZEOF(NetifAddr6Entry) == (1u << IDEMIP_NETIF_ADDR6_ENTRY_SHIFT),
                    "a NetifAddr6Entry is not 1 << IDEMIP_NETIF_ADDR6_ENTRY_SHIFT octets wide - raise the shift in "
                    "idemip_config.h");

// The sweep reports how many addresses it moved in one octet, so the whole table has to fit one.
EMBED_STATIC_ASSERT((IDEMIP_NETIF_COUNT * IDEMIP_IP6_ADDRESSES) <= 255u,
                    "NetifIo::aged counts the addresses one sweep moved in a uint8_t - lower "
                    "IDEMIP_NETIF_COUNT or IDEMIP_IP6_ADDRESSES");

#endif // IDEMIP_ENABLE_IPV6

// The caller's borrow, split: the operand block, the context, the interface table, then the IPv6
// addresses. netif.h publishes the offsets; the asserts below prove the span covers them and that
// each table starts aligned before anything runs.
EMBED_STATIC_ASSERT(
    IDEMIP_NETIF_OFF_CTX + EMBED_SIZEOF(NetifCtx) <= IDEMIP_NETIF_CTX_BYTES,
    "IDEMIP_NETIF_CTX_BYTES is short of the operand block and the context - raise it in idemip_config.h");
EMBED_STATIC_ASSERT(IDEMIP_NETIF_OFF_END <= IDEMIP_NETIF_BORROW,
                    "IDEMIP_NETIF_BORROW is short of the operand block, the context and both tables - raise "
                    "IDEMIP_NETIF_CTX_BYTES in idemip_config.h");
EMBED_STATIC_ASSERT(((IDEMIP_NETIF_OFF_TAB | IDEMIP_NETIF_OFF_ADDR6 | IDEMIP_NETIF_OFF_ADDR4) & (IDEMIP_ALIGN - 1u)) ==
                        0u,
                    "a table does not start on IDEMIP_ALIGN: entry i sits at (i << SHIFT) from it");

// The regions, at their offsets in the caller's borrow.
#define NETIF_IO(w) IDEMIP_NETIF_IO(w)
#define NETIF_CTX(w) ((NetifCtx *)(void *)((w) + IDEMIP_NETIF_OFF_CTX))
#define NETIF_AT(w, i)                                                                                                 \
    ((NetifEntry *)(void *)((w) + IDEMIP_NETIF_OFF_TAB + ((embed_word)(i) << IDEMIP_NETIF_ENTRY_SHIFT)))
#if IDEMIP_ENABLE_IPV6
#define NETIF_ADDR6_AT(w, i, s)                                                                                        \
    ((NetifAddr6Entry *)(void *)((w) + IDEMIP_NETIF_OFF_ADDR6 +                                                        \
                                 ((((embed_word)(i) * IDEMIP_IP6_ADDRESSES) + (embed_word)(s))                         \
                                  << IDEMIP_NETIF_ADDR6_ENTRY_SHIFT)))
#endif

#define NETIF_ADDR4_AT(w, i, s)                                                                                        \
    ((NetifAddr4Entry *)(void *)((w) + IDEMIP_NETIF_OFF_ADDR4 +                                                        \
                                 ((((embed_word)(i) * (IDEMIP_IP4_ADDRESSES - 1u)) + (embed_word)(s))                  \
                                  << IDEMIP_NETIF_ADDR4_ENTRY_SHIFT)))

// --- the address forms an interface may not hold ---------------------------

// RFC 1122 sec 3.2.1.3 case (c) { -1, -1 }, "Limited broadcast. It MUST NOT be used as a source
// address."
#define NETIF_IP4_LIMITED_BROADCAST 0xFFFFFFFFu

// RFC 1122 sec 3.2.1.3 case (g) { 127, <any> }, "Internal host loopback address."
#define NETIF_IP4_LOOPBACK_NET 0x7F000000u
#define NETIF_IP4_LOOPBACK_PREFIX 0xFF000000u

// RFC 1112 sec 4: host groups are "class D IP addresses, i.e., those with '1110' as their high-order
// four bits".
#define NETIF_IP4_MULTICAST_NET 0xE0000000u
#define NETIF_IP4_MULTICAST_PREFIX 0xF0000000u

// RFC 4291 sec 2.7: "binary 11111111 at the start of the address identifies the address as being a
// multicast address."
#define NETIF_IP6_MULTICAST_OCTET 0xFFu

// --- what a value means ----------------------------------------------------

// RFC 1112 sec 4, the high-order four bits "1110".
static embed_bool netif_ip4_multicast(embed_u32 addr)
{
    return ((addr & NETIF_IP4_MULTICAST_PREFIX) == NETIF_IP4_MULTICAST_NET) ? EMBED_TRUE : EMBED_FALSE;
}

// The high-order three bits "111": RFC 1112 sec 4's class D and the class E above it, "those with
// '1111' as their high-order four bits, are reserved for future addressing modes". RFC 6890 Table 15
// gives 240.0.0.0/4 Source False and Destination False, so neither block is an interface's own.
static embed_bool netif_ip4_reserved(embed_u32 addr)
{
    return ((addr & NETIF_IP4_MULTICAST_NET) == NETIF_IP4_MULTICAST_NET) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 1122 sec 3.2.1.3 case (g), the 127 network.
static embed_bool netif_ip4_loopback(embed_u32 addr)
{
    return ((addr & NETIF_IP4_LOOPBACK_PREFIX) == NETIF_IP4_LOOPBACK_NET) ? EMBED_TRUE : EMBED_FALSE;
}

// The forms RFC 1122 sec 3.2.1.3 bars from an interface's own address: (c) the limited broadcast,
// (d) and (e) the directed broadcast the mask names, a class D multicast, an address whose
// <Host-number> field is all zeros, and (g) the 127 net on an interface that is not the loopback,
// those addresses "MUST NOT appear outside a host". The section reads "When a host sends any
// datagram, the IP source address MUST be one of its own IP addresses (but not a broadcast or
// multicast address)", and "IP addresses are not permitted to have the value 0 or -1 for any of the
// <Host-number>, <Network-number>, or <Subnet-number> fields (except in the special cases listed
// above)". { 0, 0 } is one of those cases, "a source address as part of an initialization procedure
// by which the host learns its own IP address", so it is left through.
//
// RFC 3021 sec 2.1: "In a point-to-point link with a 31-bit subnet mask, the two addresses above MUST be interpreted as
// host addresses."
static embed_bool netif_addr4_barred(embed_u32 addr, embed_u32 mask, embed_u16 flags)
{
    if (addr == NETIF_IP4_LIMITED_BROADCAST || netif_ip4_reserved(addr) || !idemip_netif_mask_ok(mask))
    {
        return EMBED_TRUE;
    }
    if (netif_ip4_loopback(addr) && (flags & (embed_u16)IDEMIP_NETIF_FLAG_LOOPBACK) == 0u)
    {
        return EMBED_TRUE;
    }
    if ((~mask) > 1u && addr != 0u)
    {
        if ((addr & ~mask) == (~mask) || (addr & ~mask) == 0u)
        {
            return EMBED_TRUE;
        }
    }
    // The <Network-number> half of the same sentence, which the host half above leaves. { 0, 0 } is
    // the initialization case and stays through, and a mask with no host field at all is a single
    // host address whose prefix is the address itself, which this rule does not reach. A mask has 8 bits at least, so a
    // network of all ones is in the class E range that the first test bars.
    return (embed_bool)(mask != 0u && (~mask) != 0u && addr != 0u && (addr & mask) == 0u);
}

#if IDEMIP_ENABLE_IPV6

// RFC 4291 sec 2.5.2, the unspecified address "must never be assigned to any node".
static embed_bool netif_ip6_unspecified(const embed_u8 *addr)
{
    return idemip_bytes_zero(addr, IDEMIP_IP6_ADDR_LEN);
}

// RFC 4291 sec 2.5.3, the loopback address 0:0:0:0:0:0:0:1 "must not be assigned to any physical
// interface".
static embed_bool netif_ip6_loopback(const embed_u8 *addr)
{
    return (idemip_bytes_zero(addr, IDEMIP_IP6_ADDR_LEN - 1u) && addr[IDEMIP_IP6_ADDR_LEN - 1u] == 1u) ? EMBED_TRUE
                                                                                                       : EMBED_FALSE;
}

static embed_bool netif_ip6_same(const embed_u8 *a, const embed_u8 *b)
{
    return idemip_bytes_eq(a, b, IDEMIP_IP6_ADDR_LEN);
}

// The forms an address slot may not hold: RFC 4291 sec 2.5.2's unspecified address, sec 2.7's
// multicast form, whose 8 leading bits are all ones, and sec 2.5.3's loopback address on an
// interface that is not the loopback. The slot carries the RFC 4862 sec 2 states, which sec 5.4
// reaches through Duplicate Address Detection, "performed on all unicast addresses prior to
// assigning them to an interface", so a group address has no state here to hold.
static embed_bool netif_addr6_barred(const embed_u8 *addr, embed_u16 flags)
{
    if (netif_ip6_unspecified(addr) || addr[0] == NETIF_IP6_MULTICAST_OCTET)
    {
        return EMBED_TRUE;
    }
    return (netif_ip6_loopback(addr) && (flags & (embed_u16)IDEMIP_NETIF_FLAG_LOOPBACK) == 0u) ? EMBED_TRUE
                                                                                               : EMBED_FALSE;
}

// RFC 4861 sec 4.6.2 states both lifetimes in seconds, and "A value of all one bits (0xffffffff)
// represents infinity", which never expires. Every other value the field can hold is a finite number
// of seconds, which the millisecond clock reaches all of. The deadline is taken once, here, so the
// sweep that reads it scales nothing.
#define NETIF_DEADLINE_NEVER 0xFFFFFFFFFFFFFFFFULL

static IdemIpMs netif_deadline(IdemIpMs now, embed_u32 lifetime_s)
{
    return (lifetime_s == IDEMIP_NETIF_LIFETIME_INFINITE) ? (IdemIpMs)NETIF_DEADLINE_NEVER
                                                          : (now + idemip_ms_from_s(lifetime_s));
}

// RFC 4862 sec 5.4.5: a duplicate address "MUST NOT be assigned to an interface". sec 5.4: a
// tentative one "is not considered 'assigned to an interface' in the traditional sense", and only
// the sec 5.4.3 Target Address match may see it. RFC 4429 sec 1.3 makes an Optimistic one "assigned
// to an interface and available for use".
//
// RFC 4862 sec 5.5.4: "IP and higher layers (e.g., TCP, UDP) MUST continue to accept and process datagrams destined to
// a deprecated address as normal since a deprecated address is still a valid address for the interface."
// RFC 4862 sec 5.5.4: "An invalid address MUST NOT be used as a source address in outgoing communications and MUST NOT
// be recognized as a destination on a receiving interface."
static embed_bool netif_addr6_assigned(embed_u8 state, embed_bool tentative)
{
    if (state == (embed_u8)IDEMIP_NETIF_ADDR6_PREFERRED || state == (embed_u8)IDEMIP_NETIF_ADDR6_DEPRECATED ||
        state == (embed_u8)IDEMIP_NETIF_ADDR6_OPTIMISTIC)
    {
        return EMBED_TRUE;
    }
    return (tentative && state == (embed_u8)IDEMIP_NETIF_ADDR6_TENTATIVE) ? EMBED_TRUE : EMBED_FALSE;
}

// Zeroes one interface's run of the address table, which leaves every slot holding
// IDEMIP_NETIF_ADDR6_INVALID, RFC 4862 sec 2's "address that is not assigned to any interface".
static void netif_drop_addr6(embed_u8 *work, embed_u8 index)
{
    for (embed_u8 s = 0u; s < IDEMIP_IP6_ADDRESSES; s++)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = NETIF_ADDR6_AT(work, index, s), .val = 0,
                   .bytes = EMBED_SIZEOF(NetifAddr6Entry));
    }
}

#endif // IDEMIP_ENABLE_IPV6

// --- the IPv4 addresses ------------------------------------------------------

// The address in slot @p slot of an interface, where slot 0 is the first address. An empty slot has the address 0.
static NetifAddr4Entry netif_addr4_at(embed_u8 *work, embed_u8 index, embed_u8 slot)
{
    if (slot == 0u)
    {
        const NetifEntry *const entry = NETIF_AT(work, index);
        return (NetifAddr4Entry){.addr = entry->addr, .netmask = entry->netmask};
    }
    return *NETIF_ADDR4_AT(work, index, slot - 1u);
}

// The slot of an interface that has the address, or IDEMIP_IP4_ADDRESSES. Address 0 finds a free slot, from @p slot on.
static embed_u8 netif_addr4_slot(embed_u8 *work, embed_u8 index, embed_u32 addr, embed_u8 slot)
{
    while (slot < IDEMIP_IP4_ADDRESSES && netif_addr4_at(work, index, slot).addr != addr)
    {
        slot++;
    }
    return slot;
}

static void netif_drop_addr4(embed_u8 *work, embed_u8 index)
{
    for (embed_u8 s = 1u; s < IDEMIP_IP4_ADDRESSES; s++)
    {
        mmgr_buf_zero(NETIF_ADDR4_AT(work, index, s - 1u), EMBED_SIZEOF(*NETIF_ADDR4_AT(work, index, s - 1u)));
    }
}

// The address of an interface whose network has @p peer, the longest mask first. Where none has it, the first address
// that there is.
static NetifAddr4Entry netif_addr4_near(embed_u8 *work, embed_u8 index, embed_u32 peer, embed_bool *on_net)
{
    NetifAddr4Entry best;
    mmgr_buf_zero(&best, EMBED_SIZEOF(best));
    *on_net = EMBED_FALSE;
    for (embed_u8 s = 0u; s < IDEMIP_IP4_ADDRESSES; s++)
    {
        const NetifAddr4Entry one = netif_addr4_at(work, index, s);
        const embed_bool has = (embed_bool)(one.addr != 0u && ((peer ^ one.addr) & one.netmask) == 0u);
        if ((has && (!*on_net || one.netmask > best.netmask)) || best.addr == 0u)
        {
            best = one;
            *on_net = has;
        }
    }
    return best;
}

// --- the statics the entries delegate to -----------------------------------

// Zeroes the interface entry and every IPv6 address on it, then writes the link, the RFC 894 48-bit
// address and the MTU. A rebind therefore lands in the state its operands alone name.
static void netif_bind_at(embed_u8 *work, embed_u8 index)
{
    NetifIo *io = NETIF_IO(work);
    NetifEntry *entry = NETIF_AT(work, index);
    mmgr_buf_zero(entry, EMBED_SIZEOF(*entry));
    netif_drop_addr4(work, index);
    entry->phy = io->bind_args.phy;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = entry->hwaddr, .at = io->bind_args.hwaddr, .size = IDEMIP_MAC_LEN);
    entry->mtu = io->bind_args.mtu;
#if IDEMIP_ENABLE_IPV6
    netif_drop_addr6(work, index);
#endif
}

// Zeroes the interface entry and every IPv6 address on it, leaving a null link, which every other
// entry reads as unbound.
static void netif_unbind_at(embed_u8 *work, embed_u8 index)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = NETIF_AT(work, index), .val = 0, .bytes = EMBED_SIZEOF(NetifEntry));
    netif_drop_addr4(work, index);
#if IDEMIP_ENABLE_IPV6
    netif_drop_addr6(work, index);
#endif
}

// Copies one interface's whole record into the operand block. hwaddr points at the entry's own
// octets in this borrow.
static void netif_report(embed_u8 *work, embed_u8 index)
{
    NetifIo *io = NETIF_IO(work);
    const NetifEntry *entry = NETIF_AT(work, index);
    io->phy = entry->phy;
    io->hwaddr = entry->hwaddr;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    io->security = entry->security;
#endif
    io->addr = entry->addr;
    io->netmask = entry->netmask;
    io->gw = entry->gw;
    io->mtu = entry->mtu;
    io->mtu6 = entry->mtu6;
    io->flags = entry->flags;
    io->chksum = entry->chksum;
    io->index = index;
}

// RFC 1122 sec 3.3.1.1 (b): "If the IP destination address bits extracted by the address mask match
// the IP source address bits extracted by the same mask, then the destination is on the
// corresponding connected network". The same section's special cases, "For a limited broadcast or a
// multicast address, simply pass the datagram to the link layer for the appropriate interface", are
// on the link without extracting anything, which is the form an address this host does not have yet
// still sends. An interface with no address extracts no bits, so nothing else is on its link.
static embed_bool netif_on_link(embed_u8 *work, embed_u8 index, embed_u32 dst)
{
    if (dst == NETIF_IP4_LIMITED_BROADCAST || netif_ip4_multicast(dst))
    {
        return EMBED_TRUE;
    }
    embed_bool on_net = EMBED_FALSE;
    (void)netif_addr4_near(work, index, dst, &on_net);
    return on_net;
}

#if IDEMIP_ENABLE_IPV6

// Copies one address slot into the operand block. addr6 points at the slot's own octets in this
// borrow.
static void netif_report_addr6(embed_u8 *work, embed_u8 index, embed_u8 slot)
{
    NetifIo *io = NETIF_IO(work);
    const NetifAddr6Entry *addr6 = NETIF_ADDR6_AT(work, index, slot);
    io->addr6 = addr6->addr;
    io->preferred_s = addr6->preferred_s;
    io->valid_s = addr6->valid_s;
    io->addr6_state = (IdemIpNetifAddr6State)addr6->state;
    io->addr6_temporary = addr6->temporary;
    io->index = index;
    io->slot = slot;
}

// RFC 4862 sec 5.5.4: "A preferred address becomes deprecated when its preferred lifetime expires",
// and "An address (and its association with an interface) becomes invalid when its valid lifetime
// expires". An invalidated slot is zeroed, which returns it to IDEMIP_NETIF_ADDR6_INVALID and so to
// the free list. The valid lifetime retires a slot in any state; the preferred lifetime deprecates
// only one the RFC names preferred.
static embed_u8 netif_age_addr6(embed_u8 *work, embed_u32 now_ms)
{
    NetifCtx *ctx = NETIF_CTX(work);
    // The caller's 32-bit reading, extended across its wrap into the one clock every deadline sits
    // on. Reaching a deadline is one comparison of two clock values: nothing is scaled here.
    IdemIpMs now = idemip_ms_extend(&ctx->tick_ms, &ctx->tick_hi, now_ms);

    embed_u8 moved = 0u;
    for (embed_u8 i = 0u; i < IDEMIP_NETIF_COUNT; i++)
    {
        for (embed_u8 s = 0u; s < IDEMIP_IP6_ADDRESSES; s++)
        {
            NetifAddr6Entry *addr6 = NETIF_ADDR6_AT(work, i, s);
            if (addr6->state == (embed_u8)IDEMIP_NETIF_ADDR6_INVALID)
            {
                continue;
            }
            if (now >= EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &addr6->valid_at))
            {
                mmgr_buf_zero(addr6, EMBED_SIZEOF(*addr6));
                moved = (embed_u8)(moved + 1u);
                continue;
            }
            if (addr6->state == (embed_u8)IDEMIP_NETIF_ADDR6_PREFERRED &&
                now >= EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &addr6->preferred_at))
            {
                addr6->state = (embed_u8)IDEMIP_NETIF_ADDR6_DEPRECATED;
                moved = (embed_u8)(moved + 1u);
            }
        }
    }
    return moved;
}

#endif // IDEMIP_ENABLE_IPV6

// --- the entries -----------------------------------------------------------

// Zeroes the context and both tables, then stamps the context. A zeroed interface holds a null phy
// and a zeroed address table holds IDEMIP_NETIF_ADDR6_INVALID in every slot, which is the state
// every other entry reads as empty. The operand block is the caller's and is left alone.
void idemip_netif_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_NETIF_OFF_CTX, .val = 0,
               .bytes = (embed_word)IDEMIP_NETIF_OFF_END - IDEMIP_NETIF_OFF_CTX);
    NETIF_CTX(work)->ready = NETIF_READY;
    NETIF_IO(work)->status = IDEMIP_OK;
}

// RFC 894 bounds the data field: "the maximum length of an IP datagram sent over an Ethernet is 1500
// octets". An MTU outside that, a missing link and a missing hardware address are all ERR: no retry
// turns any of them into a frame this link can carry.
//
// RFC 1122 sec 3.3.3: "The MTU of each physical interface MUST be configurable."
// RFC 1812 sec 3.3.4: "The MTU of each logical interface MUST be configurable within the range of legal MTUs for the
// interface."
// RFC 1812 sec 3.3.4: "a router MUST NOT allow an MTU to be set which would allow sending of frames larger than those
// allowed by the Link Layer protocol."
void idemip_netif_bind(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    NetifIo *io = NETIF_IO(work);
    io->status = IDEMIP_ERR;
    if (NETIF_CTX(work)->ready != NETIF_READY || io->bind_args.index >= IDEMIP_NETIF_COUNT ||
        io->bind_args.hwaddr == EMBED_NULL || io->bind_args.phy == EMBED_NULL)
    {
        return;
    }
    if (io->bind_args.mtu == 0u || io->bind_args.mtu > IDEMIP_ETH_MAX_PAYLOAD)
    {
        return;
    }
    netif_bind_at(work, io->bind_args.index);
    io->status = IDEMIP_OK;
}

// RFC 4862 sec 2, an invalid address "is not assigned to any interface". An index inside the table
// is dropped whether or not it held a link, so the entry ends where the call names either way.
void idemip_netif_unbind(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    NetifIo *io = NETIF_IO(work);
    io->status = IDEMIP_ERR;
    if (NETIF_CTX(work)->ready != NETIF_READY || io->if_args.index >= IDEMIP_NETIF_COUNT)
    {
        return;
    }
    netif_unbind_at(work, io->if_args.index);
    io->status = IDEMIP_OK;
}

// RFC 1122 sec 3.3.1.6 makes the IP address, the address mask and the gateway configurable.
// RFC 1122 sec 3.2.1.3 bars the broadcast, multicast and loopback forms from an interface's own
// address, and a barred form is ERR: no retry makes it a legal source address.
//
// RFC 1122 sec 3.2.2.9: "A host MUST support the first, and MAY implement all three, of the following methods for
// determining the address mask(s)"
// RFC 1122 sec 3.3.1.6: "The following information MUST be configurable"
void idemip_netif_set_addr4(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    NetifIo *io = NETIF_IO(work);
    io->status = IDEMIP_ERR;
    if (NETIF_CTX(work)->ready != NETIF_READY || io->addr4_args.index >= IDEMIP_NETIF_COUNT)
    {
        return;
    }
    NetifEntry *entry = NETIF_AT(work, io->addr4_args.index);
    if (entry->phy == EMBED_NULL)
    {
        return;
    }
    if (netif_addr4_barred(io->addr4_args.addr, io->addr4_args.netmask, entry->flags))
    {
        return;
    }
    entry->addr = io->addr4_args.addr;
    entry->netmask = io->addr4_args.netmask;
    entry->gw = io->addr4_args.gw;
    // An address has one slot, so the one that add_addr4 gave it goes.
    const embed_u8 second = netif_addr4_slot(work, io->addr4_args.index, entry->addr, 1u);
    if (second < IDEMIP_IP4_ADDRESSES)
    {
        mmgr_buf_zero(NETIF_ADDR4_AT(work, io->addr4_args.index, second - 1u),
                      EMBED_SIZEOF(*NETIF_ADDR4_AT(work, io->addr4_args.index, second - 1u)));
    }
    io->status = IDEMIP_OK;
}

// The interface of the operands of an IPv4 address, where it has a link.
static NetifEntry *netif_addr4_named(embed_u8 *work)
{
    const NetifIo *const io = NETIF_IO(work);
    if (NETIF_CTX(work)->ready != NETIF_READY || io->addr4_args.index >= IDEMIP_NETIF_COUNT)
    {
        return EMBED_NULL;
    }
    NetifEntry *const entry = NETIF_AT(work, io->addr4_args.index);
    return (entry->phy != EMBED_NULL) ? entry : EMBED_NULL;
}

// RFC 791 sec 3.2: "there must be a mapping between internet host addresses and network/host interfaces that allows
// several internet addresses to correspond to one interface."
//
// RFC 791 sec 3.2: "The local address, assigned by the local network, must allow for a single physical host to act as
// several distinct internet hosts."
//
// RFC 791 sec 2.3: "a single physical host must be able to act as if it were several distinct hosts to the extent of
// using several distinct internet addresses"
void idemip_netif_add_addr4(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    NetifIo *const io = NETIF_IO(work);
    const NetifAddr4Args *const args = &io->addr4_args;
    io->status = IDEMIP_ERR;
    const NetifEntry *const entry = netif_addr4_named(work);
    if (entry == EMBED_NULL || args->addr == 0u || netif_addr4_barred(args->addr, args->netmask, entry->flags))
    {
        return;
    }
    for (embed_u8 i = 0u; i < IDEMIP_NETIF_COUNT; i++)
    {
        const embed_u8 has = netif_addr4_slot(work, i, args->addr, 0u);
        if (has < IDEMIP_IP4_ADDRESSES && (i != args->index || has == 0u))
        {
            return;
        }
    }
    embed_u8 slot = netif_addr4_slot(work, args->index, args->addr, 1u);
    slot = (slot < IDEMIP_IP4_ADDRESSES) ? slot : netif_addr4_slot(work, args->index, 0u, 1u);
    if (slot >= IDEMIP_IP4_ADDRESSES)
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    *NETIF_ADDR4_AT(work, args->index, slot - 1u) = (NetifAddr4Entry){.addr = args->addr, .netmask = args->netmask};
    io->status = IDEMIP_OK;
}

void idemip_netif_remove_addr4(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    NetifIo *const io = NETIF_IO(work);
    const NetifAddr4Args *const args = &io->addr4_args;
    io->status = IDEMIP_ERR;
    if (netif_addr4_named(work) == EMBED_NULL || args->addr == 0u)
    {
        return;
    }
    const embed_u8 slot = netif_addr4_slot(work, args->index, args->addr, 1u);
    if (slot < IDEMIP_IP4_ADDRESSES)
    {
        mmgr_buf_zero(NETIF_ADDR4_AT(work, args->index, slot - 1u),
                      EMBED_SIZEOF(*NETIF_ADDR4_AT(work, args->index, slot - 1u)));
        io->status = IDEMIP_OK;
    }
}

void idemip_netif_get_addr4(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    NetifIo *const io = NETIF_IO(work);
    const NetifAddr4Args *const args = &io->addr4_args;
    io->status = IDEMIP_ERR;
    if (netif_addr4_named(work) == EMBED_NULL || args->slot >= IDEMIP_IP4_ADDRESSES)
    {
        return;
    }
    const NetifAddr4Entry one = netif_addr4_at(work, args->index, args->slot);
    if (one.addr != 0u)
    {
        netif_report(work, args->index);
        io->addr = one.addr;
        io->netmask = one.netmask;
        io->status = IDEMIP_OK;
    }
}

// RFC 4861 sec 6.3.4: "hosts SHOULD copy the option's value into LinkMTU so long as the value is
// greater than or equal to the minimum link MTU [IPv6] and does not exceed the maximum LinkMTU value
// specified in the link-type-specific document". The floor is RFC 8200 sec 5's 1280 octets, the
// ceiling is the MTU bind took for this link. Outside that the value is ERR: it is the option's own
// value and no later tick changes it.
void idemip_netif_set_mtu(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    NetifIo *io = NETIF_IO(work);
    io->status = IDEMIP_ERR;
    if (NETIF_CTX(work)->ready != NETIF_READY || io->if_args.index >= IDEMIP_NETIF_COUNT)
    {
        return;
    }
    NetifEntry *entry = NETIF_AT(work, io->if_args.index);
    if (entry->phy == EMBED_NULL || io->if_args.mtu < IDEMIP_IPV6_MIN_MTU || io->if_args.mtu > entry->mtu)
    {
        return;
    }
    entry->mtu6 = io->if_args.mtu;
    io->status = IDEMIP_OK;
}

// RFC 1122 sec 3.2.1.3 broadcast forms and RFC 1112 group membership run per interface, so the flags
// that say which the link carries are one word on the entry. The raised bits go up, then the cleared
// bits come down, so a bit named in both ends down.
void idemip_netif_set_flags(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    NetifIo *io = NETIF_IO(work);
    io->status = IDEMIP_ERR;
    if (NETIF_CTX(work)->ready != NETIF_READY || io->if_args.index >= IDEMIP_NETIF_COUNT ||
        (io->if_args.set & (embed_u16)~IDEMIP_NETIF_FLAG_MASK) != 0u ||
        (io->if_args.clear & (embed_u16)~IDEMIP_NETIF_FLAG_MASK) != 0u)
    {
        return;
    }
    NetifEntry *entry = NETIF_AT(work, io->if_args.index);
    if (entry->phy == EMBED_NULL)
    {
        return;
    }
    const embed_u16 next = (embed_u16)((entry->flags | io->if_args.set) & (embed_u16)~io->if_args.clear);
    // The loopback flag is what admitted the addresses this interface holds: RFC 1122 sec 3.2.1.3
    // case (g) says a 127 address "MUST NOT appear outside a host", and RFC 4291 sec 2.5.3 says ::1
    // "must not be assigned to any physical interface". Lowering the flag would leave those on an
    // interface with a link, so the addresses are tested against the flags they would end up under
    // and the call is refused rather than the addresses quietly becoming illegal.
    if ((next & (embed_u16)IDEMIP_NETIF_FLAG_LOOPBACK) == 0u)
    {
        for (embed_u8 s = 0u; s < IDEMIP_IP4_ADDRESSES; s++)
        {
            const NetifAddr4Entry one = netif_addr4_at(work, io->if_args.index, s);
            if (one.addr != 0u && netif_addr4_barred(one.addr, one.netmask, next))
            {
                return;
            }
        }
#if IDEMIP_ENABLE_IPV6
        for (embed_u8 s = 0u; s < IDEMIP_IP6_ADDRESSES; s++)
        {
            const NetifAddr6Entry *addr6 = NETIF_ADDR6_AT(work, io->if_args.index, s);
            if (addr6->state != (embed_u8)IDEMIP_NETIF_ADDR6_INVALID && netif_addr6_barred(addr6->addr, next))
            {
                return;
            }
        }
#endif
    }
    entry->flags = next;
    io->status = IDEMIP_OK;
}

// A header whose bit is set here is left to the MAC, so RFC 1071 is not run over it.
void idemip_netif_set_offload(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    NetifIo *io = NETIF_IO(work);
    io->status = IDEMIP_ERR;
    if (NETIF_CTX(work)->ready != NETIF_READY || io->if_args.index >= IDEMIP_NETIF_COUNT ||
        (io->if_args.chksum & (embed_u16)~IDEMIP_NETIF_CHKSUM_MASK) != 0u)
    {
        return;
    }
    NetifEntry *entry = NETIF_AT(work, io->if_args.index);
    if (entry->phy == EMBED_NULL)
    {
        return;
    }
    entry->chksum = io->if_args.chksum;
    io->status = IDEMIP_OK;
}

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
// The system parameters are one set, and each interface names it.
static embed_bool netif_one_system(embed_u8 *work, const Ip4SecurityPort *port)
{
    embed_bool same = EMBED_TRUE;
    for (embed_u8 i = 0u; i < IDEMIP_NETIF_COUNT; i++)
    {
        const Ip4SecurityPort *const other = NETIF_AT(work, i)->security;
        same = (embed_bool)(same && (other == EMBED_NULL || other->system == port->system));
    }
    return same;
}

// RFC 1108 sec 2.5: "In every intermediate or end system, the following relationship must hold for these parameters for
// all network interfaces."
//
// RFC 1108 sec 2.7: "the parameters PORT-BSO-REQUIRED-TRANSMIT and PORT-BSO-REQUIRED-RECEIVE are used to specify the
// local security policy with regard to requiring the presence of this option on transmitted and received datagrams,
// respectively, on a per-port basis."
void idemip_netif_set_security(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    NetifIo *const io = NETIF_IO(work);
    const Ip4SecurityPort *const port = io->if_args.security;
    io->status = IDEMIP_ERR;
    if (NETIF_CTX(work)->ready != NETIF_READY || io->if_args.index >= IDEMIP_NETIF_COUNT ||
        NETIF_AT(work, io->if_args.index)->phy == EMBED_NULL)
    {
        return;
    }
    if (port != EMBED_NULL && (!ip4_security.port_ok(port) || !netif_one_system(work, port)))
    {
        return;
    }
    NETIF_AT(work, io->if_args.index)->security = port;
    io->status = IDEMIP_OK;
}
#endif

// RFC 1122 sec 3.3.1.1 names the record a route decision reads. An entry with no link is not an
// interface, and no retry gives it one, so it is ERR.
//
// RFC 1122 sec 3.3.7: "A host SHOULD provide a way for higher-layer protocols or applications to determine which of the
// host's connected network(s) support IP multicast addressing."
void idemip_netif_get(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    NetifIo *io = NETIF_IO(work);
    io->status = IDEMIP_ERR;
    io->phy = EMBED_NULL;
    io->hwaddr = EMBED_NULL;
    if (NETIF_CTX(work)->ready != NETIF_READY || io->if_args.index >= IDEMIP_NETIF_COUNT)
    {
        return;
    }
    if (NETIF_AT(work, io->if_args.index)->phy == EMBED_NULL)
    {
        return;
    }
    netif_report(work, io->if_args.index);
    io->status = IDEMIP_OK;
}

// RFC 1122 sec 3.2.1.3, "the IP source address MUST be one of its own IP addresses". Walks the
// bound interfaces for the one holding the named address. A miss is ERR: the table is what it is,
// and no later tick puts the address on an interface.
//
// RFC 1122 sec 3.2.1.3 (a): "{ 0, 0 } This host on this network. MUST NOT be sent, except as a
// source address as part of an initialization procedure by which the host learns its own IP
// address." A bound interface is zeroed until set_addr4 gives it one, so 0.0.0.0 is the address it
// does not have rather than an address it holds.
//
// RFC 791 sec 2.3: "provision must be made for a host to have several physical interfaces to the network with each
// having several logical internet addresses"
void idemip_netif_find4(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    NetifIo *io = NETIF_IO(work);
    io->status = IDEMIP_ERR;
    if (NETIF_CTX(work)->ready != NETIF_READY || io->route_args.dst == 0u)
    {
        return;
    }
    for (embed_u8 i = 0u; i < IDEMIP_NETIF_COUNT; i++)
    {
        const embed_u8 slot = netif_addr4_slot(work, i, io->route_args.dst, 0u);
        if (slot < IDEMIP_IP4_ADDRESSES)
        {
            const NetifAddr4Entry one = netif_addr4_at(work, i, slot);
            netif_report(work, i);
            io->addr = one.addr;
            io->netmask = one.netmask;
            io->status = IDEMIP_OK;
            return;
        }
    }
}

// RFC 1122 sec 3.3.4.3: "If the remote Internet address lies on one of the (sub-) nets to which the host is directly
// connected, a corresponding source address may be chosen".
void idemip_netif_near4(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    NetifIo *const io = NETIF_IO(work);
    const NetifRouteArgs args = io->route_args;
    io->status = IDEMIP_ERR;
    if (NETIF_CTX(work)->ready != NETIF_READY || args.index >= IDEMIP_NETIF_COUNT ||
        NETIF_AT(work, args.index)->phy == EMBED_NULL)
    {
        return;
    }
    embed_bool on_net = EMBED_FALSE;
    const NetifAddr4Entry one = netif_addr4_near(work, args.index, args.dst, &on_net);
    netif_report(work, args.index);
    io->addr = one.addr;
    io->netmask = one.netmask;
    io->status = IDEMIP_OK;
}

// RFC 1122 sec 3.3.1.1 extracts both addresses with the mask and compares them. The answer is OK
// whichever way it went, the decision itself being the result; only an entry with no mask to extract
// by is ERR.
void idemip_netif_local4(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    NetifIo *io = NETIF_IO(work);
    io->status = IDEMIP_ERR;
    io->local = EMBED_FALSE;
    if (NETIF_CTX(work)->ready != NETIF_READY || io->route_args.index >= IDEMIP_NETIF_COUNT)
    {
        return;
    }
    const NetifEntry *entry = NETIF_AT(work, io->route_args.index);
    if (entry->phy == EMBED_NULL)
    {
        return;
    }
    io->local = netif_on_link(work, io->route_args.index, io->route_args.dst);
    io->status = IDEMIP_OK;
}

#if IDEMIP_ENABLE_IPV6

// RFC 4862 sec 5.4 starts an address tentative, sec 2 orders the two lifetimes: "The valid lifetime
// must be greater than or equal to the preferred lifetime". An address already on the interface is
// rewritten in its slot, which is what RFC 4862 sec 5.5.3 e) does to a lifetime a later
// advertisement revises. A table with no free slot is BUSY: RFC 4862 sec 5.5.4 invalidates a slot
// when its valid lifetime expires, so a later tick frees one.
void idemip_netif_add_addr6(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    NetifIo *io = NETIF_IO(work);
    io->status = IDEMIP_ERR;
    if (NETIF_CTX(work)->ready != NETIF_READY || io->addr6_args.index >= IDEMIP_NETIF_COUNT ||
        io->addr6_args.addr == EMBED_NULL || io->addr6_args.state == IDEMIP_NETIF_ADDR6_INVALID ||
        io->addr6_args.state > IDEMIP_NETIF_ADDR6_OPTIMISTIC || io->addr6_args.valid_s < io->addr6_args.preferred_s)
    {
        return;
    }
#if !IDEMIP_ENABLE_ND6_OPTIMISTIC_DAD
    // A build without RFC 4429 holds no Optimistic Address.
    if (io->addr6_args.state == IDEMIP_NETIF_ADDR6_OPTIMISTIC)
    {
        return;
    }
#endif
    const NetifEntry *entry = NETIF_AT(work, io->addr6_args.index);
    if (entry->phy == EMBED_NULL || netif_addr6_barred(io->addr6_args.addr, entry->flags))
    {
        return;
    }

    embed_u8 slot = (embed_u8)IDEMIP_IP6_ADDRESSES;
    for (embed_u8 s = 0u; s < IDEMIP_IP6_ADDRESSES; s++)
    {
        const NetifAddr6Entry *held = NETIF_ADDR6_AT(work, io->addr6_args.index, s);
        if (held->state != (embed_u8)IDEMIP_NETIF_ADDR6_INVALID && netif_ip6_same(held->addr, io->addr6_args.addr))
        {
            slot = s;
            break;
        }
        if (held->state == (embed_u8)IDEMIP_NETIF_ADDR6_INVALID && slot == (embed_u8)IDEMIP_IP6_ADDRESSES)
        {
            slot = s;
        }
    }
    if (slot >= IDEMIP_IP6_ADDRESSES)
    {
        io->status = IDEMIP_BUSY;
        return;
    }

    NetifAddr6Entry *addr6 = NETIF_ADDR6_AT(work, io->addr6_args.index, slot);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = addr6->addr, .at = io->addr6_args.addr, .size = IDEMIP_IP6_ADDR_LEN);
    addr6->preferred_s = io->addr6_args.preferred_s;
    addr6->valid_s = io->addr6_args.valid_s;
    // A lifetime starts when the address is assigned, so it takes the clock of the caller. The clock of the last tick
    // is older, and a lifetime from it ends too soon.
    NetifCtx *ctx = NETIF_CTX(work);
    const IdemIpMs now = idemip_ms_extend(&ctx->tick_ms, &ctx->tick_hi, io->now_ms);
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &addr6->valid_at,
               .count = netif_deadline(now, io->addr6_args.valid_s));
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &addr6->preferred_at,
               .count = netif_deadline(now, io->addr6_args.preferred_s));
    addr6->state = (embed_u8)io->addr6_args.state;
    addr6->temporary = io->addr6_args.temporary;
    netif_report_addr6(work, io->addr6_args.index, slot);
    io->status = IDEMIP_OK;
}

// RFC 4862 sec 2, an invalid address "is not assigned to any interface", so the slot is zeroed back
// to it. An address the interface does not hold is ERR: the table holds what it holds, and no retry
// changes the answer.
void idemip_netif_remove_addr6(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    NetifIo *io = NETIF_IO(work);
    io->status = IDEMIP_ERR;
    if (NETIF_CTX(work)->ready != NETIF_READY || io->addr6_args.index >= IDEMIP_NETIF_COUNT ||
        io->addr6_args.addr == EMBED_NULL)
    {
        return;
    }
    for (embed_u8 s = 0u; s < IDEMIP_IP6_ADDRESSES; s++)
    {
        NetifAddr6Entry *addr6 = NETIF_ADDR6_AT(work, io->addr6_args.index, s);
        if (addr6->state != (embed_u8)IDEMIP_NETIF_ADDR6_INVALID && netif_ip6_same(addr6->addr, io->addr6_args.addr))
        {
            mmgr_buf_zero(addr6, EMBED_SIZEOF(*addr6));
            io->index = io->addr6_args.index;
            io->slot = s;
            io->status = IDEMIP_OK;
            return;
        }
    }
}

// RFC 4862 sec 5.4.3 matches a Target Address against the interface's own addresses. Walks every
// interface's slots. A miss is ERR for the same reason find4's is.
//
// A duplicate address is not one of them: sec 5.4.5 says one "MUST NOT be assigned to an interface".
// Nor is a tentative one, which sec 5.4 says "is not considered 'assigned to an interface' in the
// traditional sense" and whose other packets "should be silently discarded"; the Target Address match
// sec 5.4.3 does want it, so that arrives through @ref NetifAddr6Args::tentative.
void idemip_netif_find_addr6(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    NetifIo *io = NETIF_IO(work);
    io->status = IDEMIP_ERR;
    io->addr6 = EMBED_NULL;
    if (NETIF_CTX(work)->ready != NETIF_READY || io->addr6_args.addr == EMBED_NULL)
    {
        return;
    }
    for (embed_u8 i = 0u; i < IDEMIP_NETIF_COUNT; i++)
    {
        if (NETIF_AT(work, i)->phy == EMBED_NULL)
        {
            continue;
        }
        for (embed_u8 s = 0u; s < IDEMIP_IP6_ADDRESSES; s++)
        {
            const NetifAddr6Entry *addr6 = NETIF_ADDR6_AT(work, i, s);
            if (!netif_addr6_assigned(addr6->state, io->addr6_args.tentative))
            {
                continue;
            }
            if (netif_ip6_same(addr6->addr, io->addr6_args.addr))
            {
                netif_report_addr6(work, i, s);
                io->status = IDEMIP_OK;
                return;
            }
        }
    }
}

// RFC 4862 sec 2 names the state and the two lifetimes an assigned address carries. A slot holding
// IDEMIP_NETIF_ADDR6_INVALID carries none of them, so it is ERR.
void idemip_netif_get_addr6(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    NetifIo *io = NETIF_IO(work);
    io->status = IDEMIP_ERR;
    io->addr6 = EMBED_NULL;
    if (NETIF_CTX(work)->ready != NETIF_READY || io->addr6_args.index >= IDEMIP_NETIF_COUNT ||
        io->addr6_args.slot >= IDEMIP_IP6_ADDRESSES)
    {
        return;
    }
    if (NETIF_ADDR6_AT(work, io->addr6_args.index, io->addr6_args.slot)->state == (embed_u8)IDEMIP_NETIF_ADDR6_INVALID)
    {
        return;
    }
    netif_report_addr6(work, io->addr6_args.index, io->addr6_args.slot);
    io->status = IDEMIP_OK;
}

// RFC 4862 sec 5.5.4, "A preferred address becomes deprecated when its preferred lifetime expires".
// The sweep is the whole table, and the millisecond it ran at is kept so a later add ages from it.
void idemip_netif_tick(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    NetifIo *io = NETIF_IO(work);
    io->status = IDEMIP_ERR;
    io->aged = 0u;
    if (NETIF_CTX(work)->ready != NETIF_READY)
    {
        return;
    }
    // The sweep moves the clock of the context.
    io->aged = netif_age_addr6(work, io->now_ms);
    io->status = IDEMIP_OK;
}

void idemip_netif_wait(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    NetifIo *const io = NETIF_IO(work);
    const NetifCtx *const ctx = NETIF_CTX(work);
    io->status = IDEMIP_ERR;
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (ctx->ready != NETIF_READY)
    {
        return;
    }
    embed_u32 last = ctx->tick_ms;
    embed_u32 high = ctx->tick_hi;
    const IdemIpMs now = idemip_ms_extend(&last, &high, io->now_ms);
    IdemIpMs next = (IdemIpMs)NETIF_DEADLINE_NEVER;
    for (embed_u8 i = 0u; i < IDEMIP_NETIF_COUNT; i++)
    {
        for (embed_u8 slot = 0u; slot < IDEMIP_IP6_ADDRESSES; slot++)
        {
            const NetifAddr6Entry *const addr6 = NETIF_ADDR6_AT(work, i, slot);
            if (addr6->state == (embed_u8)IDEMIP_NETIF_ADDR6_INVALID)
            {
                continue;
            }
            // The preferred lifetime is never the longer one.
            const embed_stored_u64 *const end =
                (addr6->state == (embed_u8)IDEMIP_NETIF_ADDR6_PREFERRED) ? &addr6->preferred_at : &addr6->valid_at;
            const IdemIpMs at = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = end);
            next = (at < next) ? at : next;
        }
    }
    if (next != (IdemIpMs)NETIF_DEADLINE_NEVER)
    {
        io->until_ms = ms.nearer(io->until_ms, now, next);
    }
    io->status = IDEMIP_OK;
}

#endif // IDEMIP_ENABLE_IPV6

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_ETHERNET
