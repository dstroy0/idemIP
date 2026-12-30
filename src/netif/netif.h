// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file netif.h
 * @brief The interface record: the addresses an outbound datagram is routed by, and the link it
 *        leaves through.
 *
 * RFC 1122 sec 3.3.1.1 routes by the pair an interface holds, "The address mask (particular to a
 * local IP address for a multihomed host)... If the IP destination address bits extracted by the
 * address mask match the IP source address bits extracted by the same mask, then the destination is
 * on the corresponding connected network". RFC 1122 sec 3.3.1.6 makes the IP address, the address
 * mask and the gateway list configurable.
 *
 * The IPv6 addresses are a second table, IDEMIP_IP6_ADDRESSES per interface, each carrying the
 * RFC 4862 sec 2 state and the preferred and valid lifetimes RFC 4862 sec 5.5.4 ages it by.
 *
 * An interface reaches its link through the phy borrow it was bound to. Nothing here touches that
 * borrow: it is an address this table carries, and phy's own entries are called with it.
 */

#ifndef IDEMIP_NETIF_H
#define IDEMIP_NETIF_H

#include "src/ethernet/ethernet.h" // IDEMIP_MAC_LEN, and through it the config
#include "src/ethernet/ethernet_defines.h"
#include "src/ip/ip4_security.h"
#include "src/ip/ipv6.h" // IDEMIP_IP6_ADDR_LEN, under the IPv6 gate
#include "src/ip/ipv6_defines.h"

#if IDEMIP_ENABLE_ETHERNET

EMBED_BEGIN_DECLS

/**
 * @brief True where an interface can have the mask @p addr_mask.
 *
 * RFC 1122 sec 3.2.2.9: "A host SHOULD make some reasonableness check on any address mask it installs". The check there
 * has a mask "either zero or else the 8 highest-order bits are on." RFC 1812 sec 2.2.5.2 has a mask with "a contiguous
 * string of ones at the more significant end", and "SHOULD reject configuration and routing information inconsistent
 * with that model". A mask of 31 or 32 bits stays, for RFC 3021 and for a link with one host.
 *
 * RFC 1812 sec 2.2.5.1: "The <Subnet-number> bits SHOULD be contiguous and fall between the <Network-number> and the
 * <Host-number> fields."
 */
EMBED_INLINE embed_bool idemip_netif_mask_ok(embed_u32 addr_mask)
{
    const embed_u32 host = ~addr_mask;
    return (embed_bool)(addr_mask == 0u || (addr_mask >= 0xFF000000u && (host & (host + 1u)) == 0u));
}

/**
 * @brief What an interface reports about itself, one bit each.
 *
 * @var IDEMIP_NETIF_FLAG_UP        the interface is administratively enabled
 * @var IDEMIP_NETIF_FLAG_LINK_UP   the phy reports the link usable
 * @var IDEMIP_NETIF_FLAG_BROADCAST the link carries the RFC 1122 sec 3.2.1.3 broadcast forms
 * @var IDEMIP_NETIF_FLAG_LOOPBACK  the interface is the RFC 1122 sec 3.2.1.3 case (g) loopback
 * @var IDEMIP_NETIF_FLAG_MULTICAST the link carries group traffic (RFC 1112, RFC 2710)
 * @var IDEMIP_NETIF_FLAG_ETHARP    RFC 826 resolution runs on this interface
 * @var IDEMIP_NETIF_FLAG_IP6_OFF   the interface sends no IPv6 packet and takes none. RFC 4862 sec 5.4.5 has that for
 *                                  a hardware address that another node has too
 * @var IDEMIP_NETIF_FLAG_TUNNEL    the interface is a tunnel with no neighbors: it has no group, no link-local
 *                                  destination and no IPv4. sixrd_if.h raises the flag
 */
EMBED_ENUM_BYTE(IdemIpNetifFlag, IDEMIP_NETIF_FLAG_UP = 0x0001, IDEMIP_NETIF_FLAG_LINK_UP = 0x0002,
                IDEMIP_NETIF_FLAG_BROADCAST = 0x0004, IDEMIP_NETIF_FLAG_LOOPBACK = 0x0008,
                IDEMIP_NETIF_FLAG_MULTICAST = 0x0010, IDEMIP_NETIF_FLAG_ETHARP = 0x0020,
                IDEMIP_NETIF_FLAG_IP6_OFF = 0x0040, IDEMIP_NETIF_FLAG_TUNNEL = 0x0080, );

/** @brief Every flag a caller may set, so a reserved bit is refused rather than stored. */
#define IDEMIP_NETIF_FLAG_MASK                                                                                         \
    ((embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP | IDEMIP_NETIF_FLAG_BROADCAST |                      \
                 IDEMIP_NETIF_FLAG_LOOPBACK | IDEMIP_NETIF_FLAG_MULTICAST | IDEMIP_NETIF_FLAG_ETHARP |                 \
                 IDEMIP_NETIF_FLAG_IP6_OFF | IDEMIP_NETIF_FLAG_TUNNEL))

/**
 * @brief Which header's checksum the MAC computes, so this stack does not.
 *
 * One bit per header a checksum covers: RFC 791 sec 3.1 Header Checksum, RFC 768 the UDP checksum,
 * RFC 9293 sec 3.1 the TCP checksum, RFC 792 the ICMP checksum, and RFC 4443 sec 2.3 the ICMPv6
 * checksum, which is computed over the RFC 8200 pseudo-header.
 */
EMBED_ENUM_BYTE(IdemIpNetifChksum, IDEMIP_NETIF_CHKSUM_IP4 = 0x0001, IDEMIP_NETIF_CHKSUM_UDP4 = 0x0002,
                IDEMIP_NETIF_CHKSUM_TCP4 = 0x0004, IDEMIP_NETIF_CHKSUM_ICMP4 = 0x0008,
                IDEMIP_NETIF_CHKSUM_UDP6 = 0x0010, IDEMIP_NETIF_CHKSUM_TCP6 = 0x0020,
                IDEMIP_NETIF_CHKSUM_ICMP6 = 0x0040, );

/** @brief Every offload bit a caller may set. */
#define IDEMIP_NETIF_CHKSUM_MASK                                                                                       \
    ((embed_u16)(IDEMIP_NETIF_CHKSUM_IP4 | IDEMIP_NETIF_CHKSUM_UDP4 | IDEMIP_NETIF_CHKSUM_TCP4 |                       \
                 IDEMIP_NETIF_CHKSUM_ICMP4 | IDEMIP_NETIF_CHKSUM_UDP6 | IDEMIP_NETIF_CHKSUM_TCP6 |                     \
                 IDEMIP_NETIF_CHKSUM_ICMP6))

/**
 * @brief What an address on an interface is, in the RFC 4862 sec 2 words.
 *
 * @var IDEMIP_NETIF_ADDR6_INVALID    "an address that is not assigned to any interface"; the free
 *                                    slot, so a zeroed table holds none
 * @var IDEMIP_NETIF_ADDR6_TENTATIVE  "an address whose uniqueness on a link is being verified,
 *                                    prior to its assignment to an interface"
 * @var IDEMIP_NETIF_ADDR6_PREFERRED  "an address assigned to an interface whose use by upper-layer
 *                                    protocols is unrestricted"
 * @var IDEMIP_NETIF_ADDR6_DEPRECATED "an address assigned to an interface whose use is discouraged,
 *                                    but not forbidden"
 * @var IDEMIP_NETIF_ADDR6_DUPLICATE  RFC 4862 sec 5.4.5, a tentative address Duplicate Address
 *                                    Detection found in use
 * @var IDEMIP_NETIF_ADDR6_OPTIMISTIC RFC 4429 sec 1.3, "an address that is assigned to an interface
 *                                    and available for use, subject to restrictions, while its
 *                                    uniqueness on a link is being verified". Input delivers to it.
 *                                    sec 2.1: "Implementations should treat an address in state
 *                                    Optimistic as if it were in state Deprecated", so source
 *                                    selection gets it with Ip6SelectSourceArgs::deprecated set. The
 *                                    sec 3.2 send rules are the caller's: "A node MUST NOT use an
 *                                    Optimistic Address as the source address of a Neighbor
 *                                    Solicitation", nor of "a Router Solicitation with a SLLAO", and
 *                                    a packet from it to a neighbor of no known link-layer address
 *                                    "MUST NOT perform Address Resolution". When the procedure ends,
 *                                    the caller assigns the address again as preferred. With
 *                                    IDEMIP_ENABLE_ND6_OPTIMISTIC_DAD at 0, add_addr6 refuses it
 */
EMBED_ENUM_BYTE(IdemIpNetifAddr6State, IDEMIP_NETIF_ADDR6_INVALID = 0, IDEMIP_NETIF_ADDR6_TENTATIVE,
                IDEMIP_NETIF_ADDR6_PREFERRED, IDEMIP_NETIF_ADDR6_DEPRECATED, IDEMIP_NETIF_ADDR6_DUPLICATE,
                IDEMIP_NETIF_ADDR6_OPTIMISTIC, );

/**
 * @brief A lifetime that never expires.
 *
 * RFC 4861 sec 4.6.2, of both the Valid Lifetime and the Preferred Lifetime: "A value of all one
 * bits (0xffffffff) represents infinity."
 */
#define IDEMIP_NETIF_LIFETIME_INFINITE 0xFFFFFFFFu

/**
 * @brief What bind takes: the link an interface leaves through.
 *
 * @var NetifBindArgs::phy    the IDEMIP_PHY_BORROW bytes this interface's link was bound in, an
 *                            address this table carries and never dereferences
 * @var NetifBindArgs::hwaddr IDEMIP_MAC_LEN octets, the RFC 894 48-bit address, copied in
 * @var NetifBindArgs::mtu    the octets the link carries in one frame
 * @var NetifBindArgs::index  which interface, 0 through IDEMIP_NETIF_COUNT - 1
 */
typedef struct
{
    embed_u8 *phy;
    const embed_u8 *hwaddr;
    embed_u16 mtu;
    embed_u8 index;
} NetifBindArgs;

/**
 * @brief What an IPv4 assignment takes (RFC 1122 sec 3.3.1.6).
 *
 * @var NetifAddr4Args::addr  the local IP address, host order
 * @var NetifAddr4Args::netmask  the RFC 1122 sec 3.3.1.1 address mask, host order; unread by remove_addr4
 * @var NetifAddr4Args::gw    the RFC 1122 sec 3.3.1.2 default gateway, host order, which set_addr4 alone reads
 * @var NetifAddr4Args::index which interface
 * @var NetifAddr4Args::slot  which of the IDEMIP_IP4_ADDRESSES, read by get_addr4. Slot 0 is the one of set_addr4
 */
typedef struct
{
    embed_u32 addr;
    embed_u32 netmask;
    embed_u32 gw;
    embed_u8 index;
    embed_u8 slot;
} NetifAddr4Args;

/**
 * @brief What the per-interface settings take, and what a read names.
 *
 * @var NetifIfArgs::mtu    what set_mtu writes; unread by the others
 * @var NetifIfArgs::set    the flags set_flags raises, IDEMIP_NETIF_FLAG_MASK
 * @var NetifIfArgs::clear  the flags set_flags lowers, applied after @ref NetifIfArgs::set
 * @var NetifIfArgs::chksum what set_offload writes, IDEMIP_NETIF_CHKSUM_MASK
 * @var NetifIfArgs::security what set_security writes: the RFC 1108 sec 2.5 parameters, which stay with the caller,
 *                          or null for an interface that does not process the option
 * @var NetifIfArgs::index  which interface
 */
typedef struct
{
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    const Ip4SecurityPort *security;
#endif
    embed_u16 mtu;
    embed_u16 set;
    embed_u16 clear;
    embed_u16 chksum;
    embed_u8 index;
} NetifIfArgs;

/**
 * @brief What a route decision takes (RFC 1122 sec 3.3.1.1).
 *
 * @var NetifRouteArgs::dst   the destination address the local/remote decision is made on, host
 *                            order
 * @var NetifRouteArgs::index which interface local4 and near4 ask; unread by find4, which asks every one
 */
typedef struct
{
    embed_u32 dst;
    embed_u8 index;
} NetifRouteArgs;

#if IDEMIP_ENABLE_IPV6

/**
 * @brief What an IPv6 address operation takes.
 *
 * @var NetifAddr6Args::addr        IDEMIP_IP6_ADDR_LEN octets, copied in by add and matched by find
 * @var NetifAddr6Args::preferred_s the RFC 4861 sec 4.6.2 Preferred Lifetime, seconds
 * @var NetifAddr6Args::valid_s     the RFC 4861 sec 4.6.2 Valid Lifetime, seconds
 * @var NetifAddr6Args::state       the RFC 4862 sec 2 state add assigns
 * @var NetifAddr6Args::index       which interface
 * @var NetifAddr6Args::slot        which of that interface's IDEMIP_IP6_ADDRESSES, read by get_addr6
 * @var NetifAddr6Args::tentative   find_addr6 only: match a tentative address as well. RFC 4862 sec
 *                                  5.4 says a tentative address "is not considered 'assigned to an
 *                                  interface' in the traditional sense" and that packets addressed
 *                                  to it "should be silently discarded", so an ordinary input lookup
 *                                  leaves this false. The sec 5.4.3 Target Address match of a
 *                                  Neighbor Solicitation or Advertisement is the case that sets it.
 *                                  A duplicate address is never matched either way, sec 5.4.5
 *                                  barring it from being assigned at all
 * @var NetifAddr6Args::temporary   add_addr6 only: an RFC 8981 temporary address, which RFC 6724 sec 5 Rule 7 has
 *                                  as the source before a public one
 */
typedef struct
{
    const embed_u8 *addr;
    embed_u32 preferred_s;
    embed_u32 valid_s;
    IdemIpNetifAddr6State state;
    embed_u8 index;
    embed_u8 slot;
    embed_bool tentative;
    embed_bool temporary;
} NetifAddr6Args;

#endif // IDEMIP_ENABLE_IPV6

// The clock is not a tick operand. It was, and add_addr6 read the one the last tick left behind
// rather than the caller's own, so an address added before the first tick was stamped against a
// clock still at zero and the first real tick retired it. See NetifIo::now_ms.

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * Not on the namespace. An entry is a function of @c work alone, so everything a call reads and
 * everything it reports lives in the bytes the caller owns.
 *
 * @var NetifIo::bind_args   the link, the hardware address and the MTU bind takes
 * @var NetifIo::addr4_args  the address, mask and gateway set_addr4 takes
 * @var NetifIo::if_args     the MTU, flags and offload mask the setters take, and the index a read
 *                           names
 * @var NetifIo::route_args  the destination on_link and find4 decide on
 * @var NetifIo::addr6_args  the address, state and lifetimes the IPv6 entries take
 * @var NetifIo::now_ms      the millisecond clock the caller read before the call. Every deadline
 *                           this unit stamps and every age it compares comes from it, so no entry
 *                           reads a clock of its own and none reads the one another entry left.
 * @var NetifIo::status      what the call reports: OK, BUSY, or ERR
 * @var NetifIo::phy         the phy borrow the named interface is bound through
 * @var NetifIo::hwaddr      IDEMIP_MAC_LEN octets in this borrow, the named interface's address
 * @var NetifIo::addr        the named interface's local IP address, host order: its first one, or the one that find4,
 *                           near4 and get_addr4 name
 * @var NetifIo::netmask        the mask of that address, host order
 * @var NetifIo::gw          its default gateway, host order
 * @var NetifIo::mtu         the octets its link carries in one frame
 * @var NetifIo::mtu6        the MTU an RFC 4861 sec 4.6.4 MTU option revised it to, or 0
 * @var NetifIo::flags       its IdemIpNetifFlag set
 * @var NetifIo::chksum      its IdemIpNetifChksum offload set
 * @var NetifIo::security    its RFC 1108 parameters, or null
 * @var NetifIo::index       which interface find4 found, or which one a read named
 * @var NetifIo::local       what the RFC 1122 sec 3.3.1.1 local/remote decision answered
 * @var NetifIo::addr6       IDEMIP_IP6_ADDR_LEN octets in this borrow, what the IPv6 read reports
 * @var NetifIo::preferred_s its RFC 4861 sec 4.6.2 Preferred Lifetime, seconds
 * @var NetifIo::valid_s     its RFC 4861 sec 4.6.2 Valid Lifetime, seconds
 * @var NetifIo::addr6_state its RFC 4862 sec 2 state
 * @var NetifIo::addr6_temporary it is an RFC 8981 temporary address
 * @var NetifIo::slot        which of the interface's IDEMIP_IP6_ADDRESSES the IPv6 entry reached
 * @var NetifIo::aged        addresses the tick moved to a later RFC 4862 sec 5.5.4 state
 */
typedef struct
{
    NetifBindArgs bind_args;
    NetifAddr4Args addr4_args;
    NetifIfArgs if_args;
    NetifRouteArgs route_args;
#if IDEMIP_ENABLE_IPV6
    NetifAddr6Args addr6_args;
#endif

    embed_u32 now_ms;
    IdemIpStatus status;
    embed_u32 until_ms;
    embed_u8 *phy;
    const embed_u8 *hwaddr;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    const Ip4SecurityPort *security;
#endif
    embed_u32 addr;
    embed_u32 netmask;
    embed_u32 gw;
    embed_u16 mtu;
    embed_u16 mtu6;
    embed_u16 flags;
    embed_u16 chksum;
    embed_u8 index;
    embed_bool local;
#if IDEMIP_ENABLE_IPV6
    const embed_u8 *addr6;
    embed_u32 preferred_s;
    embed_u32 valid_s;
    IdemIpNetifAddr6State addr6_state;
    embed_u8 slot;
    embed_u8 aged;
    embed_bool addr6_temporary;
#endif
} NetifIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------
// Every offset is a constant. An entry computes each region as the one pointer it was handed plus a
// compile-time offset, so nothing is derived at runtime. The operand block and the context share the
// IDEMIP_NETIF_CTX_BYTES ahead of the tables, so the two tables sit at offsets no struct layout can
// move.

#define IDEMIP_NETIF_OFF_IO 0u ///< the operand and result block
#define IDEMIP_NETIF_OFF_CTX IDEMIP_ROUND_UP(IDEMIP_NETIF_OFF_IO + EMBED_SIZEOF(NetifIo), IDEMIP_ALIGN)
#define IDEMIP_NETIF_OFF_TAB IDEMIP_NETIF_CTX_BYTES ///< IDEMIP_NETIF_COUNT entries
#define IDEMIP_NETIF_OFF_ADDR6                                                                                         \
    (IDEMIP_NETIF_OFF_TAB + (IDEMIP_NETIF_COUNT << IDEMIP_NETIF_ENTRY_SHIFT)) ///< IDEMIP_IP6_ADDRESSES per interface
#define IDEMIP_NETIF_OFF_ADDR4                                                                                         \
    (IDEMIP_NETIF_OFF_ADDR6 + ((IDEMIP_NETIF_COUNT * IDEMIP_IP6_ADDRESSES)                                             \
                               << IDEMIP_NETIF_ADDR6_ENTRY_SHIFT)) ///< IDEMIP_IP4_ADDRESSES - 1 per interface
#define IDEMIP_NETIF_OFF_END (IDEMIP_NETIF_OFF_ADDR4 + IDEMIP_NETIF_ADDR4_BYTES)

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_NETIF_IO(w) ((NetifIo *)(void *)((w) + IDEMIP_NETIF_OFF_IO))

#if IDEMIP_ENABLE_IPV6
/**
 * @brief The IPv6 addresses of an interface and their lifetimes.
 *
 * Each entry takes the borrow of @ref Netif, with its operands in the same block.
 *
 * @var NetifAddr6Ns::add    assign an IPv6 address with its RFC 4862 sec 2 state and lifetimes.
 *                            BUSY when the interface's IDEMIP_IP6_ADDRESSES slots are all taken.
 * @var NetifAddr6Ns::remove return an IPv6 address to IDEMIP_NETIF_ADDR6_INVALID
 * @var NetifAddr6Ns::find   report which slot on which interface holds an IPv6 address. ERR when
 *                            none does.
 * @var NetifAddr6Ns::get    report one slot's address, state and lifetimes. ERR on a slot holding
 *                            IDEMIP_NETIF_ADDR6_INVALID.
 * @var NetifAddr6Ns::tick         age every IPv6 lifetime (RFC 4862 sec 5.5.4)
 * @var NetifAddr6Ns::wait      the milliseconds from @ref NetifIo::now_ms to the end of the next lifetime, into
 *                         @ref NetifIo::until_ms: 0 for work that is due, and IDEMIP_TIMEOUT_FOREVER for none
 */
typedef struct
{
    void (*const add)(embed_u8 *work);
    void (*const remove)(embed_u8 *work);
    void (*const find)(embed_u8 *work);
    void (*const get)(embed_u8 *work);
    void (*const tick)(embed_u8 *work);
    void (*const wait)(embed_u8 *work);
} NetifAddr6Ns;
EMBED_TABLE_LAYOUT(NetifAddr6Ns, add, remove, find, get, tick, wait);
#endif

/**
 * @brief The interface table.
 *
 *   Netif.clear(work);
 *   IDEMIP_NETIF_IO(work)->bind_args.index = 0u;
 *   IDEMIP_NETIF_IO(work)->bind_args.phy = phy_work;
 *   IDEMIP_NETIF_IO(work)->bind_args.hwaddr = mac;
 *   IDEMIP_NETIF_IO(work)->bind_args.mtu = 1500u;
 *   Netif.bind(work);
 *
 * @c work is IDEMIP_NETIF_BORROW bytes the CALLER took, at an address it knows. It is
 * not held past the call, so nothing here aliases it. How those bytes are carved
 * is this module's and is never named here beyond the map above. The borrow IS the table, so two
 * stacks are two borrows and share not one byte.
 *
 * Every member is `const`, and the struct holds no mutable state, so this symbol lives in rodata and
 * the module occupies no RAM of its own.
 *
 * Nothing here blocks. An entry that cannot finish now reports IDEMIP_BUSY and returns, and the
 * caller comes back on a later tick. A table with no free slot is BUSY; a bad index, a reserved
 * flag or an unbound interface is ERR.
 *
 * @var NetifNs::clear        zero the context and both tables, which every other entry refuses until
 *                            it has run. The operand block is the caller's and is left alone.
 * @var NetifNs::bind         take the phy borrow, the hardware address and the MTU for one interface
 * @var NetifNs::unbind       drop one interface's link and every address on it
 * @var NetifNs::set_addr4    take the RFC 1122 sec 3.3.1.6 address, mask and gateway: the first address of an interface
 * @var NetifNs::add_addr4    take one more address with its mask, up to IDEMIP_IP4_ADDRESSES with the first. One that
 *                            the interface has already gets the mask. BUSY where each slot has an address, and ERR for
 *                            the first address and for one of another interface
 * @var NetifNs::remove_addr4 take an address of add_addr4 out. ERR for one that is not there
 * @var NetifNs::get_addr4    the address and the mask of one slot. ERR for a slot with none
 * @var NetifNs::near4        the address of one interface for the peer @ref NetifRouteArgs::dst, with the record of the
 *                            interface: the one whose network has the peer, the longest mask first, and else the first
 *                            address (RFC 1122 sec 3.3.4.3). It is 0 for an interface with no address
 * @var NetifNs::set_mtu      revise the MTU, as an RFC 4861 sec 4.6.4 MTU option does
 * @var NetifNs::set_flags    raise @ref NetifIfArgs::set, then lower @ref NetifIfArgs::clear
 * @var NetifNs::set_offload  take the checksum mask the MAC computes
 * @var NetifNs::set_security take the RFC 1108 parameters of an interface. ERR where they do not agree with each other
 *                            or with the ones of the system, and for a system that is not the one of each other
 *                            interface
 * @var NetifNs::get          report one interface's whole record
 * @var NetifNs::find4        report which interface holds @ref NetifRouteArgs::dst as its own
 *                            address (RFC 1122 sec 3.2.1.3, "the IP source address MUST be one of
 *                            its own IP addresses"). An interface with no address holds none, so
 *                            0.0.0.0 is never found: sec 3.2.1.3 (a) makes { 0, 0 } the address a
 *                            host has not learned yet. ERR when no interface holds it, a miss no
 *                            retry can turn into a hit.
 * @var NetifNs::local4       the RFC 1122 sec 3.3.1.1 local/remote decision for one interface,
 *                            reported in @ref NetifIo::local. An interface with no address extracts
 *                            no bits, so only the limited broadcast and a multicast group are on its
 *                            link. OK whichever way it went.
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const bind)(embed_u8 *work);
    void (*const unbind)(embed_u8 *work);
    void (*const set_addr4)(embed_u8 *work);
    void (*const set_mtu)(embed_u8 *work);
    void (*const set_flags)(embed_u8 *work);
    void (*const set_offload)(embed_u8 *work);
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    void (*const set_security)(embed_u8 *work);
#endif
    void (*const get)(embed_u8 *work);
    void (*const find4)(embed_u8 *work);
    void (*const local4)(embed_u8 *work);
    void (*const near4)(embed_u8 *work);
    void (*const add_addr4)(embed_u8 *work);
    void (*const remove_addr4)(embed_u8 *work);
    void (*const get_addr4)(embed_u8 *work);
} NetifNs;

// What the table binds. Each takes the one borrow and nothing else: everything an
// entry reads is an operand in the block at offset zero, or a region of the borrow
// at a fixed offset.
void idemip_netif_clear(embed_u8 *work);
void idemip_netif_bind(embed_u8 *work);
void idemip_netif_unbind(embed_u8 *work);
void idemip_netif_set_addr4(embed_u8 *work);
void idemip_netif_set_mtu(embed_u8 *work);
void idemip_netif_set_flags(embed_u8 *work);
void idemip_netif_set_offload(embed_u8 *work);
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
void idemip_netif_set_security(embed_u8 *work);
#endif
void idemip_netif_get(embed_u8 *work);
void idemip_netif_find4(embed_u8 *work);
void idemip_netif_local4(embed_u8 *work);
void idemip_netif_near4(embed_u8 *work);
void idemip_netif_add_addr4(embed_u8 *work);
void idemip_netif_remove_addr4(embed_u8 *work);
void idemip_netif_get_addr4(embed_u8 *work);
#if IDEMIP_ENABLE_IPV6
void idemip_netif_add_addr6(embed_u8 *work);
void idemip_netif_remove_addr6(embed_u8 *work);
void idemip_netif_find_addr6(embed_u8 *work);
void idemip_netif_get_addr6(embed_u8 *work);
void idemip_netif_tick(embed_u8 *work);
void idemip_netif_wait(embed_u8 *work);
#endif

/**
 * @brief The one symbol this module exports. Immutable, so it costs no RAM.
 *
 * Aggregate-initialized HERE rather than declared `extern` against a definition in the .c. A
 * `const` object whose initializer every translation unit can see is a compile-time fact, so
 * `Netif.entry(w)` resolves to a named function and becomes a direct call, and the table itself is
 * read by nothing at run time and is not emitted. An `extern` table leaves the call indirect: the
 * caller loads the pointer and branches through it, because nothing at the call site says what it
 * holds.
 */
EMBED_TABLE_STORAGE NetifNs Netif EMBED_UNUSED = {
    .clear = idemip_netif_clear,
    .bind = idemip_netif_bind,
    .unbind = idemip_netif_unbind,
    .set_addr4 = idemip_netif_set_addr4,
    .set_mtu = idemip_netif_set_mtu,
    .set_flags = idemip_netif_set_flags,
    .set_offload = idemip_netif_set_offload,
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    .set_security = idemip_netif_set_security,
#endif
    .get = idemip_netif_get,
    .find4 = idemip_netif_find4,
    .local4 = idemip_netif_local4,
    .near4 = idemip_netif_near4,
    .add_addr4 = idemip_netif_add_addr4,
    .remove_addr4 = idemip_netif_remove_addr4,
    .get_addr4 = idemip_netif_get_addr4,
#if IDEMIP_ENABLE_IPV6
#endif
};

#if IDEMIP_ENABLE_IPV6
/** @brief The IPv6 addresses of an interface and their lifetimes. */
EMBED_TABLE_STORAGE NetifAddr6Ns NetifAddr6 EMBED_UNUSED = {.add = idemip_netif_add_addr6,
                                                            .remove = idemip_netif_remove_addr6,
                                                            .find = idemip_netif_find_addr6,
                                                            .get = idemip_netif_get_addr6,
                                                            .tick = idemip_netif_tick,
                                                            .wait = idemip_netif_wait};
#endif
EMBED_END_DECLS

#endif // IDEMIP_ENABLE_ETHERNET

#endif // IDEMIP_NETIF_H
