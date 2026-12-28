// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file slaac.h
 * @brief Stateless address autoconfiguration, RFC 4862 sec 5.3 and sec 5.5: the addresses an
 *        interface forms, and the lifetimes they age by.
 *
 * sec 5.5: "Global addresses are formed by appending an interface identifier to a prefix of
 * appropriate length. Prefixes are obtained from Prefix Information options contained in Router
 * Advertisements." sec 5.5.3 (a) through (e) is what one such option does to the list, sec 5.5.3 (e)
 * carrying the two-hour rule that keeps a bogus advertisement from expiring a live address. sec 5.5.4
 * ages the list.
 *
 * sec 5 runs autoconfiguration "on a per-interface basis", so the borrow IS the interface and holds
 * IDEMIP_IP6_ADDRESSES of them.
 *
 * Every deadline here is a millisecond. RFC 4861 sec 4.6.2 states both lifetimes in seconds, which
 * are multiplied to milliseconds once on arrival, so the clock a deadline is compared against needs
 * no conversion and no divide exists.
 *
 * Nothing here parses a Router Advertisement or runs Duplicate Address Detection: sec 5.4 is dad.h's,
 * and an address formed here is tentative until dad reports it unique.
 *
 * RFC 8981 temporary addresses live in the same list, each marked temporary. RFC 8981 sec 3.4 step 3:
 * "If the host has not configured any temporary address for the corresponding prefix, the host SHOULD
 * create a new temporary address for such prefix." A Prefix Information option reports when one is
 * due, and so does a tick REGEN_ADVANCE before one deprecates. The caller draws the identifier, from
 * iid.h or from a PRNG, and hands it to @ref SlaacNs::temporary_in. A caller that never does has no
 * temporary addresses, which is the switch RFC 8981 sec 3.7 asks for: "Devices implementing this
 * specification MUST provide a way for the end user to explicitly enable or disable the use of
 * temporary addresses."
 */

#ifndef IDEMIP_SLAAC_H
#define IDEMIP_SLAAC_H

#include "src/ip/ipv6.h"
#include "src/ip/ipv6_defines.h"

#if IDEMIP_ENABLE_IPV6

EMBED_BEGIN_DECLS

/** @brief No entry. Every index below is a table slot, so this names none of them. */
#define IDEMIP_SLAAC_NONE 0xFFu

/**
 * @brief RFC 4861 sec 4.6.2: a lifetime "of all one bits (0xffffffff) represents infinity".
 *
 * RFC 4862 sec 5.3 gives a link-local address "an infinite preferred and valid lifetime; it is never
 * timed out".
 */
#define IDEMIP_SLAAC_LIFETIME_INFINITE 0xFFFFFFFFu

/**
 * @brief What one address in the list is (RFC 4862 sec 2).
 *
 * sec 2: a "preferred address" is one "whose use by upper-layer protocols is unrestricted"; a
 * "deprecated address" is one "whose use is discouraged, but not forbidden"; and an "invalid address"
 * is "an address that is not assigned to any interface", which is what a freed slot is.
 */
EMBED_ENUM_BYTE(IdemIpSlaacAddrState,
                IDEMIP_SLAAC_ADDR_FREE = 0,   ///< the slot holds no address, which is what clear leaves
                IDEMIP_SLAAC_ADDR_PREFERRED,  ///< inside its preferred lifetime
                IDEMIP_SLAAC_ADDR_DEPRECATED, ///< the preferred lifetime expired, the valid one has not
);

/**
 * @brief What link_local takes (RFC 4862 sec 5.3).
 *
 * sec 5.3 forms the address in three steps: "The left-most 'prefix length' bits of the address are
 * those of the link-local prefix", "The bits in the address to the right of the link-local prefix are
 * set to all zeroes", and "If the length of the interface identifier is N bits, the right-most N bits
 * of the address are replaced by the interface identifier."
 *
 * @var SlaacLinkLocalArgs::iid      the interface identifier, @ref SlaacLinkLocalArgs::iid_bits bits
 *                                   in (iid_bits >> 3) octets. RFC 2464 sec 4 derives an Ethernet
 *                                   interface's from the EUI-64 of its 48-bit address.
 * @var SlaacLinkLocalArgs::iid_bits N. RFC 2464 sec 5 appends a 64-bit one to FE80::/64. sec 5.3:
 *                                   "If the sum of the link-local prefix length and N is larger than
 *                                   128, autoconfiguration fails".
 */
typedef struct
{
    const embed_u8 *iid;
    embed_u8 iid_bits;
} SlaacLinkLocalArgs;

/**
 * @brief What one Prefix Information option takes (RFC 4861 sec 4.6.2, RFC 4862 sec 5.5.3).
 *
 * @var SlaacPrefixArgs::prefix        the option's Prefix field, IDEMIP_IP6_ADDR_LEN octets, its bits
 *                                     past @ref SlaacPrefixArgs::prefix_len "reserved and MUST be
 *                                     initialized to zero by the sender and ignored by the receiver"
 * @var SlaacPrefixArgs::iid           the interface identifier the address is formed with
 * @var SlaacPrefixArgs::valid_s       the option's Valid Lifetime in seconds;
 *                                     IDEMIP_SLAAC_LIFETIME_INFINITE is infinity
 * @var SlaacPrefixArgs::preferred_s   the option's Preferred Lifetime in seconds, which sec 4.6.2
 *                                     says "MUST NOT exceed the Valid Lifetime field"
 * @var SlaacPrefixArgs::now_ms        the millisecond clock both deadlines are stamped from
 * @var SlaacPrefixArgs::prefix_len    the option's Prefix Length, "from 0 to 128"
 * @var SlaacPrefixArgs::iid_bits      N, which sec 5.5.3 (d) requires sum with the prefix length to
 *                                     exactly 128
 * @var SlaacPrefixArgs::autonomous    the option's A flag, sec 5.5.3 (a) ignoring the option without
 *                                     it
 * @var SlaacPrefixArgs::pd_preferred  the option has the P flag, and this node uses DHCPv6 prefix
 *                                     delegation. RFC 9762 sec 9.2 rule b): the node then "SHOULD treat
 *                                     the Autonomous flag as if it was unset". A node that does not use
 *                                     it leaves this clear: it "MUST ignore the P flag" (sec 7.1). With
 *                                     IDEMIP_ENABLE_PD_PREFERRED at 0 the call does not read it
 * @var SlaacPrefixArgs::authenticated the Router Advertisement this option came from "has been
 *                                     authenticated (e.g., via Secure Neighbor Discovery)", which
 *                                     sec 5.5.3 (e) 2 is the one exception to the two-hour rule
 * @var SlaacPrefixArgs::rand          a random word, which only @ref SlaacNs::temporary_in reads. RFC
 *                                     8981 sec 3.8 draws DESYNC_FACTOR from it: "A random value within
 *                                     the range 0 - MAX_DESYNC_FACTOR".
 *
 * @ref SlaacNs::temporary_in reads the prefix, its length, the identifier and the clock from here. It
 * takes the lifetimes from the stable address of the prefix, which the options keep current.
 */
typedef struct
{
    const embed_u8 *prefix;
    const embed_u8 *iid;
    embed_u32 valid_s;
    embed_u32 preferred_s;
    embed_u32 now_ms;
    embed_u32 rand;
    embed_u8 prefix_len;
    embed_u8 iid_bits;
    embed_bool autonomous;
    embed_bool authenticated;
    embed_bool pd_preferred;
} SlaacPrefixArgs;

/**
 * @brief What a call keyed on an address or a slot takes.
 *
 * @var SlaacAddrArgs::addr  the address a find or a remove names, IDEMIP_IP6_ADDR_LEN octets
 * @var SlaacAddrArgs::index the slot a get names, below IDEMIP_IP6_ADDRESSES
 */
typedef struct
{
    const embed_u8 *addr;
    embed_u8 index;
} SlaacAddrArgs;

/** @brief What a tick takes: the clock every deadline is compared against. */
typedef struct
{
    embed_u32 now_ms;
} SlaacTickArgs;

/** @brief What the call did to the address. */
typedef struct
{
    embed_bool created;
    embed_bool updated;
    embed_bool ignored;
    embed_bool two_hour;
    embed_bool deprecated;
    embed_bool invalidated;
} SlaacEvent;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * Not on the namespace. An entry is a function of @c work alone, so everything a call reads and
 * everything it reports lives in the bytes the caller owns.
 *
 * @var SlaacIo::link_local_args the interface identifier a link-local address is formed from
 * @var SlaacIo::prefix_args     one Prefix Information option
 * @var SlaacIo::addr_args       the address a find or a remove names
 * @var SlaacIo::tick_args       the clock a tick ages the list against
 * @var SlaacIo::status          what the call reports: OK, BUSY, or ERR
 * @var SlaacIo::until_ms   what wait reports
 * @var SlaacIo::addr            the address the call formed, matched or aged, IDEMIP_IP6_ADDR_LEN
 *                               octets. Copied rather than pointed at, so an invalidated address is
 *                               still readable after its slot is freed.
 * @var SlaacIo::valid_at        the millisecond on the 64-bit clock the valid lifetime expires at,
 *                               after which the address is invalid
 * @var SlaacIo::preferred_at    the millisecond the preferred lifetime expires at, after which the
 *                               address is deprecated
 * @var SlaacIo::entry           the table slot the call touched, or IDEMIP_SLAAC_NONE
 * @var SlaacIo::state           what that address is: preferred or deprecated
 * @var SlaacIo::prefix_len      the prefix length it was formed with
 * @var SlaacIo::addresses       addresses the list holds
 * @var SlaacIo::valid_infinite  the valid lifetime is the all-ones infinity, so @ref SlaacIo::valid_at
 *                               is not a deadline
 * @var SlaacIo::preferred_infinite the preferred lifetime is that infinity
 * @var SlaacEvent::created         sec 5.5.3 (d) formed an address and added it to the list
 * @var SlaacEvent::updated         sec 5.5.3 (e) reset a lifetime of an address already in the list
 * @var SlaacEvent::ignored         sec 5.5.3 (a), (b), (c) or (d) ignored the option
 * @var SlaacEvent::two_hour        sec 5.5.3 (e) 2 or (e) 3 held the valid lifetime back: the advertised
 *                               one was not taken
 * @var SlaacEvent::deprecated      a tick found a preferred lifetime expired. RFC 4862: it "SHOULD NOT
 *                               be used to initiate new communications" (sec 5.5.4)
 * @var SlaacEvent::invalidated     a tick found a valid lifetime expired, so the address "MUST NOT be
 *                               used as a source address in outgoing communications and MUST NOT be
 *                               recognized as a destination on a receiving interface" (sec 5.5.4)
 * @var SlaacIo::temporary       the address is an RFC 8981 temporary address. RFC 6724 sec 5 Rule 7
 *                               reads it: "If SA is a temporary address and SB is a public address,
 *                               then prefer SA."
 * @var SlaacIo::temporary_wanted a Prefix Information option left its prefix with no preferred
 *                               temporary address, so the caller draws an identifier and calls
 *                               @ref SlaacNs::temporary_in for @ref SlaacIo::addr's prefix
 * @var SlaacIo::regenerate      a tick reached REGEN_ADVANCE before a temporary address deprecates.
 *                               RFC 8981 sec 3.5: "The host SHOULD start the process of address
 *                               regeneration REGEN_ADVANCE time units before a temporary address is
 *                               deprecated." The caller calls @ref SlaacNs::temporary_in for the
 *                               prefix of @ref SlaacIo::addr.
 */
typedef struct
{
    SlaacLinkLocalArgs link_local_args;
    SlaacPrefixArgs prefix_args;
    SlaacAddrArgs addr_args;
    SlaacTickArgs tick_args;

    embed_stored_u64 valid_at;
    embed_stored_u64 preferred_at;
    embed_u32 until_ms;
    embed_u8 addr[IDEMIP_IP6_ADDR_LEN];
    IdemIpStatus status;
    embed_u8 entry;
    IdemIpSlaacAddrState state;
    embed_u8 prefix_len;
    embed_u8 addresses;
    embed_bool valid_infinite;
    embed_bool preferred_infinite;
    embed_bool temporary;
    embed_bool temporary_wanted;
    embed_bool regenerate;
    SlaacEvent event;
} SlaacIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------
// Every offset is a constant. An entry computes each region as the one pointer it was handed plus a
// compile-time offset, so nothing is derived at runtime. The region types are this module's; only the
// map is public.
//
// IDEMIP_SLAAC_CTX_BYTES spans the operand block and the context together, the way IDEMIP_PHY_BORROW
// covers both, so the table starts at a constant that no growth in either moves.

#define IDEMIP_SLAAC_OFF_IO 0u ///< the operand and result block
#define IDEMIP_SLAAC_OFF_CTX (IDEMIP_SLAAC_OFF_IO + IDEMIP_ROUND_UP(EMBED_SIZEOF(SlaacIo), IDEMIP_ALIGN))
#define IDEMIP_SLAAC_OFF_ENTRIES (IDEMIP_SLAAC_OFF_IO + IDEMIP_SLAAC_CTX_BYTES)
#define IDEMIP_SLAAC_OFF_END (IDEMIP_SLAAC_OFF_ENTRIES + (IDEMIP_IP6_ADDRESSES << IDEMIP_SLAAC_ENTRY_SHIFT))

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_SLAAC_IO(w) ((SlaacIo *)(void *)((w) + IDEMIP_SLAAC_OFF_IO))

/**
 * @brief One interface's autoconfigured addresses, RFC 4862 sec 5.2's "list of addresses together
 *        with their corresponding lifetimes".
 *
 * RFC 8064 sec 3: "Nodes SHOULD implement and employ [RFC7217] as the default scheme for generating
 * stable IPv6 addresses with SLAAC." The same section states that nodes "SHOULD NOT employ IPv6
 * address generation schemes that embed a stable link-layer address in the IID", and it names RFC
 * 2464. So the default identifier comes from Iid.stable in iid.h, once for each prefix, FE80::/64
 * included. The EUI-64 of ethip6.h stays for a configuration that chooses it.
 *
 *   Slaac.clear(work);
 *   IDEMIP_SLAAC_IO(work)->link_local_args.iid = IDEMIP_IID_IO(iid_work)->iid;
 *   IDEMIP_SLAAC_IO(work)->link_local_args.iid_bits = 64u;
 *   Slaac.link_local(work);
 *   IDEMIP_SLAAC_IO(work)->prefix_args.prefix = pio_prefix;
 *   IDEMIP_SLAAC_IO(work)->prefix_args.prefix_len = 64u;
 *   Slaac.prefix_in(work);
 *   if (IDEMIP_SLAAC_IO(work)->created) { ... }
 *
 * @c work is IDEMIP_SLAAC_BORROW bytes the CALLER took, at an address it knows. It is
 * not held past the call, so nothing here aliases it. How those bytes are carved
 * is this module's and is never named here beyond the map above. The borrow IS the interface, so two
 * interfaces share not one byte.
 *
 * Every member is `const`, and the struct holds no mutable state, so this symbol lives in rodata and
 * the module occupies no RAM of its own.
 *
 * A borrow is refused until @ref SlaacNs::clear has run on it: clear zeroes the context and the table
 * and leaves the mark that says these bytes are this module's. It does not touch the operand block.
 *
 * Nothing here blocks. A list with no free slot reports IDEMIP_BUSY, a slot freeing when a valid
 * lifetime expires or the caller removes an address, and a tick with nothing due reports IDEMIP_BUSY.
 * A bad argument, an uncleared borrow, and an address that is not in the list report IDEMIP_ERR. An
 * option sec 5.5.3 says to "silently ignore" is not a fault: the call reports IDEMIP_OK with
 * @ref SlaacEvent::ignored set.
 *
 * @var SlaacNs::clear      zero the context and the list, and mark the borrow cleared
 * @var SlaacNs::link_local form the sec 5.3 link-local address, which has "an infinite preferred and
 *                          valid lifetime"
 * @var SlaacNs::prefix_in  one Prefix Information option, through sec 5.5.3 (a) to (e)
 * @var SlaacNs::find       report the list entry holding an address
 * @var SlaacNs::get        report the list entry at @ref SlaacIo::entry, so a caller walks the list
 * @var SlaacNs::remove     drop an address from the list, freeing its slot
 * @var SlaacNs::tick       age the list per sec 5.5.4: one deprecation, one invalidation or one RFC
 *                          8981 regeneration per call, and IDEMIP_BUSY when nothing was due
 * @var SlaacNs::wait  the milliseconds from @ref SlaacTickArgs::now_ms to the next work of tick, into @ref
 * SlaacIo::until_ms: 0 for work that is due, and IDEMIP_TIMEOUT_FOREVER for none
 * @var SlaacNs::temporary_in form an RFC 8981 sec 3.4 temporary address on a prefix the list holds a
 *                          stable address for. An identifier already in the list is ERR, with
 *                          @ref SlaacIo::entry set to the address, and the caller draws another. A
 *                          preferred lifetime of REGEN_ADVANCE or less forms nothing and reports
 *                          @ref SlaacEvent::ignored.
 * @var SlaacNs::drop_temporaries remove every temporary address. RFC 8981 sec 3.6: "when an interface
 *                          connects to a new (different) link, existing temporary addresses for the
 *                          corresponding interface MUST be removed".
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const link_local)(embed_u8 *work);
    void (*const prefix_in)(embed_u8 *work);
    void (*const find)(embed_u8 *work);
    void (*const get)(embed_u8 *work);
    void (*const remove)(embed_u8 *work);
    void (*const tick)(embed_u8 *work);
    void (*const wait)(embed_u8 *work);
    void (*const temporary_in)(embed_u8 *work);
    void (*const drop_temporaries)(embed_u8 *work);
} SlaacNs;

// What the table binds. Each takes the one borrow and nothing else: everything an
// entry reads is an operand in the block at offset zero, or a region of the borrow
// at a fixed offset.
void idemip_slaac_clear(embed_u8 *work);
void idemip_slaac_link_local(embed_u8 *work);
void idemip_slaac_prefix_in(embed_u8 *work);
void idemip_slaac_find(embed_u8 *work);
void idemip_slaac_get(embed_u8 *work);
void idemip_slaac_remove(embed_u8 *work);
void idemip_slaac_tick(embed_u8 *work);
void idemip_slaac_wait(embed_u8 *work);
void idemip_slaac_temporary_in(embed_u8 *work);
void idemip_slaac_drop_temporaries(embed_u8 *work);

/**
 * @brief The one symbol this module exports. Immutable, so it costs no RAM.
 *
 * Aggregate-initialized HERE rather than declared `extern` against a definition in the .c. A
 * `const` object whose initializer every translation unit can see is a compile-time fact, so
 * `Slaac.entry(w)` resolves to a named function and becomes a direct call, and the table itself is
 * read by nothing at run time and is not emitted. An `extern` table leaves the call indirect: the
 * caller loads the pointer and branches through it, because nothing at the call site says what it
 * holds.
 */
EMBED_TABLE_STORAGE SlaacNs Slaac EMBED_UNUSED = {.clear = idemip_slaac_clear,
                                                  .link_local = idemip_slaac_link_local,
                                                  .prefix_in = idemip_slaac_prefix_in,
                                                  .find = idemip_slaac_find,
                                                  .get = idemip_slaac_get,
                                                  .remove = idemip_slaac_remove,
                                                  .tick = idemip_slaac_tick,
                                                  .wait = idemip_slaac_wait,
                                                  .temporary_in = idemip_slaac_temporary_in,
                                                  .drop_temporaries = idemip_slaac_drop_temporaries};
// Every slot index counts the addresses the borrow holds, so IDEMIP_SLAAC_NONE names none of them.
EMBED_STATIC_ASSERT(IDEMIP_IP6_ADDRESSES < IDEMIP_SLAAC_NONE,
                    "the list is wider than the index a result member carries");

// RFC 4862 sec 5.5.3 (e) 3: "reset the valid lifetime of the corresponding address to 2 hours".
EMBED_STATIC_ASSERT(IDEMIP_SLAAC_TWO_HOURS_MS == 7200u * 1000u,
                    "RFC 4862 sec 5.5.3 (e) states two hours: 7200 seconds of milliseconds");

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6

#endif // IDEMIP_SLAAC_H
