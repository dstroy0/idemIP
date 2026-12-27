// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file nat64.h
 * @brief The NAT64 prefixes of one interface, and the IPv4-embedded IPv6 addresses they make.
 *
 * RFC 8781 sec 4 puts a prefix in the PREF64 option of a Router Advertisement. RFC 7050 sec 3 finds one in
 * the AAAA records of "ipv4only.arpa.". RFC 6052 sec 2.2 puts an IPv4 address behind the prefix.
 *
 * RFC 8781 sec 5.1: "When different PREF64s are discovered using multiple mechanisms, hosts SHOULD select
 * one source of information only", and the option comes before the name. The list holds the prefixes of one
 * source at a time.
 *
 * The caller sends the query with dns.h. It gives each AAAA record of the answer to @ref Nat64Ns::aaaa_in.
 */

#ifndef IDEMIP_NAT64_H
#define IDEMIP_NAT64_H

#include "src/ip/ipv6.h"
#include "src/ip/ipv6_defines.h"

/** @brief No entry. Each index below is a slot of the list, so this names none of them. */
#define IDEMIP_NAT64_NONE 0xFFu

// ---------------------------------------------------------------------------
// The PREF64 option, RFC 8781 sec 4 Figure 1
// ---------------------------------------------------------------------------

#define IDEMIP_NAT64_OPT_TYPE 38u        ///< "8-bit identifier of the PREF64 option type (38)"
#define IDEMIP_NAT64_OPT_LEN 2u          ///< the one valid Length, in units of 8 octets
#define IDEMIP_NAT64_OPT_BYTES 16u       ///< the octets of the option
#define IDEMIP_NAT64_OPT_OFF_TYPE 0u     ///< 8-bit Type
#define IDEMIP_NAT64_OPT_OFF_LEN 1u      ///< 8-bit Length
#define IDEMIP_NAT64_OPT_OFF_LIFETIME 2u ///< 13-bit Scaled Lifetime, then the 3-bit Prefix Length Code
#define IDEMIP_NAT64_OPT_OFF_PREFIX 4u   ///< the highest 96 bits of the prefix
#define IDEMIP_NAT64_OPT_PLC_MASK 7u     ///< the bits of the Prefix Length Code

/** @brief The octets of a prefix that the option carries, which are those of the longest prefix. */
#define IDEMIP_NAT64_PREFIX_BYTES 12u

/** @brief RFC 6052 sec 2.2: "Bits 64 to 71 of the address are reserved", and they are the octet "u". */
#define IDEMIP_NAT64_OFF_U 8u

// ---------------------------------------------------------------------------
// The name, RFC 7050 sec 3
// ---------------------------------------------------------------------------

/** @brief RFC 7050 sec 3, the Well-Known IPv4-only Name that the AAAA query asks for. */
#define IDEMIP_NAT64_WKN "ipv4only.arpa"

#define IDEMIP_NAT64_WKA_FIRST 0xC00000AAu  ///< 192.0.0.170, one of its two well-known IPv4 addresses
#define IDEMIP_NAT64_WKA_SECOND 0xC00000ABu ///< 192.0.0.171, the other

/** @brief RFC 7050 sec 3: a node repeats the discovery "ten seconds before the TTL" of the record expires. */
#define IDEMIP_NAT64_REFRESH_S 10u

#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_NAT64

EMBED_BEGIN_DECLS

/**
 * @brief What option_in takes: one PREF64 option, where it lies.
 *
 * @var Nat64OptionArgs::option the option, from its Type octet
 * @var Nat64OptionArgs::len    the octets that the call can read there
 * @var Nat64OptionArgs::now_ms the millisecond clock that the lifetime starts from
 */
typedef struct
{
    const embed_u8 *option;
    embed_word len;
    embed_u32 now_ms;
} Nat64OptionArgs;

/**
 * @brief What aaaa_in takes: one AAAA record of the answer for @ref IDEMIP_NAT64_WKN.
 *
 * @var Nat64AaaaArgs::addr   the address of the record, IDEMIP_IP6_ADDR_LEN octets
 * @var Nat64AaaaArgs::ttl_s  the TTL of the record, seconds
 * @var Nat64AaaaArgs::now_ms the millisecond clock that the TTL starts from
 * @var Nat64AaaaArgs::last   no record of the answer comes after this one. Each prefix of a record that this answer
 * does not have then leaves the list. The records of one answer have one TTL and one clock
 */
typedef struct
{
    const embed_u8 *addr;
    embed_u32 ttl_s;
    embed_u32 now_ms;
    embed_bool last;
} Nat64AaaaArgs;

/**
 * @brief What a get, a synth and an extract take.
 *
 * @var Nat64MapArgs::addr  the IPv6 address that an extract reads, IDEMIP_IP6_ADDR_LEN octets
 * @var Nat64MapArgs::ip4   the IPv4 address that a synth embeds, host order
 * @var Nat64MapArgs::index the slot that a get and a synth use, below IDEMIP_NAT64_PREFIXES
 */
typedef struct
{
    const embed_u8 *addr;
    embed_u32 ip4;
    embed_u8 index;
} Nat64MapArgs;

/** @brief What a tick takes: the clock that each deadline is compared against. */
typedef struct
{
    embed_u32 now_ms;
} Nat64TickArgs;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * @var Nat64Io::option_args one PREF64 option that arrived
 * @var Nat64Io::aaaa_args   one AAAA record that arrived
 * @var Nat64Io::map_args    the slot or the address of a get, a synth and an extract
 * @var Nat64Io::tick_args   the clock of a tick
 * @var Nat64Io::expire_at   the deadline of the prefix, on the 64-bit millisecond clock
 * @var Nat64Io::until_ms    what wait reports
 * @var Nat64Io::ip4         the IPv4 address that an extract found, host order
 * @var Nat64Io::addr        the IPv6 address that a synth made
 * @var Nat64Io::prefix      the prefix that the call reports, with zeros past its length
 * @var Nat64Io::status      what the call reports: OK, BUSY, or ERR
 * @var Nat64Io::len         the length of that prefix: 32, 40, 48, 56, 64 or 96
 * @var Nat64Io::entry       its slot, or IDEMIP_NAT64_NONE when it is not in the list
 * @var Nat64Io::prefixes    the prefixes that the list holds
 * @var Nat64Io::ignored     the option or the record gave no usable prefix, or a router gives them already
 * @var Nat64Io::changed     the option or the record added a prefix to the list, or took one out
 * @var Nat64Io::expired     a tick took the prefix out of the list
 * @var Nat64Io::refresh     the caller sends the query for @ref IDEMIP_NAT64_WKN again
 * @var Nat64Io::from_dns    the prefix came from a record, and not from a router
 */
typedef struct
{
    Nat64OptionArgs option_args;
    Nat64AaaaArgs aaaa_args;
    Nat64MapArgs map_args;
    Nat64TickArgs tick_args;

    embed_stored_u64 expire_at;
    embed_u32 ip4;
    embed_u32 until_ms;
    embed_u8 addr[IDEMIP_IP6_ADDR_LEN];
    embed_u8 prefix[IDEMIP_IP6_ADDR_LEN];
    IdemIpStatus status;
    embed_u8 len;
    embed_u8 entry;
    embed_u8 prefixes;
    embed_bool ignored;
    embed_bool changed;
    embed_bool expired;
    embed_bool refresh;
    embed_bool from_dns;
} Nat64Io;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------
// IDEMIP_NAT64_CTX_BYTES spans the operand block and the context together, so the list starts at a constant.

#define IDEMIP_NAT64_OFF_IO 0u ///< the operand and result block
#define IDEMIP_NAT64_OFF_CTX (IDEMIP_NAT64_OFF_IO + IDEMIP_ROUND_UP(EMBED_SIZEOF(Nat64Io), IDEMIP_ALIGN))
#define IDEMIP_NAT64_OFF_ENTRIES (IDEMIP_NAT64_OFF_IO + IDEMIP_NAT64_CTX_BYTES)
#define IDEMIP_NAT64_OFF_END (IDEMIP_NAT64_OFF_ENTRIES + (IDEMIP_NAT64_PREFIXES << IDEMIP_NAT64_ENTRY_SHIFT))

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_NAT64_IO(w) ((Nat64Io *)(void *)((w) + IDEMIP_NAT64_OFF_IO))

/**
 * @brief The NAT64 prefixes of one interface.
 *
 *   Nat64.clear(work);
 *   IDEMIP_NAT64_IO(work)->option_args.option = opt;
 *   IDEMIP_NAT64_IO(work)->option_args.len = remaining;
 *   IDEMIP_NAT64_IO(work)->option_args.now_ms = now;
 *   Nat64.option_in(work);
 *   IDEMIP_NAT64_IO(work)->map_args.ip4 = 0xC6336401u;
 *   IDEMIP_NAT64_IO(work)->map_args.index = 0u;
 *   Nat64.synth(work);
 *
 * @c work is IDEMIP_NAT64_BORROW bytes that the CALLER took. RFC 8781 sec 5.1: "The host SHOULD treat the
 * PREF64 as being specific to the network interface it was received on", so each interface has its own.
 *
 * The list keeps the order in which the prefixes came. RFC 7050 sec 3: "IPv6 addresses MUST be synthesized by
 * using all discovered Pref64::/n prefixes in the received order", so the caller does a synth for each slot from
 * 0 to @ref Nat64Io::prefixes. A new prefix that finds the list full takes the place of the one that expires first.
 *
 * A null borrow, a borrow with no clear, a null operand and a slot with no prefix report IDEMIP_ERR. An option or a
 * record to discard is not a fault: the call reports IDEMIP_OK with @ref Nat64Io::ignored set.
 *
 * @var Nat64Ns::clear     zero the context and the list, and mark the borrow cleared
 * @var Nat64Ns::option_in one PREF64 option. The first prefix of a router removes those of a record
 * @var Nat64Ns::aaaa_in   one AAAA record. Ignored while the list holds the prefix of a router
 * @var Nat64Ns::get       report the prefix of a slot
 * @var Nat64Ns::synth     make the IPv6 address of an IPv4 address with the prefix of a slot. ERR for the
 *                         Well-Known Prefix with an IPv4 address that is not global (RFC 6052 sec 3.1)
 * @var Nat64Ns::extract   find the prefix that an IPv6 address has, and its IPv4 address. ERR when the address is
 *                         not one that a synth can make, apart from its suffix
 * @var Nat64Ns::wait      the milliseconds from @ref Nat64TickArgs::now_ms to the next work of tick, into
 *                         @ref Nat64Io::until_ms: 0 for work that is due, and IDEMIP_TIMEOUT_FOREVER for none
 * @var Nat64Ns::tick      take one expired prefix out, or report that a query is due. BUSY when there is neither
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const option_in)(embed_u8 *work);
    void (*const aaaa_in)(embed_u8 *work);
    void (*const get)(embed_u8 *work);
    void (*const synth)(embed_u8 *work);
    void (*const extract)(embed_u8 *work);
    void (*const tick)(embed_u8 *work);
    void (*const wait)(embed_u8 *work);
} Nat64Ns;

void idemip_nat64_clear(embed_u8 *work);
void idemip_nat64_option_in(embed_u8 *work);
void idemip_nat64_aaaa_in(embed_u8 *work);
void idemip_nat64_get(embed_u8 *work);
void idemip_nat64_synth(embed_u8 *work);
void idemip_nat64_extract(embed_u8 *work);
void idemip_nat64_tick(embed_u8 *work);
void idemip_nat64_wait(embed_u8 *work);

/** @brief The one symbol this module exports. It is constant, so it costs no RAM. */
EMBED_TABLE_STORAGE Nat64Ns Nat64 EMBED_UNUSED = {.clear = idemip_nat64_clear,
                                                  .option_in = idemip_nat64_option_in,
                                                  .aaaa_in = idemip_nat64_aaaa_in,
                                                  .get = idemip_nat64_get,
                                                  .synth = idemip_nat64_synth,
                                                  .extract = idemip_nat64_extract,
                                                  .tick = idemip_nat64_tick,
                                                  .wait = idemip_nat64_wait};

EMBED_STATIC_ASSERT(IDEMIP_NAT64_PREFIXES >= 1u && IDEMIP_NAT64_PREFIXES < IDEMIP_NAT64_NONE,
                    "IDEMIP_NAT64_PREFIXES must be 1 to 254: a slot is one octet, and 255 names none");
EMBED_STATIC_ASSERT(IDEMIP_NAT64_OPT_OFF_PREFIX + IDEMIP_NAT64_PREFIX_BYTES == IDEMIP_NAT64_OPT_BYTES,
                    "RFC 8781 sec 4: the option is 4 octets and the highest 96 bits of the prefix");

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_NAT64

#endif // IDEMIP_NAT64_H
