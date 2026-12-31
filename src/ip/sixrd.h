// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sixrd.h
 * @brief The addresses of a 6rd domain, RFC 5969: IPv6 of a site through the IPv4 network of its provider.
 *
 * A domain has one IPv6 prefix. The prefix of a site is that prefix with the bits of the IPv4 address of its router
 * behind it, so no table and no message is necessary. This unit has that arithmetic, the test of a packet that comes
 * out of the tunnel, and the DHCPv4 option that gives the domain. It keeps no state.
 */

#ifndef IDEMIP_SIXRD_H
#define IDEMIP_SIXRD_H

#include "src/ip/ip6_addr.h"

#if IDEMIP_RUNS_SIXRD

EMBED_BEGIN_DECLS

/** @brief RFC 5969 sec 7.1.1: "OPTION_6RD (212)". */
#define IDEMIP_SIXRD_DHCP4_OPTION 212u
/** @brief RFC 5969 sec 7.1.1: "22 octets with one BR IPv4 address". */
#define IDEMIP_SIXRD_DHCP4_OPTION_MIN 22u

/**
 * @brief The four elements of RFC 5969 sec 7, which each router of a domain has with the same values.
 *
 * @var SixrdDomain::prefix     6rdPrefix. The bits past its length have no meaning
 * @var SixrdDomain::relay      6rdBRIPv4Address, in host order
 * @var SixrdDomain::prefix_len 6rdPrefixLen
 * @var SixrdDomain::mask_len   IPv4MaskLen, the high bits that are the same in each IPv4 address of the domain
 */
typedef struct
{
    embed_u8 prefix[IDEMIP_IP6_ADDR_LEN];
    embed_u32 relay;
    embed_u8 prefix_len;
    embed_u8 mask_len;
} SixrdDomain;

/** @brief What @ref SixrdNs::accepts found in a packet that came out of the tunnel. */
typedef enum
{
    IDEMIP_SIXRD_OK = 0,        ///< the packet goes on
    IDEMIP_SIXRD_SPOOFED = 1,   ///< its two source addresses do not agree. RFC 5969 sec 9.2 has a counter for it
    IDEMIP_SIXRD_ELSEWHERE = 2, ///< its destination is not in the delegated prefix of this site
    IDEMIP_SIXRD_SOURCE = 3,    ///< its IPv6 source address is one of the invalid ones of RFC 4213 sec 3.6
} SixrdVerdict;

/**
 * @brief The operations on a domain. An IPv4 address is in host order, and an IPv6 address has IDEMIP_IP6_ADDR_LEN
 *        octets.
 *
 * @var SixrdNs::valid     whether the elements agree with the bounds of sec 7.1.1. A prefix of more than 64 bits for
 * the site is valid, and it has no stateless address autoconfiguration (sec 4)
 * @var SixrdNs::delegated the prefix of the site whose router has @p site, in @p out. The return is its length
 * @var SixrdNs::endpoint  the IPv4 address that a packet for @p dst goes to, from the router with @p site. With
 *                         @p hub each packet goes to the relay (RFC 7084 sec 4.4.1, 6RD-3). Zero for a domain that
 *                         is not valid
 * @var SixrdNs::accepts   the test of a packet from the IPv4 address @p from, at the router with @p site
 * @var SixrdNs::option    read the content of a DHCPv4 option. False for one that is not valid, and @p out then has no
 *                         change
 */
typedef struct
{
    embed_bool (*valid)(const SixrdDomain *domain);
    embed_u8 (*delegated)(const SixrdDomain *domain, embed_u32 site, embed_u8 *out);
    embed_u32 (*endpoint)(const SixrdDomain *domain, embed_u32 site, const embed_u8 *dst, embed_bool hub);
    SixrdVerdict (*accepts)(const SixrdDomain *domain, embed_u32 site, embed_u32 from, const embed_u8 *packet);
    embed_bool (*option)(const embed_u8 *content, embed_u8 len, SixrdDomain *out);
} SixrdNs;
EMBED_TABLE_LAYOUT(SixrdNs, valid, delegated, endpoint, accepts, option);

embed_bool idemip_sixrd_valid(const SixrdDomain *domain);
embed_u8 idemip_sixrd_delegated(const SixrdDomain *domain, embed_u32 site, embed_u8 *out);
embed_u32 idemip_sixrd_endpoint(const SixrdDomain *domain, embed_u32 site, const embed_u8 *dst, embed_bool hub);
SixrdVerdict idemip_sixrd_accepts(const SixrdDomain *domain, embed_u32 site, embed_u32 from, const embed_u8 *packet);
embed_bool idemip_sixrd_option(const embed_u8 *content, embed_u8 len, SixrdDomain *out);

/** @brief The one symbol this module exports. It is constant, so it costs no RAM. */
EMBED_TABLE_STORAGE SixrdNs sixrd_map EMBED_UNUSED = {
    .valid = idemip_sixrd_valid,
    .delegated = idemip_sixrd_delegated,
    .endpoint = idemip_sixrd_endpoint,
    .accepts = idemip_sixrd_accepts,
    .option = idemip_sixrd_option,
};

EMBED_END_DECLS

#endif // IDEMIP_RUNS_SIXRD

#endif // IDEMIP_SIXRD_H
