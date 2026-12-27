// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file irdp.h
 * @brief The two messages of ICMP Router Discovery, RFC 1256 sec 3. The router part and the host part share them.
 */

#ifndef IDEMIP_IRDP_H
#define IDEMIP_IRDP_H

#include "src/common.h"

#if IDEMIP_ENABLE_IPV4

EMBED_BEGIN_DECLS

#define IDEMIP_IRDP_ADVERTISEMENT 9u ///< the Type of a Router Advertisement
#define IDEMIP_IRDP_SOLICITATION 10u ///< the Type of a Router Solicitation

#define IDEMIP_IRDP_OFF_COUNT 4u    ///< 8-bit Num Addrs
#define IDEMIP_IRDP_OFF_WORDS 5u    ///< 8-bit Addr Entry Size
#define IDEMIP_IRDP_OFF_LIFETIME 6u ///< 16-bit Lifetime, seconds
#define IDEMIP_IRDP_HDR_LEN 8u      ///< the octets in front of the first address, and a whole solicitation

#define IDEMIP_IRDP_ENTRY_WORDS 2u ///< the address and its Preference Level
#define IDEMIP_IRDP_ENTRY_BYTES 8u ///< the same in octets

/** @brief sec 4.1: the preference level of an address that hosts must not use as a default router. */
#define IDEMIP_IRDP_NOT_DEFAULT (-0x7FFFFFFF - 1)

/** @name The destinations of sec 4.1 and sec 5.1, host order
 *  @{ */
#define IDEMIP_IRDP_ALL_SYSTEMS 0xE0000001u ///< 224.0.0.1, for an advertisement
#define IDEMIP_IRDP_ALL_ROUTERS 0xE0000002u ///< 224.0.0.2, for a solicitation
#define IDEMIP_IRDP_BROADCAST 0xFFFFFFFFu   ///< 255.255.255.255, for a link with no IP multicast
/** @} */

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4

#endif // IDEMIP_IRDP_H
