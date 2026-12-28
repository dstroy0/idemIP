// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip_path_defines.h
 * @brief What the path of a packet says in IPv4 and in IPv6: the kind of its receiver, and why there is none.
 */

#ifndef IDEMIP_IP_PATH_DEFINES_H
#define IDEMIP_IP_PATH_DEFINES_H

#include "src/idemip_config.h"

EMBED_BEGIN_DECLS

/** @brief No interface: a path that names none lets the rules choose one. */
#define IDEMIP_PATH_NETIF_ANY 0xFFu

/** @brief What kind of receiver the destination is. */
EMBED_ENUM_BYTE(IdemIpPathCast,
                IDEMIP_PATH_UNICAST = 0, ///< one host of a link
                IDEMIP_PATH_GROUP,       ///< a multicast group, RFC 1112 sec 4 and RFC 4291 sec 2.7
                IDEMIP_PATH_BROADCAST,   ///< RFC 1122 sec 3.2.1.3 (c), (d) and (e). IPv6 has none
                IDEMIP_PATH_HOST,        ///< this host itself
);

/** @brief Why there is no path. */
EMBED_ENUM_BYTE(IdemIpPathError,
                IDEMIP_PATH_ERR_NONE = 0,    ///< there is one
                IDEMIP_PATH_ERR_ARGS,        ///< an operand that no path can have
                IDEMIP_PATH_ERR_DESTINATION, ///< an address that is no destination
                IDEMIP_PATH_ERR_NO_ROUTE,    ///< no interface and no router reaches it
                IDEMIP_PATH_ERR_SOURCE,      ///< the source is not of this host, or it does not reach that far
);

/**
 * @brief Which source address an application prefers, where it names none (RFC 6724 sec 5 rule 7).
 *
 * RFC 5014 sec 5 has the same choice as two flags of a socket.
 */
EMBED_ENUM_BYTE(IdemIpIp6Prefer,
                IDEMIP_IP6_PREFER_DEFAULT = 0, ///< what the Privacy Preference flag of the administrator says
                IDEMIP_IP6_PREFER_TEMPORARY,   ///< IPV6_PREFER_SRC_TMP
                IDEMIP_IP6_PREFER_PUBLIC,      ///< IPV6_PREFER_SRC_PUBLIC
);

EMBED_END_DECLS

#endif // IDEMIP_IP_PATH_DEFINES_H
