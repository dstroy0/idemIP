// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file wire_audit.h
 * @brief What the library never sends, tested over each frame that a suite sends.
 *
 * The register of the traceability matrix has clauses whose condition is false because the library sends no such thing.
 * Each of these claims has a rule here. A frame leaves the library by Dma.tx_post or by Loopif.output. The linker puts
 * the rules in front of both, so each suite tests each rule with all that it sends.
 *
 * A rule that finds nothing can be a rule that cannot find anything. So each one has a positive control in
 * test_wire_audit: a frame with the forbidden thing, which the rule must name. A rule that no message reaches finds
 * nothing too. So one case of a suite calls wire_audit_looked for each rule, after it sent what the rule looks into.
 */

#ifndef IDEMIP_TEST_WIRE_AUDIT_H
#define IDEMIP_TEST_WIRE_AUDIT_H

#include "src/common_defines.h"

/** @brief The claims. */
EMBED_ENUM_BYTE(WireRule,
                WIRE_IP4_TIMESTAMP = 0,  ///< a Timestamp option in a datagram of this node that is no Echo Reply
                WIRE_IP4_OPTION,         ///< an option with a number that the library does not know
                WIRE_IP6_ROUTING,        ///< a Routing header in IPv6
                WIRE_ICMP4_RETIRED,      ///< Source Quench, Timestamp, Information or Address Mask
                WIRE_TCP_EXPERIMENT,     ///< a TCP option of kind 253 or 254
                WIRE_TCP_ACK_ECT,        ///< ECT or CE on a segment with no data
                WIRE_UDP_UNSAFE,         ///< an UNSAFE option of UDP
                WIRE_UDP_EXPERIMENT,     ///< the EXP option of UDP
                WIRE_DHCP4_HOST_NAME,    ///< a Host Name or a Client FQDN from the client of DHCPv4
                WIRE_DHCP6_OPTION,       ///< an option of DHCPv6 that the client has no rule for
                WIRE_DNS_EDNS_OPTION,    ///< an option in the OPT record of a query
                WIRE_802_3_LENGTH,       ///< a frame of IEEE 802.3, with a length where Ethernet has a type
                WIRE_ICMP4_REDIRECT_NET, ///< a Redirect with a code that is not the one for a host
                WIRE_ICMP_EXTENSION,     ///< the length of RFC 4884 in an error message, so an extension structure
                WIRE_EXPERIMENT_NUMBER,  ///< an ICMP type of an experimental range (RFC 4727)
                WIRE_IP6_HOP_OPTION,     ///< a Hop-by-Hop option that is not the Router Alert or a pad
                WIRE_DHCP4_OVERLOAD,     ///< an option in the sname field or in the file field
                WIRE_DHCP4_ASKED,        ///< a code in the Parameter Request List that the client does not use
                WIRE_DNS_QUESTION,       ///< a question that is not one of class IN and of type A, AAAA or PTR
                WIRE_DNS_GROUP,          ///< a question to a group or to the broadcast address
                WIRE_RULES);

/** @brief A suite that sends the datagrams of other hosts, or options of an application, sets the bits of the rules
 * that do not hold for those. */
extern embed_u32 wire_audit_excused;

/** @brief The messages that each rule looked into. */
extern embed_u32 wire_audit_seen[WIRE_RULES];

/** @brief The rules that a frame breaks, one bit for each. */
embed_u32 wire_audit_find(const embed_u8 *frame, embed_word len);

/** @brief Fail where the rule looked into no message that the library sent in this program. A build that has no check
 * in front of its frames says so, and passes. */
void wire_audit_looked(WireRule rule);

/** @brief The name of a rule, for the report. */
const char *wire_audit_name(WireRule rule);

#endif // IDEMIP_TEST_WIRE_AUDIT_H
