// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dhcp4.h
 * @brief The RFC 2131 lease machine: the sec 4.4 client states, and what each entry takes.
 *
 * The message octets are never in this borrow. An arriving message is read where the engine left
 * it, and an outgoing one is built into the buffer the caller claimed, so what lives here is the
 * sec 4.4 state, the sec 4.1 'xid' replies are matched on, and the sec 4.4.5 lease times.
 *
 * The randomness RFC 2131 sec 4.1 requires of 'xid' and of the retransmission delay arrives as an
 * operand, so an entry stays a function of the borrow alone.
 */

#ifndef IDEMIP_DHCP4_H
#define IDEMIP_DHCP4_H

#include "src/ip/ipv4.h"
#include "src/ip/sixrd.h"

#if IDEMIP_ENABLE_IPV4

EMBED_BEGIN_DECLS

// ---------------------------------------------------------------------------
// The message on the wire (RFC 2131 sec 2, Figure 1 and Table 1)
// ---------------------------------------------------------------------------

#define IDEMIP_DHCP4_MSG_OFF_OP 0u        ///< op (1): 1 = BOOTREQUEST, 2 = BOOTREPLY
#define IDEMIP_DHCP4_MSG_OFF_HTYPE 1u     ///< htype (1): hardware address type
#define IDEMIP_DHCP4_MSG_OFF_HLEN 2u      ///< hlen (1): hardware address length
#define IDEMIP_DHCP4_MSG_OFF_HOPS 3u      ///< hops (1): zero from a client
#define IDEMIP_DHCP4_MSG_OFF_XID 4u       ///< xid (4): transaction ID
#define IDEMIP_DHCP4_MSG_OFF_SECS 8u      ///< secs (2): seconds since acquisition began
#define IDEMIP_DHCP4_MSG_OFF_FLAGS 10u    ///< flags (2): the Figure 2 BROADCAST bit and MBZ
#define IDEMIP_DHCP4_MSG_OFF_CIADDR 12u   ///< ciaddr (4): client IP address
#define IDEMIP_DHCP4_MSG_OFF_YIADDR 16u   ///< yiaddr (4): 'your' (client) IP address
#define IDEMIP_DHCP4_MSG_OFF_SIADDR 20u   ///< siaddr (4): next server in bootstrap
#define IDEMIP_DHCP4_MSG_OFF_GIADDR 24u   ///< giaddr (4): relay agent IP address
#define IDEMIP_DHCP4_MSG_OFF_CHADDR 28u   ///< chaddr (16): client hardware address
#define IDEMIP_DHCP4_MSG_OFF_SNAME 44u    ///< sname (64): optional server host name
#define IDEMIP_DHCP4_MSG_OFF_FILE 108u    ///< file (128): boot file name
#define IDEMIP_DHCP4_MSG_OFF_COOKIE 236u  ///< the four-octet magic cookie opening 'options'
#define IDEMIP_DHCP4_MSG_OFF_OPTIONS 240u ///< the first option, after the cookie

/** @brief Octets of chaddr the message carries (RFC 2131 sec 2, Table 1). */
#define IDEMIP_DHCP4_CHADDR_LEN 16u

/** @brief Octets before the first option, the cookie included. */
#define IDEMIP_DHCP4_FIXED_LEN IDEMIP_DHCP4_MSG_OFF_OPTIONS

/**
 * @brief RFC 2132 sec 3: the cookie is "dotted decimal 99.130.83.99 (or hexadecimal number
 * 63.82.53.63)".
 */
#define IDEMIP_DHCP4_MAGIC_COOKIE 0x63825363u

/** @brief op (1). RFC 2131 sec 2, Table 1: "1 = BOOTREQUEST, 2 = BOOTREPLY". */
#define IDEMIP_DHCP4_OP_BOOTREQUEST 1u
#define IDEMIP_DHCP4_OP_BOOTREPLY 2u

/** @brief flags (2). RFC 2131 sec 2, Figure 2: "The leftmost bit is defined as the BROADCAST (B) flag". */
#define IDEMIP_DHCP4_FLAG_BROADCAST 0x8000u

/**
 * @brief The ports. RFC 2131 sec 4.1: messages to a server go to "the 'DHCP server' port (67)",
 * and from a server to "the 'DHCP client' port (68)".
 */
#define IDEMIP_DHCP4_PORT_SERVER 67u
#define IDEMIP_DHCP4_PORT_CLIENT 68u

/**
 * @brief RFC 2131 sec 2: "a DHCP client must be prepared to receive a message of up to 576 octets",
 * which is also RFC 2132 sec 9.10's "minimum legal value" for the maximum message size option.
 */
#define IDEMIP_DHCP4_MSG_MIN 576u

/**
 * @brief The longest message a UDP datagram over IPv4 carries.
 *
 * RFC 791 sec 3.1: "This field allows the length of a datagram to be up to 65,535 octets." Less the
 * 20-octet header with no options and the 8-octet UDP header, 65507 octets are left. Input refuses
 * a longer message, so no count of the option octets passes 16 bits.
 */
#define IDEMIP_DHCP4_MSG_MAX 65507u

/**
 * @brief Octets a built message spans.
 *
 * RFC 1542 sec 2.1 has every BOOTP entity check that "The IP Total Length and UDP Length must be
 * large enough to contain the minimal BOOTP header of 300 octets (in the UDP data field)", and
 * "BOOTP messages not meeting these consistency checks MUST be silently discarded". Octets past the
 * last option are RFC 2132 sec 3.1 pad options, which sec 3.2 asks for after the end option.
 */
#define IDEMIP_DHCP4_MSG_BOOTP_MIN 300u

/**
 * @brief The longest message this client sends.
 *
 * RFC 791 sec 3.1: "It is recommended that hosts only send datagrams larger than 576 octets if they have
 * assurance that the destination is prepared to accept the larger datagrams." A client with no lease has
 * none. Less the 20-octet IPv4 header and the 8-octet UDP header, 548 octets are left.
 */
#define IDEMIP_DHCP4_MSG_SEND_MAX 548u

/** @brief RFC 2131 sec 3.3: "The time value of 0xffffffff is reserved to represent 'infinity'." */
#define IDEMIP_DHCP4_TIME_INFINITE 0xFFFFFFFFu

// ---------------------------------------------------------------------------
// Options (RFC 2132)
// ---------------------------------------------------------------------------

#define IDEMIP_DHCP4_OPT_PAD 0u             ///< sec 3.1, length 1
#define IDEMIP_DHCP4_OPT_SUBNET_MASK 1u     ///< sec 3.3, length 4
#define IDEMIP_DHCP4_OPT_ROUTER 3u          ///< sec 3.5, a multiple of 4
#define IDEMIP_DHCP4_OPT_DNS_SERVER 6u      ///< sec 3.8, a multiple of 4
#define IDEMIP_DHCP4_OPT_NTP_SERVER 42u     ///< sec 8.3, a multiple of 4
#define IDEMIP_DHCP4_OPT_REQUESTED_IP 50u   ///< sec 9.1, length 4
#define IDEMIP_DHCP4_OPT_LEASE_TIME 51u     ///< sec 9.2, length 4, seconds
#define IDEMIP_DHCP4_OPT_OVERLOAD 52u       ///< sec 9.3, 'sname' and 'file' carry options
#define IDEMIP_DHCP4_OPT_MSG_TYPE 53u       ///< sec 9.6, length 1
#define IDEMIP_DHCP4_OPT_SERVER_ID 54u      ///< sec 9.7, length 4
#define IDEMIP_DHCP4_OPT_PARAM_LIST 55u     ///< sec 9.8, one octet per requested code
#define IDEMIP_DHCP4_OPT_MESSAGE 56u        ///< sec 9.9, NVT ASCII text
#define IDEMIP_DHCP4_OPT_MAX_MSG_SIZE 57u   ///< sec 9.10, length 2
#define IDEMIP_DHCP4_OPT_T1 58u             ///< sec 9.11, length 4, seconds
#define IDEMIP_DHCP4_OPT_T2 59u             ///< sec 9.12, length 4, seconds
#define IDEMIP_DHCP4_OPT_VENDOR_CLASS 60u   ///< sec 9.13, at least 1
#define IDEMIP_DHCP4_OPT_CLIENT_ID 61u      ///< sec 9.14, a type octet then the identifier
#define IDEMIP_DHCP4_OPT_RAPID_COMMIT 80u   ///< RFC 4039 sec 4, length 0
#define IDEMIP_DHCP4_OPT_FQDN 81u           ///< RFC 4702 sec 2, at least 3
#define IDEMIP_DHCP4_OPT_AUTH 90u           ///< RFC 3118 sec 2, authentication
#define IDEMIP_DHCP4_OPT_V6ONLY 108u        ///< RFC 8925 sec 3.1, IPv6-Only Preferred, length 4, seconds
#define IDEMIP_DHCP4_OPT_ROUTES 121u        ///< RFC 3442, classless static routes, at least 5
#define IDEMIP_DHCP4_OPT_NONCE_CAPABLE 145u ///< RFC 6704 sec 3.1.1, one octet per algorithm
#define IDEMIP_DHCP4_OPT_END 255u           ///< sec 3.2, length 1

/**
 * @brief RFC 4361 sec 6.1: "the type of the 'client identifier' option is set to 255. The type field
 * is immediately followed by the IAID, which is an opaque 32-bit quantity. The IAID is immediately
 * followed by the DUID, which consumes the remaining contents of the 'client identifier' option."
 */
#define IDEMIP_DHCP4_CLIENT_ID_TYPE_DUID 255u
#define IDEMIP_DHCP4_CLIENT_ID_OFF_IAID 1u ///< the IAID, behind the type octet
#define IDEMIP_DHCP4_CLIENT_ID_OFF_DUID 5u ///< the DUID, behind the IAID

/**
 * @brief RFC 3315 sec 9.1: a DUID "can be no more than 128 octets long (not including the type code)".
 *
 * RFC 4361 sec 6.1 puts the DUID of RFC 3315 sec 9 in the option, so this is the DHCPv6 bound.
 */
#define IDEMIP_DHCP4_DUID_MAX IDEMIP_DHCP6_DUID_MAX

/** @brief A DUID-LL: the type code 3, the hardware type, then the link-layer address (RFC 9915 sec 11.4). */
#define IDEMIP_DHCP4_DUID_TYPE_LL 3u
#define IDEMIP_DHCP4_DUID_LL_HEAD 4u ///< the octets before the address

/** @brief The shortest DUID: the 2-octet type code and one octet (RFC 9915 sec 11.1). */
#define IDEMIP_DHCP4_DUID_MIN 3u

/**
 * @brief The RFC 4702 sec 2.1 Flags field. "The remaining bits in the Flags field are reserved for future
 * assignment", and a receiver ignores them.
 */
#define IDEMIP_DHCP4_FQDN_S 0x01u    ///< the server does the A RR updates
#define IDEMIP_DHCP4_FQDN_O 0x02u    ///< the server has overridden the S bit of the client
#define IDEMIP_DHCP4_FQDN_E 0x04u    ///< the name is in the canonical wire format
#define IDEMIP_DHCP4_FQDN_N 0x08u    ///< the server does no DNS updates
#define IDEMIP_DHCP4_FQDN_MASK 0x0Fu ///< the four assigned bits
#define IDEMIP_DHCP4_FQDN_HEAD 3u    ///< the Flags, RCODE1 and RCODE2 octets ahead of the name

/** @brief RFC 1035 sec 2.3.4: the octets of a whole name, and of one label. */
#define IDEMIP_DHCP4_FQDN_WIRE_MAX 255u
#define IDEMIP_DHCP4_FQDN_LABEL_MAX 63u

// RFC 2132 sec 2: an option's length is one octet.
EMBED_STATIC_ASSERT(IDEMIP_DHCP4_CLIENT_ID_OFF_DUID + IDEMIP_DHCP4_DUID_MAX <= 0xFFu,
                    "the widest RFC 4361 client identifier does not fit one option's length octet");

// ---------------------------------------------------------------------------
// The client's own timers, as RFC 2131 states them
// ---------------------------------------------------------------------------
// Every one is a millisecond, so a deadline is the clock plus a constant and no conversion divide
// exists (PLAN sec 5.2). Each is #ifndef-guarded, the way idemip_config.h guards a count.

/**
 * @brief The sec 4.4.1 startup delay: "The client SHOULD wait a random time between one and ten
 * seconds to desynchronize the use of DHCP at startup."
 */
#ifndef IDEMIP_DHCP4_START_DELAY_MIN_MS
#define IDEMIP_DHCP4_START_DELAY_MIN_MS 1000u
#endif
#ifndef IDEMIP_DHCP4_START_DELAY_MAX_MS
#define IDEMIP_DHCP4_START_DELAY_MAX_MS 10000u
#endif

/**
 * @brief The sec 4.1 backoff: "the delay before the first retransmission SHOULD be 4 seconds ... The
 * retransmission delay SHOULD be doubled with subsequent retransmissions up to a maximum of 64
 * seconds", each "randomized by the value of a uniform random number chosen from the range -1 to +1".
 */
#ifndef IDEMIP_DHCP4_RETRY_BASE_MS
#define IDEMIP_DHCP4_RETRY_BASE_MS 4000u
#endif
#ifndef IDEMIP_DHCP4_RETRY_MAX_MS
#define IDEMIP_DHCP4_RETRY_MAX_MS 64000u
#endif
#ifndef IDEMIP_DHCP4_JITTER_MS
#define IDEMIP_DHCP4_JITTER_MS 1000u
#endif

/**
 * @brief The sec 4.4.5 retransmission floor in RENEWING and REBINDING: the client waits half the
 * remaining time, "down to a minimum of 60 seconds, before retransmitting the DHCPREQUEST message".
 */
#ifndef IDEMIP_DHCP4_RENEW_MIN_MS
#define IDEMIP_DHCP4_RENEW_MIN_MS 60000u
#endif

/**
 * @brief The sec 3.1 wait after a DHCPDECLINE: the client "SHOULD wait a minimum of ten seconds
 * before restarting the configuration process to avoid excessive network traffic in case of looping".
 */
#ifndef IDEMIP_DHCP4_DECLINE_WAIT_MS
#define IDEMIP_DHCP4_DECLINE_WAIT_MS 10000u
#endif

/**
 * @brief Transmissions of one DHCPREQUEST before the machine reverts to INIT.
 *
 * sec 3.1: a client "might retransmit the DHCPREQUEST message four times, for a total delay of 60
 * seconds, before restarting the initialization procedure", and "If the client receives neither a
 * DHCPACK or a DHCPNAK message after employing the retransmission algorithm, the client reverts to
 * INIT state". sec 3.2 point 3 puts the same algorithm over a remembered address.
 */
#ifndef IDEMIP_DHCP4_REQUEST_TRIES
#define IDEMIP_DHCP4_REQUEST_TRIES 4u
#endif

/**
 * @brief RFC 8925 sec 3.4: "MIN_V6ONLY_WAIT:  The lower boundary for V6ONLY_WAIT.  Value: 300
 * seconds".
 *
 * sec 3.2: "If the IPv6-Only Preferred option returned by the server contains a value greater than
 * or equal to MIN_V6ONLY_WAIT, the client SHOULD set the V6ONLY_WAIT timer to that value. Otherwise,
 * the client SHOULD set the V6ONLY_WAIT timer to MIN_V6ONLY_WAIT."
 */
#define IDEMIP_DHCP4_V6ONLY_WAIT_MIN_S 300u

/** @brief sec 4.4.3: a DHCPINFORM gives up after "60 seconds or 4 tries". */
#ifndef IDEMIP_DHCP4_INFORM_TRIES
#define IDEMIP_DHCP4_INFORM_TRIES 4u
#endif

/**
 * @brief The furthest millisecond a deadline is held at.
 *
 * A deadline is compared against a 32-bit millisecond clock, which is unambiguous over half its
 * range, so a lease time past this is held here. sec 4.4.5: "A client MAY choose to renew or extend
 * its lease prior to T1."
 */
#define IDEMIP_DHCP4_DEADLINE_MAX_MS 0x7FFFFFFFu

/** @brief Seconds that fit in @ref IDEMIP_DHCP4_DEADLINE_MAX_MS milliseconds. */
#define IDEMIP_DHCP4_DEADLINE_MAX_S 2147483u

/**
 * @brief The data of option 90 as RFC 6704 sec 3.1.2 fills it: the RFC 3118 sec 2 fields, then a type octet
 *        and a value of 128 bits.
 */
#define IDEMIP_DHCP4_AUTH_OFF_PROTOCOL 0u
#define IDEMIP_DHCP4_AUTH_OFF_ALGORITHM 1u
#define IDEMIP_DHCP4_AUTH_OFF_RDM 2u
#define IDEMIP_DHCP4_AUTH_OFF_REPLAY 3u ///< 64 bits
#define IDEMIP_DHCP4_AUTH_OFF_TYPE 11u
#define IDEMIP_DHCP4_AUTH_OFF_VALUE 12u
#define IDEMIP_DHCP4_AUTH_VALUE_LEN 16u ///< the nonce, or the HMAC-MD5 of the message
#define IDEMIP_DHCP4_AUTH_LEN (IDEMIP_DHCP4_AUTH_OFF_VALUE + IDEMIP_DHCP4_AUTH_VALUE_LEN)
#define IDEMIP_DHCP4_AUTH_PROTOCOL_KEY 3u ///< "Protocol: 3 (Reconfigure Key)"
#define IDEMIP_DHCP4_AUTH_HMAC_MD5 1u     ///< "Algorithm: 1 (HMAC-MD5)"
#define IDEMIP_DHCP4_AUTH_RDM_COUNTER 0u  ///< "Replay Detection Method (RDM): 0"
#define IDEMIP_DHCP4_AUTH_TYPE_NONCE 1u   ///< "Forcerenew nonce Value (used in ACK message)"
#define IDEMIP_DHCP4_AUTH_TYPE_DIGEST 2u  ///< "HMAC-MD5 digest of the message (Forcerenew message)"

/** @brief The option 53 values, RFC 2132 sec 9.6 and RFC 3203 sec 4. */
EMBED_ENUM_BYTE(IdemIpDhcp4MsgType, IDEMIP_DHCP4_DISCOVER = 1, IDEMIP_DHCP4_OFFER = 2, IDEMIP_DHCP4_REQUEST = 3,
                IDEMIP_DHCP4_DECLINE = 4, IDEMIP_DHCP4_ACK = 5, IDEMIP_DHCP4_NAK = 6, IDEMIP_DHCP4_RELEASE = 7,
                IDEMIP_DHCP4_INFORM = 8, IDEMIP_DHCP4_FORCERENEW = 9, );

/**
 * @brief The client states of RFC 2131 sec 4.4, Figure 5, named as the figure names them.
 *
 * A zeroed borrow is in INIT, which sec 4.4.1 states the client begins in.
 */
EMBED_ENUM_BYTE(IdemIpDhcp4State,
                IDEMIP_DHCP4_INIT = 0,    ///< sec 4.4.1: "The client begins in INIT state"
                IDEMIP_DHCP4_SELECTING,   ///< DHCPDISCOVER sent, DHCPOFFER replies collected
                IDEMIP_DHCP4_REQUESTING,  ///< an offer selected, DHCPREQUEST sent
                IDEMIP_DHCP4_BOUND,       ///< lease recorded, timers T1 and T2 set
                IDEMIP_DHCP4_RENEWING,    ///< T1 expired, DHCPREQUEST unicast to the leasing server
                IDEMIP_DHCP4_REBINDING,   ///< T2 expired, DHCPREQUEST broadcast to any server
                IDEMIP_DHCP4_INIT_REBOOT, ///< sec 4.4.2, a known address to verify
                IDEMIP_DHCP4_REBOOTING,   ///< DHCPREQUEST sent from INIT-REBOOT
);

/** @brief Who updates the DNS, as the RFC 4702 sec 3 client asks. NONE sends no option 81. */
EMBED_ENUM_BYTE(IdemIpDhcp4FqdnUpdate,
                IDEMIP_DHCP4_FQDN_UPDATE_NONE = 0, ///< no Client FQDN option
                IDEMIP_DHCP4_FQDN_UPDATE_CLIENT,   ///< sec 3.2, the client updates the A RR
                IDEMIP_DHCP4_FQDN_UPDATE_SERVER,   ///< sec 3.3, the server does the DNS updates
                IDEMIP_DHCP4_FQDN_UPDATE_OFF,      ///< sec 3.4, no server DNS updates
);

/**
 * @brief What one lease machine is configured with, in the caller's rodata.
 *
 * @var IdemIpDhcp4Cfg::chaddr    'chaddr', @ref IdemIpDhcp4Cfg::hlen octets (RFC 2131 sec 2)
 * @var IdemIpDhcp4Cfg::lease_s   the option 51 lease the client asks for, 0 to ask for none
 * @var IdemIpDhcp4Cfg::netif     the interface index this machine configures
 * @var IdemIpDhcp4Cfg::htype     'htype', an ARP hardware type
 * @var IdemIpDhcp4Cfg::hlen      'hlen', octets of 'chaddr'
 * @var IdemIpDhcp4Cfg::broadcast sets the sec 4.1 BROADCAST bit in 'flags'
 * @var IdemIpDhcp4Cfg::duid      the RFC 3315 sec 9 DUID, its 2-octet type code included, that the
 *                                RFC 4361 sec 6.1 client identifier carries. "A device that is
 *                                normally configured by both a DHCPv4 and DHCPv6 client SHOULD
 *                                automatically use the same DUID for DHCPv4 and DHCPv6", and
 *                                "DHCPv4 clients that support more than one network interface SHOULD
 *                                use the same DUID on every interface." With
 *                                IDEMIP_ENABLE_DHCP4_CLIENT_ID set, bind refuses an EMBED_NULL one.
 * @var IdemIpDhcp4Cfg::iaid      the RFC 3315 sec 10 IAID ahead of the DUID. RFC 4361 sec 6.1:
 *                                "DHCPv4 clients that support more than one network interface SHOULD
 *                                use a different IAID on each interface."
 * @var IdemIpDhcp4Cfg::duid_len  octets of the DUID, IDEMIP_DHCP4_DUID_MIN to IDEMIP_DHCP4_DUID_MAX
 * @var IdemIpDhcp4Cfg::v6only    the interface is IPv6-only capable. RFC 8925 sec 3.2: "If only a
 *                                specific interface is configured as IPv6-only capable, the DHCPv4
 *                                client MUST NOT consider the host an IPv6-only-capable host for the
 *                                purpose of sending/receiving DHCPv4 packets over any other
 *                                interfaces." With IDEMIP_ENABLE_DHCP4_V6ONLY clear, bind refuses it.
 * @var IdemIpDhcp4Cfg::sixrd     this node is a 6rd router at this interface, so the client asks for option 212 (RFC
 *                                5969 sec 7.1.1). A zeroed member is off, and the client then ignores the option. With
 *                                IDEMIP_RUNS_SIXRD at 0, bind refuses it.
 * @var IdemIpDhcp4Cfg::rapid_commit the client asks for the RFC 4039 two-message exchange. sec 4: "A
 *                                client MUST include this option in a DHCPDISCOVER message if the
 *                                client is prepared to perform the DHCPDISCOVER-DHCPACK message
 *                                exchange described earlier." A zeroed member is off. With
 *                                IDEMIP_ENABLE_DHCP4_RAPID_COMMIT clear, bind refuses it.
 * @var IdemIpDhcp4Cfg::forcerenew the client lets its server start a renewal with a DHCPFORCERENEW, and says
 *                                so in option 145 (RFC 6704 sec 3.1.1). A zeroed member is off. With
 *                                IDEMIP_ENABLE_DHCP4_FORCERENEW clear, bind refuses it.
 * @var IdemIpDhcp4Cfg::fqdn      the name of the client in the RFC 1035 sec 3.1 wire format. RFC 4702 sec
 *                                2.3: "To send a fully qualified domain name, the Domain Name field is
 *                                set to the DNS-encoded domain name including the terminating
 *                                zero-length label. To send a partial name, the Domain Name field is
 *                                set to the DNS encoded domain name without the terminating
 *                                zero-length label."
 * @var IdemIpDhcp4Cfg::fqdn_len  octets of the name, 0 to IDEMIP_DHCP4_FQDN_WIRE_MAX. Sec 2.3: "A client
 *                                MAY also leave the Domain Name field empty if it desires the server to
 *                                provide a name."
 * @var IdemIpDhcp4Cfg::fqdn_update who updates the DNS. With IDEMIP_ENABLE_DHCP4_FQDN clear, bind takes
 *                                IDEMIP_DHCP4_FQDN_UPDATE_NONE alone. Bind refuses a name and a DUID that
 *                                together need more than IDEMIP_DHCP4_MSG_SEND_MAX octets
 * @var IdemIpDhcp4Cfg::vendor_class the vendor class identifier of option 60 (RFC 2132 sec 9.13), which says the type
 *                                of this client to its server
 * @var IdemIpDhcp4Cfg::vendor_class_len octets of the identifier, and 0 sends no option 60. Bind refuses one that
 *                                needs more than IDEMIP_DHCP4_MSG_SEND_MAX octets with the other options. With
 *                                IDEMIP_ENABLE_DHCP4_VENDOR_CLASS clear, bind takes 0 alone
 * @var IdemIpDhcp4Cfg::anonymous the RFC 7844 sec 3 anonymity profile, for a random link-layer address. Bind then
 *                                takes no DUID but the DUID-LL of chaddr: "DHCP clients MUST use client
 *                                identifiers based solely on the link-layer address" (sec 3.5). It refuses each
 *                                option that sec 3 leaves out: a lease time, a rapid commit, a forcerenew nonce,
 *                                a name and a vendor class identifier. Start refuses an address to ask for again
 * (sec 3.3). The options and the requested codes go in a random order (sec 3.1, sec 3.6), and the client asks for no
 * NTP server. Give an iaid that shows only the interface and the address: sec 4.5 has one octet of the interface and
 * the first three octets of the address. Bind again after each change of the address. A zeroed member is off. With
 * IDEMIP_ENABLE_DHCP_ANONYMITY clear, bind refuses it.
 */
typedef struct
{
    const embed_u8 *chaddr;
    const embed_u8 *duid;
    const embed_u8 *fqdn;
    const embed_u8 *vendor_class;
    embed_u32 lease_s;
    embed_u32 iaid;
    embed_u16 duid_len;
    embed_u16 fqdn_len;
    embed_u8 netif;
    embed_u8 htype;
    embed_u8 hlen;
    embed_u8 vendor_class_len;
    embed_bool broadcast;
    embed_bool v6only;
    embed_bool sixrd;
    embed_bool rapid_commit;
    embed_bool forcerenew;
    embed_bool anonymous;
    IdemIpDhcp4FqdnUpdate fqdn_update;
} IdemIpDhcp4Cfg;

/** @brief What bind takes. */
typedef struct
{
    const IdemIpDhcp4Cfg *cfg;
} Dhcp4BindArgs;

/**
 * @brief What start takes.
 *
 * @var Dhcp4StartArgs::xid    the sec 4.1 'xid', "a random number chosen by the client"
 * @var Dhcp4StartArgs::now_ms the millisecond clock deadlines are measured against
 * @var Dhcp4StartArgs::rand   the word the sec 4.4.1 one-to-ten-second first delay is drawn from, and with
 *                             IdemIpDhcp4Cfg::anonymous the order of the options. inform reads it for the order
 */
typedef struct
{
    embed_u32 xid;
    embed_u32 now_ms;
    embed_u32 rand;
} Dhcp4StartArgs;

/**
 * @brief What input takes: one received message, where it lies.
 *
 * @var Dhcp4InputArgs::msg the message octets, IDEMIP_DHCP4_FIXED_LEN or more
 * @var Dhcp4InputArgs::len how many of them there are
 * @var Dhcp4InputArgs::src the IPv4 source address the datagram carried
 * @var Dhcp4InputArgs::rand the word that gives T1 and T2 their random part (sec 4.4.5)
 * @var Dhcp4InputArgs::unicast the IPv4 destination address was the unicast address of this interface. RFC 3203
 *                          sec 2.2: "Receipt of a multicast FORCERENEW message by the client should be silently
 *                          discarded." Only a DHCPFORCERENEW reads it, and zero discards one.
 */
typedef struct
{
    const embed_u8 *msg;
    embed_word len;
    embed_u32 src;
    embed_u32 rand;
    embed_bool unicast;
} Dhcp4InputArgs;

/**
 * @brief What build takes: the caller's buffer to write the next message into.
 *
 * @var Dhcp4BuildArgs::out the buffer, IDEMIP_DHCP4_FIXED_LEN or more
 * @var Dhcp4BuildArgs::cap octets of it
 * @var Dhcp4BuildArgs::mtu the MTU of the interface, which option 57 gives the server (RFC 3442). One below
 *                          IDEMIP_DHCP4_MSG_MIN, such as 0, sends IDEMIP_DHCP4_MSG_MIN
 */
typedef struct
{
    embed_u8 *out;
    embed_word cap;
    embed_u16 mtu;
} Dhcp4BuildArgs;

/**
 * @brief What tick takes.
 *
 * @var Dhcp4TickArgs::now_ms the millisecond clock
 * @var Dhcp4TickArgs::rand   the word the sec 4.1 retransmission jitter is drawn from
 */
typedef struct
{
    embed_u32 now_ms;
    embed_u32 rand;
} Dhcp4TickArgs;

/**
 * @brief One RFC 3442 classless static route.
 *
 * RFC 3442: "the subnet number installed in the routing table is the logical AND of the subnet number
 * and subnet mask given in the Classless Static Routes option", and @c dest already holds that AND.
 * A @c router of 0.0.0.0 is a route to a subnet on the link, with no gateway.
 *
 * @var Dhcp4Route::dest    the subnet number
 * @var Dhcp4Route::netmask    the subnet mask, from the width the descriptor gives
 * @var Dhcp4Route::router  the router that reaches the subnet, or 0 for one on the link
 */
typedef struct
{
    embed_u32 dest;
    embed_u32 netmask;
    embed_u32 router;
} Dhcp4Route;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * Not on the namespace. An entry is a function of @c work alone, so everything a call reads and
 * everything it reports lives in the bytes the caller owns, and two interfaces share no byte of it.
 *
 * RFC 3396 sec 4: "an implementation which supports any concatenation-requiring option MUST be capable
 * of concatenating received options for both concatenation-requiring and non-concatenation-requiring
 * options." Option 121 is one, so input joins every instance of an option, and the lists can span
 * more than one place in the message. Input decodes them into the arrays here.
 *
 * @var Dhcp4Io::bind_args   the configuration this machine runs on
 * @var Dhcp4Io::start_args  the transaction id, the clock, and the first delay's random word
 * @var Dhcp4Io::input_args  one received message
 * @var Dhcp4Io::build_args  the buffer the next message is built into
 * @var Dhcp4Io::tick_args   the clock, and the backoff's random word
 * @var Dhcp4Io::status      what the call reports: OK, BUSY, or ERR
 * @var Dhcp4Io::state       the sec 4.4 state the machine is in
 * @var Dhcp4Io::msg_type    the option 53 value input read, or build wrote, 0 when none
 * @var Dhcp4Io::xid         the 'xid' replies are matched against
 * @var Dhcp4Io::offered_ip  'yiaddr' from the offer or the ack, and, before start or inform runs, the
 *                           known address of sec 4.4.2 or the externally configured one of sec 4.4.3
 * @var Dhcp4Io::subnet_mask option 1
 * @var Dhcp4Io::router      option 3, the first address. With option 121 present, RFC 3442 has the
 *                           client "ignore the Router option", so this is the router of the first
 *                           option 121 route of width 0, or 0 when there is none
 * @var Dhcp4Io::server_id   option 54, the server a unicast request goes to
 * @var Dhcp4Io::lease_s     option 51, seconds
 * @var Dhcp4Io::t1_s        option 58, seconds, sec 4.4.5's T1
 * @var Dhcp4Io::t2_s        option 59, seconds, sec 4.4.5's T2
 * @var Dhcp4Io::v6only_wait_s the RFC 8925 sec 3.2 V6ONLY_WAIT in seconds when input stopped the
 *                           configuration process on an option 108, and 0 otherwise. "The host MAY
 *                           disable the IPv4 stack completely on the affected interface for
 *                           V6ONLY_WAIT seconds or until the network attachment event, whichever
 *                           happens first." Start is BUSY for that time, and stop is the network
 *                           attachment event that ends it.
 * @var Dhcp4Io::dns        option 6, the first IDEMIP_DHCP4_DNS_MAX addresses, in order of preference
 * @var Dhcp4Io::ntp         option 42, the first IDEMIP_DHCP4_NTP_MAX addresses, in order of preference
 * @var Dhcp4Io::routes      option 121, every route when they fit IDEMIP_DHCP4_ROUTE_MAX
 * @var Dhcp4Io::dns_count   addresses in @ref Dhcp4Io::dns
 * @var Dhcp4Io::dns_total   addresses option 6 carried, which can be more than the count
 * @var Dhcp4Io::ntp_count   addresses in @ref Dhcp4Io::ntp
 * @var Dhcp4Io::ntp_total   addresses option 42 carried, which can be more than the count
 * @var Dhcp4Io::route_count routes in @ref Dhcp4Io::routes. A route table cut short sends some
 *                           datagrams the wrong way, so more than IDEMIP_DHCP4_ROUTE_MAX routes give 0
 * @var Dhcp4Io::route_total routes option 121 carried. More than the count means the table did not fit
 * @var Dhcp4Io::until_ms    what wait reports
 * @var Dhcp4Io::len         octets build wrote
 * @var Dhcp4Io::dst         where build's message goes: 0xFFFFFFFF, or the server
 * @var Dhcp4Io::dst_port    IDEMIP_DHCP4_PORT_SERVER
 * @var Dhcp4Io::src_port    IDEMIP_DHCP4_PORT_CLIENT
 * @var Dhcp4Io::fqdn_len    octets in @ref Dhcp4Io::fqdn. A cut name is another name, so a name longer
 *                           than IDEMIP_DHCP4_FQDN_MAX gives 0
 * @var Dhcp4Io::fqdn_total  octets of the name that option 81 carried
 * @var Dhcp4Io::fqdn_flags  the RFC 4702 sec 2.1 flags of the server. IDEMIP_DHCP4_FQDN_E is set in each
 *                           valid option, so 0 means that the message carried none. Sec 3.2: the client
 *                           can update its A RR after the DHCPACK "unless the server has set the "S" bit
 *                           to 1"
 * @var Dhcp4Io::fqdn        the name of the server for this client, in the wire format
 * @var Dhcp4Io::sixrd       the 6rd domain of option 212, while @ref Dhcp4Io::sixrd_given is set. Take it at the
 *                           DHCPACK, because the next message clears that mark. The prefix that it gives has the
 *                           lifetime of the lease (RFC 5969 sec 4)
 * @var Dhcp4Io::sixrd_option the first octets of option 212, as the message came
 * @var Dhcp4Io::sixrd_given the message carried a valid option 212
 */
typedef struct
{
    Dhcp4BindArgs bind_args;
    Dhcp4StartArgs start_args;
    Dhcp4InputArgs input_args;
    Dhcp4BuildArgs build_args;
    Dhcp4TickArgs tick_args;

    IdemIpStatus status;
    IdemIpDhcp4State state;
    embed_u8 msg_type;
    embed_u32 xid;
    embed_u32 offered_ip;
    embed_u32 subnet_mask;
    embed_u32 router;
    embed_u32 server_id;
    embed_u32 lease_s;
    embed_u32 t1_s;
    embed_u32 t2_s;
    embed_u32 v6only_wait_s;
    embed_u32 until_ms;
    embed_u32 dns[IDEMIP_DHCP4_DNS_MAX];
    embed_u32 ntp[IDEMIP_DHCP4_NTP_MAX];
    Dhcp4Route routes[IDEMIP_DHCP4_ROUTE_MAX];
    embed_u16 dns_count;
    embed_u16 dns_total;
    embed_u16 ntp_count;
    embed_u16 ntp_total;
    embed_u16 route_count;
    embed_u16 route_total;
    embed_word len;
    embed_u32 dst;
    embed_u16 dst_port;
    embed_u16 src_port;
#if IDEMIP_ENABLE_DHCP4_FQDN
    embed_u16 fqdn_len;
    embed_u16 fqdn_total;
    embed_u8 fqdn_flags;
    embed_u8 fqdn[IDEMIP_DHCP4_FQDN_MAX];
#endif
#if IDEMIP_RUNS_SIXRD
    SixrdDomain sixrd;
    embed_u8 sixrd_option[IDEMIP_SIXRD_DHCP4_OPTION_MIN];
    embed_bool sixrd_given;
#endif
} Dhcp4Io;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------
// Every offset is a constant. An entry computes each region as the one pointer it was handed plus a
// compile-time offset, so nothing is derived at runtime. The operand block and the context share the
// IDEMIP_DHCP4_CTX_BYTES octets this unit keeps, there being no table.

#define IDEMIP_DHCP4_OFF_IO 0u ///< the operand and result block
#define IDEMIP_DHCP4_OFF_CTX IDEMIP_ROUND_UP(IDEMIP_DHCP4_OFF_IO + EMBED_SIZEOF(Dhcp4Io), IDEMIP_ALIGN)

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_DHCP4_IO(w) ((Dhcp4Io *)(void *)((w) + IDEMIP_DHCP4_OFF_IO))

/**
 * @brief One RFC 2131 lease machine.
 *
 *   Dhcp4.clear(work);
 *   IDEMIP_DHCP4_IO(work)->bind_args.cfg = &my_cfg;
 *   Dhcp4.bind(work);
 *   IDEMIP_DHCP4_IO(work)->start_args.xid = my_random_word;
 *   IDEMIP_DHCP4_IO(work)->start_args.now_ms = clock_ms;
 *   IDEMIP_DHCP4_IO(work)->start_args.rand = my_random_word;
 *   Dhcp4.start(work);
 *   // the sec 4.4.1 one-to-ten-second delay is a deadline, so the first message is owed by a tick
 *   IDEMIP_DHCP4_IO(work)->tick_args.now_ms = clock_ms;
 *   Dhcp4.tick(work);
 *   Dhcp4.build(work);
 *   if (IDEMIP_DHCP4_IO(work)->status == IDEMIP_OK) { send IDEMIP_DHCP4_IO(work)->len octets }
 *
 * @c work is IDEMIP_DHCP4_BORROW bytes the CALLER took, at an address it knows. It is
 * not held past the call, so nothing here aliases it. How those bytes are carved
 * is this module's and is never named here beyond the map above. RFC 2131 runs one machine per
 * interface, so the borrow IS the interface and two of them share not one byte.
 *
 * Every member is `const`, and the struct holds no mutable state, so this symbol lives in rodata
 * and the module occupies no RAM of its own.
 *
 * Nothing here blocks. An entry with no message to give or nothing yet to act on reports
 * IDEMIP_BUSY and returns, and the caller comes back on a later tick.
 *
 * @var Dhcp4Ns::clear   zero every byte of the borrow, so it runs before the operands are set
 * @var Dhcp4Ns::bind    take the configuration, after checking every member is present
 * @var Dhcp4Ns::start   leave INIT for SELECTING with a DHCPDISCOVER owed after the sec 4.4.1
 *                       one-to-ten-second delay, or, when @ref Dhcp4Io::offered_ip already holds a
 *                       known address, for INIT-REBOOT with a DHCPREQUEST owed (sec 4.4.2). BUSY
 *                       while the sec 3.1 ten-second wait after a DHCPDECLINE has not passed, and
 *                       while the RFC 8925 V6ONLY_WAIT has not passed.
 * @var Dhcp4Ns::stop    halt the machine and return to INIT (sec 4.4.5). The caller calls it on an
 *                       RFC 8925 network attachment event, which ends the V6ONLY_WAIT.
 * @var Dhcp4Ns::input   take one received message, matched on 'xid' (sec 4.1). ERR for a message
 *                       this state discards, since the same bytes are discarded again. A DHCPACK
 *                       with the RFC 4039 Rapid Commit option moves SELECTING or REQUESTING to BOUND
 *                       when the DHCPDISCOVER carried that option, and no DHCPREQUEST goes out. A
 *                       DHCPFORCERENEW that passes the RFC 6704 authentication moves a machine with
 *                       a lease to RENEWING, and build then has its DHCPREQUEST. The DHCPACK of a
 *                       server that offered option 145 and gives no nonce returns the machine to
 *                       INIT (RFC 6704 sec 3.1.4).
 * @var Dhcp4Ns::build   write the message the state owes into the caller's buffer. BUSY when
 *                       nothing is owed.
 * @var Dhcp4Ns::tick    run the retransmission, T1, T2 and lease deadlines (sec 4.1, sec 4.4.5).
 *                       BUSY when no deadline has passed.
 * @var Dhcp4Ns::wait    the milliseconds from @ref Dhcp4TickArgs::now_ms to the next step, into @ref
 *                       Dhcp4Io::until_ms: 0 for a message that waits for build, and IDEMIP_TIMEOUT_FOREVER for no
 *                       step. In INIT, it is the time that start is BUSY for
 * @var Dhcp4Ns::release give the lease up (sec 4.4.6)
 * @var Dhcp4Ns::decline report the acked address already in use (sec 4.4.1, sec 3.1 point 5)
 * @var Dhcp4Ns::inform  ask for parameters for the externally configured address in @ref
 *                       Dhcp4Io::offered_ip, with the 'xid' of @ref Dhcp4StartArgs::xid (sec 4.4.3)
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const bind)(embed_u8 *work);
    void (*const start)(embed_u8 *work);
    void (*const stop)(embed_u8 *work);
    void (*const input)(embed_u8 *work);
    void (*const build)(embed_u8 *work);
    void (*const tick)(embed_u8 *work);
    void (*const wait)(embed_u8 *work);
    void (*const release)(embed_u8 *work);
    void (*const decline)(embed_u8 *work);
    void (*const inform)(embed_u8 *work);
} Dhcp4Ns;

// What the table binds. Each takes the one borrow and nothing else: everything an
// entry reads is an operand in the block at offset zero, or a region of the borrow
// at a fixed offset.
void idemip_dhcp4_clear(embed_u8 *work);
void idemip_dhcp4_bind(embed_u8 *work);
void idemip_dhcp4_start(embed_u8 *work);
void idemip_dhcp4_stop(embed_u8 *work);
void idemip_dhcp4_input(embed_u8 *work);
void idemip_dhcp4_build(embed_u8 *work);
void idemip_dhcp4_tick(embed_u8 *work);
void idemip_dhcp4_wait(embed_u8 *work);
void idemip_dhcp4_release(embed_u8 *work);
void idemip_dhcp4_decline(embed_u8 *work);
void idemip_dhcp4_inform(embed_u8 *work);

/**
 * @brief The one symbol this module exports. Immutable, so it costs no RAM.
 *
 * Aggregate-initialized HERE rather than declared `extern` against a definition in the .c. A
 * `const` object whose initializer every translation unit can see is a compile-time fact, so
 * `Dhcp4.entry(w)` resolves to a named function and becomes a direct call, and the table itself is
 * read by nothing at run time and is not emitted. An `extern` table leaves the call indirect: the
 * caller loads the pointer and branches through it, because nothing at the call site says what it
 * holds.
 */
EMBED_TABLE_STORAGE Dhcp4Ns Dhcp4 EMBED_UNUSED = {.clear = idemip_dhcp4_clear,
                                                  .bind = idemip_dhcp4_bind,
                                                  .start = idemip_dhcp4_start,
                                                  .stop = idemip_dhcp4_stop,
                                                  .input = idemip_dhcp4_input,
                                                  .build = idemip_dhcp4_build,
                                                  .tick = idemip_dhcp4_tick,
                                                  .wait = idemip_dhcp4_wait,
                                                  .release = idemip_dhcp4_release,
                                                  .decline = idemip_dhcp4_decline,
                                                  .inform = idemip_dhcp4_inform};
// The field chain of RFC 2131 sec 2, Figure 1, each field starting where the one before it ends.
EMBED_STATIC_ASSERT(IDEMIP_DHCP4_MSG_OFF_CHADDR + IDEMIP_DHCP4_CHADDR_LEN == IDEMIP_DHCP4_MSG_OFF_SNAME,
                    "chaddr is 16 octets and sname follows it (RFC 2131 sec 2, Figure 1)");
EMBED_STATIC_ASSERT(IDEMIP_DHCP4_MSG_OFF_SNAME + 64u == IDEMIP_DHCP4_MSG_OFF_FILE,
                    "sname is 64 octets and file follows it (RFC 2131 sec 2, Figure 1)");
EMBED_STATIC_ASSERT(IDEMIP_DHCP4_MSG_OFF_FILE + 128u == IDEMIP_DHCP4_MSG_OFF_COOKIE,
                    "file is 128 octets and the cookie follows it (RFC 2131 sec 2, Figure 1)");
EMBED_STATIC_ASSERT(IDEMIP_DHCP4_MSG_OFF_COOKIE + 4u == IDEMIP_DHCP4_MSG_OFF_OPTIONS,
                    "the magic cookie is four octets and the options follow it (RFC 2131 sec 4.1)");
EMBED_STATIC_ASSERT(IDEMIP_DHCP4_MSG_MIN > IDEMIP_DHCP4_FIXED_LEN,
                    "a 576-octet message must hold the fixed part and options (RFC 2131 sec 2)");

// RFC 1542 sec 2.1's 300-octet minimal BOOTP header leaves room for options past the fixed part, and
// a client must be prepared to receive more than it sends (RFC 2131 sec 2).
EMBED_STATIC_ASSERT(IDEMIP_DHCP4_MSG_BOOTP_MIN > IDEMIP_DHCP4_FIXED_LEN,
                    "the 300-octet minimal BOOTP header holds the fixed part and options (RFC 1542 sec 2.1)");
EMBED_STATIC_ASSERT(IDEMIP_DHCP4_MSG_BOOTP_MIN <= IDEMIP_DHCP4_MSG_MIN,
                    "a built message fits what a client must be prepared to receive (RFC 2131 sec 2)");

// RFC 2131 sec 4.1 doubles 4 seconds to a maximum of 64, which is four doublings, so the backoff is a
// shift and no multiply or divide appears on the retransmission path.
EMBED_STATIC_ASSERT((IDEMIP_DHCP4_RETRY_BASE_MS << 4u) == IDEMIP_DHCP4_RETRY_MAX_MS,
                    "RFC 2131 sec 4.1 doubles the 4-second delay to 64 seconds in four steps");

// sec 4.4.1 draws the startup delay over a one-to-ten-second span, and sec 4.1 the jitter over two
// seconds. Both spans are drawn by masking a word to the power of two above them (PLAN sec 3.4).
EMBED_STATIC_ASSERT(IDEMIP_DHCP4_START_DELAY_MAX_MS > IDEMIP_DHCP4_START_DELAY_MIN_MS,
                    "RFC 2131 sec 4.4.1 puts the startup delay between one and ten seconds");
EMBED_STATIC_ASSERT((IDEMIP_DHCP4_START_DELAY_MAX_MS - IDEMIP_DHCP4_START_DELAY_MIN_MS) <= 0x3FFFu,
                    "the sec 4.4.1 startup span is drawn from 14 bits of one word");
EMBED_STATIC_ASSERT((IDEMIP_DHCP4_JITTER_MS << 1u) <= 0x7FFu,
                    "the sec 4.1 jitter span is drawn from 11 bits of one word");
EMBED_STATIC_ASSERT(IDEMIP_DHCP4_RETRY_BASE_MS > IDEMIP_DHCP4_JITTER_MS,
                    "the sec 4.1 jitter never drives a delay below zero");
EMBED_STATIC_ASSERT(IDEMIP_DHCP4_RENEW_MIN_MS > IDEMIP_DHCP4_JITTER_MS,
                    "the sec 4.4.5 minimum retransmission delay stays above the jitter");

// A deadline is the clock plus a span, so the span has to fit the half of the 32-bit millisecond
// clock a wrap-safe compare covers (sec 3.3 holds every time value in seconds).
EMBED_STATIC_ASSERT(IDEMIP_DHCP4_DEADLINE_MAX_S * 1000u <= IDEMIP_DHCP4_DEADLINE_MAX_MS,
                    "the deadline horizon in seconds fits the horizon in milliseconds");
EMBED_STATIC_ASSERT(IDEMIP_DHCP4_DEADLINE_MAX_S < IDEMIP_DHCP4_TIME_INFINITE,
                    "the deadline horizon is short of sec 3.3's infinity");

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4

#endif // IDEMIP_DHCP4_H
