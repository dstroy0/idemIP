// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file flow6.h
 * @brief The IPv6 Flow Label a source sets, RFC 6437 sec 3: a keyed 20-bit hash of the 5-tuple.
 *
 * RFC 6437 sec 3: "It is therefore RECOMMENDED that source hosts support the flow label by setting the
 * flow label field for all packets of a given flow to the same value chosen from an approximation to a
 * discrete uniform distribution." It gives a way: "A possible stateless algorithm is to use a suitable
 * 20-bit hash of values from the IP packet's 5-tuple." Its flow is "any set of packets carrying the
 * same 5-tuple {dest addr, source addr, protocol, dest port, source port}".
 *
 * The hash is SHA-256 over the 5-tuple and a secret key, taken to 20 bits. sec 6: "If a hash algorithm
 * is used, as suggested in Section 3, it SHOULD include a step that makes the flow label value
 * significantly difficult to predict [RFC4086], even with knowledge of the algorithm being used." The
 * key is that step. The same key gives a flow the same label in every packet, and labels stay stable
 * while the key does.
 *
 * Zero means no label, so a hash that comes to zero gives one, as RFC 6437 Appendix A step 6 does: "In
 * the highly unlikely event that the result is exactly zero, set the flow label arbitrarily to the
 * value 1."
 *
 * A caller that does not label its flows sets zero, as sec 3 says: "A source node that does not
 * otherwise set the flow label MUST set its value to zero."
 */

#ifndef IDEMIP_FLOW6_H
#define IDEMIP_FLOW6_H

#include "src/ip/ipv6_defines.h"

#if IDEMIP_ENABLE_IPV6

EMBED_BEGIN_DECLS

/**
 * @brief What a seed takes: the secret key, IDEMIP_FLOW6_SECRET_BYTES octets.
 *
 * @var Flow6SeedArgs::key the key, in the caller's storage, read and not held. A key drawn per boot
 *                         is enough: a label needs to hold for the life of its flow and no longer.
 */
typedef struct
{
    const embed_u8 *key;
} Flow6SeedArgs;

/**
 * @brief What a label takes: the 5-tuple of the flow.
 *
 * @var Flow6LabelArgs::dst      dest addr, IDEMIP_IP6_ADDR_LEN octets
 * @var Flow6LabelArgs::src      source addr, IDEMIP_IP6_ADDR_LEN octets
 * @var Flow6LabelArgs::dst_port dest port, zero for a protocol with no ports
 * @var Flow6LabelArgs::src_port source port, zero for a protocol with no ports
 * @var Flow6LabelArgs::protocol the upper-layer protocol, RFC 8200 sec 3's Next Header of the last
 *                               header
 */
typedef struct
{
    const embed_u8 *dst;
    const embed_u8 *src;
    embed_u16 dst_port;
    embed_u16 src_port;
    embed_u8 protocol;
} Flow6LabelArgs;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * @var Flow6Io::seed_args  the key a seed takes
 * @var Flow6Io::label_args the 5-tuple a label takes
 * @var Flow6Io::label      the flow label a label gave, 1 to IDEMIP_IP6_FLOW_MASK, or zero on ERR
 * @var Flow6Io::status     what the call reports: OK or ERR
 */
typedef struct
{
    Flow6SeedArgs seed_args;
    Flow6LabelArgs label_args;

    embed_u32 label;
    IdemIpStatus status;
} Flow6Io;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------

#define IDEMIP_FLOW6_OFF_IO 0u ///< the operand block
#define IDEMIP_FLOW6_OFF_CTX (IDEMIP_FLOW6_OFF_IO + IDEMIP_ROUND_UP(EMBED_SIZEOF(Flow6Io), IDEMIP_ALIGN)) ///< mark, key
#define IDEMIP_FLOW6_OFF_BLOCK IDEMIP_FLOW6_CTX_BYTES                             ///< what the hash is fed
#define IDEMIP_FLOW6_OFF_HASH (IDEMIP_FLOW6_OFF_BLOCK + IDEMIP_FLOW6_BLOCK_BYTES) ///< the hash's working set

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_FLOW6_IO(w) ((Flow6Io *)(void *)((w) + IDEMIP_FLOW6_OFF_IO))

/**
 * @brief The RFC 6437 sec 3 flow label.
 *
 *   Flow6.clear(work);
 *   IDEMIP_FLOW6_IO(work)->seed_args.key = boot_key;
 *   Flow6.seed(work);
 *   IDEMIP_FLOW6_IO(work)->label_args = (Flow6LabelArgs){.dst = d, .src = s, .protocol = 6u, ...};
 *   Flow6.label(work);
 *   build_args.flow_label = IDEMIP_FLOW6_IO(work)->label;
 *
 * @c work is IDEMIP_FLOW6_BORROW bytes the CALLER took. It is not held past the call.
 *
 * Nothing here blocks. A borrow that was never cleared, a label before a seed, and a missing address
 * are ERR.
 *
 * @var Flow6Ns::clear zero the context and both working regions, so no key is left in the borrow
 * @var Flow6Ns::seed  take the key
 * @var Flow6Ns::label the label of @ref Flow6Io::label_args, in @ref Flow6Io::label
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const seed)(embed_u8 *work);
    void (*const label)(embed_u8 *work);
} Flow6Ns;

void idemip_flow6_clear(embed_u8 *work);
void idemip_flow6_seed(embed_u8 *work);
void idemip_flow6_label(embed_u8 *work);

/** @brief The one symbol this module exports. Immutable, so it costs no RAM. */
EMBED_TABLE_STORAGE Flow6Ns Flow6 EMBED_UNUSED = {
    .clear = idemip_flow6_clear,
    .seed = idemip_flow6_seed,
    .label = idemip_flow6_label,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6

#endif // IDEMIP_FLOW6_H
