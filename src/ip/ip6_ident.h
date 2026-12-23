// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip6_ident.h
 * @brief The Identification of each IPv6 packet that a source fragments: unpredictable, and never the same soon.
 *
 * RFC 8504 sec 5.1: "nodes SHOULD avoid using predictable Fragment Identification values in Fragment
 * headers, as discussed in [RFC7739]." RFC 8200 sec 4.5 also requires a value that differs from that of each
 * packet sent recently between the same two addresses.
 *
 * The value is a counter under a keyed permutation of the 32-bit numbers. A permutation gives each count a
 * different value, so no value comes back before 2^32 packets, whatever their addresses. The key hides the count.
 *
 * RFC 7739 sec 5 says "There are a number of algorithms that may be used", and gives three. Each has a cost that
 * the permutation does not have:
 * - sec 5.1 and sec 5.3 give a destination consecutive values. sec 5.3 also has destinations share counters, so
 *   one of them can see that packets go to another (arXiv 2406.06483 sec 3, the per-bucket counters).
 * - sec 5.2 draws each value at random, so two packets can have the same one by chance.
 *
 * The permutation is a Feistel structure of ten rounds, as NIST SP 800-38G sec 5.1 specifies for FF1, with SHA-256
 * (FIPS 180-4) as the round function in place of its AES. SP 800-38G Appendix A asks for a domain of one million
 * values or more, and this one has 2^32.
 */

#ifndef IDEMIP_IP6_IDENT_H
#define IDEMIP_IP6_IDENT_H

#include "src/idemip_config.h"

#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP6_IDENT

EMBED_BEGIN_DECLS

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * @var Ip6IdentIo::key    what a seed reads: IDEMIP_IP6_IDENT_SECRET_BYTES unpredictable octets (RFC 4086), which
 *                         the seed copies. Draw them once per boot. A new key can repeat a recent value by chance.
 * @var Ip6IdentIo::ident  what a take gives: the Identification for Ip6FragBeginArgs::ident, zero on ERR
 * @var Ip6IdentIo::status what the call reports: OK or ERR
 */
typedef struct
{
    const uint8_t *key;

    uint32_t ident;
    IdemIpStatus status;
} Ip6IdentIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------

#define IDEMIP_IP6_IDENT_OFF_IO 0u ///< the operand block
#define IDEMIP_IP6_IDENT_OFF_CTX (IDEMIP_IP6_IDENT_OFF_IO + IDEMIP_ROUND_UP(sizeof(Ip6IdentIo), IDEMIP_ALIGN))
#define IDEMIP_IP6_IDENT_OFF_BLOCK IDEMIP_IP6_IDENT_CTX_BYTES ///< what the hash reads
#define IDEMIP_IP6_IDENT_OFF_HASH (IDEMIP_IP6_IDENT_OFF_BLOCK + IDEMIP_IP6_IDENT_BLOCK_BYTES)

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_IP6_IDENT_IO(w) ((Ip6IdentIo *)(void *)((w) + IDEMIP_IP6_IDENT_OFF_IO))

/**
 * @brief The Identification source of the IPv6 fragments of a host.
 *
 *   Ip6Ident.clear(work);
 *   IDEMIP_IP6_IDENT_IO(work)->key = boot_key;
 *   Ip6Ident.seed(work);
 *   Ip6Ident.take(work);
 *   begin_args.ident = IDEMIP_IP6_IDENT_IO(work)->ident;
 *
 * @c work is IDEMIP_IP6_IDENT_BORROW bytes that the CALLER took. One borrow serves the host.
 *
 * Nothing here blocks. ERR reports a borrow without a clear, a seed with no key, and a take before a seed.
 *
 * @var Ip6IdentNs::clear zero the context and both work regions, so no key stays
 * @var Ip6IdentNs::seed  copy the key. The count goes on from where it is.
 * @var Ip6IdentNs::take  give the next Identification. Take one for each packet, and put it in each fragment of
 *                        that packet.
 */
typedef struct
{
    void (*const clear)(uint8_t *work);
    void (*const seed)(uint8_t *work);
    void (*const take)(uint8_t *work);
} Ip6IdentNs;

void idemip_ip6_ident_clear(uint8_t *work);
void idemip_ip6_ident_seed(uint8_t *work);
void idemip_ip6_ident_take(uint8_t *work);

/** @brief The one symbol this module exports. Immutable, so it costs no RAM. */
EMBED_TABLE_STORAGE Ip6IdentNs Ip6Ident EMBED_UNUSED = {
    .clear = idemip_ip6_ident_clear,
    .seed = idemip_ip6_ident_seed,
    .take = idemip_ip6_ident_take,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP6_IDENT

#endif // IDEMIP_IP6_IDENT_H
