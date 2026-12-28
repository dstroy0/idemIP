// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file arp.c
 * @brief Address resolution, RFC 826, read out of the caller's bytes and written into them.
 *
 * Every entry below takes one parameter, a pointer to ArpCtx. A packet access is the octets and,
 * when it writes, the addresses going into them, so those are one context.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/arp/arp.h"
#include "src/arp/arp_defines.h" // the RFC 826 packet layout, which this file is the first user of

#if IDEMIP_ENABLE_IPV4

EMBED_BEGIN_DECLS

/** @brief One packet access. */
typedef struct
{
    const embed_u8 *h;   /**< The packet a read takes its fields out of. */
    embed_u8 *w;         /**< The packet a build writes into. */
    const embed_u8 *sha; /**< Sender hardware address a build writes, or the local one. */
    const embed_u8 *tha; /**< Target hardware address a reply writes. */
    embed_u32 spa;       /**< Sender protocol address a build writes. */
    embed_u32 tpa;       /**< Target protocol address a build writes, or the one a test asks about. */
    embed_u16 op;        /**< The opcode a build writes. */
} ArpCtx;

// --- reading a received packet ---------------------------------------------

/** @brief Hardware address space (ar$hrd). */
EMBED_INLINE embed_u16 arp_hrd(const ArpCtx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->h + IDEMIP_ARP_OFF_HRD,
                                 .width = MMGR_ENDIAN_16);
}

/** @brief Protocol address space (ar$pro). */
EMBED_INLINE embed_u16 arp_pro(const ArpCtx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->h + IDEMIP_ARP_OFF_PRO,
                                 .width = MMGR_ENDIAN_16);
}

/** @brief Byte length of each hardware address (ar$hln). */
EMBED_INLINE embed_u8 arp_hln(const ArpCtx *c)
{
    return c->h[IDEMIP_ARP_OFF_HLN];
}

/** @brief Byte length of each protocol address (ar$pln). */
EMBED_INLINE embed_u8 arp_pln(const ArpCtx *c)
{
    return c->h[IDEMIP_ARP_OFF_PLN];
}

/** @brief Opcode (ar$op). */
EMBED_INLINE embed_u16 arp_op(const ArpCtx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->h + IDEMIP_ARP_OFF_OP,
                                 .width = MMGR_ENDIAN_16);
}

/** @brief Sender hardware address (ar$sha), IDEMIP_ARP_HLN_ETHERNET bytes where they lie. */
EMBED_INLINE const embed_u8 *arp_sha(const ArpCtx *c)
{
    return c->h + IDEMIP_ARP_OFF_SHA;
}

/** @brief Sender protocol address (ar$spa). */
EMBED_INLINE embed_u32 arp_spa(const ArpCtx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->h + IDEMIP_ARP_OFF_SPA,
                                 .width = MMGR_ENDIAN_32);
}

/** @brief Target hardware address (ar$tha), IDEMIP_ARP_HLN_ETHERNET bytes where they lie. */
EMBED_INLINE const embed_u8 *arp_tha(const ArpCtx *c)
{
    return c->h + IDEMIP_ARP_OFF_THA;
}

/** @brief Target protocol address (ar$tpa). */
EMBED_INLINE embed_u32 arp_tpa(const ArpCtx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->h + IDEMIP_ARP_OFF_TPA,
                                 .width = MMGR_ENDIAN_32);
}

/**
 * @brief True when the packet is the <Ethernet, IPv4> pairing these offsets describe.
 *
 * RFC 826 "Packet Reception" asks "?Do I have the hardware type in ar$hrd?" and "?Do I speak the
 * protocol in ar$pro?", with "[optionally check the hardware length ar$hln]" and "[optionally check
 * the protocol length ar$pln]". Both lengths are checked here, because every offset is fixed at
 * ar$hln 6 and ar$pln 4 and a packet carrying other lengths puts its addresses elsewhere.
 */
EMBED_INLINE embed_bool arp_is_ethernet_ipv4(const ArpCtx *c)
{
    return (embed_bool)(arp_hrd(c) == IDEMIP_ARP_HRD_ETHERNET && arp_pro(c) == IDEMIP_ARP_PRO_IPV4 &&
                        arp_hln(c) == IDEMIP_ARP_HLN_ETHERNET && arp_pln(c) == IDEMIP_ARP_PLN_IPV4);
}

/** @brief RFC 826 "Packet Reception": "?Is the opcode ares_op$REQUEST?" */
EMBED_INLINE embed_bool arp_is_request(const ArpCtx *c)
{
    return (embed_bool)(arp_op(c) == (embed_u16)IDEMIP_ARP_OP_REQUEST);
}

/** @brief The reply form of the packet, ar$op ares_op$REPLY. */
EMBED_INLINE embed_bool arp_is_reply(const ArpCtx *c)
{
    return (embed_bool)(arp_op(c) == (embed_u16)IDEMIP_ARP_OP_REPLY);
}

/** @brief RFC 826 "Packet Reception": "?Am I the target protocol address?" */
EMBED_INLINE embed_bool arp_is_target(const ArpCtx *c)
{
    return (embed_bool)(arp_tpa(c) == c->tpa);
}

// --- writing a packet ------------------------------------------------------

/**
 * @brief Write every field but ar$tha, which the request and the reply fill differently.
 *
 * RFC 826 "Packet Generation" fixes ar$hrd to ares_hrd$Ethernet, ar$pro to the protocol being
 * resolved, ar$hln to 6 and ar$pln to the length of an address in that protocol.
 */
EMBED_INLINE void arp_build_pkt(const ArpCtx *c)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_ARP_OFF_HRD,
               .val = (embed_u16)IDEMIP_ARP_HRD_ETHERNET, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_ARP_OFF_PRO, .val = (embed_u16)IDEMIP_ARP_PRO_IPV4,
               .width = MMGR_ENDIAN_16);
    c->w[IDEMIP_ARP_OFF_HLN] = (embed_u8)IDEMIP_ARP_HLN_ETHERNET;
    c->w[IDEMIP_ARP_OFF_PLN] = (embed_u8)IDEMIP_ARP_PLN_IPV4;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_ARP_OFF_OP, .val = c->op, .width = MMGR_ENDIAN_16);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = c->w + IDEMIP_ARP_OFF_SHA, .at = c->sha,
               .size = IDEMIP_ARP_HLN_ETHERNET);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_ARP_OFF_SPA, .val = c->spa,
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_ARP_OFF_TPA, .val = c->tpa,
               .width = MMGR_ENDIAN_32);
}

/**
 * @brief A request for the hardware address behind the target protocol address.
 *
 * RFC 826 "Packet Generation" sets "ar$op to ares_op$REQUEST, ar$sha with the 48.bit ethernet
 * address of itself, ar$spa with the protocol address of itself, and ar$tpa with the protocol
 * address of the machine that is trying to be accessed. It does not set ar$tha to anything in
 * particular, because it is this value that it is trying to determine." Zeroed here, so the bytes
 * are a function of the arguments alone.
 */
EMBED_INLINE void arp_request(const ArpCtx *c)
{
    idemip_arp_build(c->w, (embed_u16)IDEMIP_ARP_OP_REQUEST, c->sha, c->spa, c->tpa);
    mmgr_buf_zero(c->w + IDEMIP_ARP_OFF_THA, IDEMIP_ARP_HLN_ETHERNET);
}

/**
 * @brief A reply carrying the sender hardware address behind the sender protocol address.
 *
 * RFC 826 "Why is it done this way??" on ar$tha: "Its meaning in the reply form is the address of
 * the machine making the request", and the target protocol address is that machine's.
 */
EMBED_INLINE void arp_reply(const ArpCtx *c)
{
    idemip_arp_build(c->w, (embed_u16)IDEMIP_ARP_OP_REPLY, c->sha, c->spa, c->tpa);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = c->w + IDEMIP_ARP_OFF_THA, .at = c->tha,
               .size = IDEMIP_ARP_HLN_ETHERNET);
}

/**
 * @brief Turn a received request into its reply, in the bytes it arrived in.
 *
 * RFC 826 "Packet Reception", the request branch: "Swap hardware and protocol fields, putting the
 * local hardware and protocol addresses in the sender fields. Set the ar$op field to
 * ares_op$REPLY". "This format allows the packet buffer to be reused if a reply is generated; a
 * reply has the same length as a request, and several of the fields are the same."
 *
 * The swap moves ar$tpa into the sender field, and that branch is only reached once "?Am I the
 * target protocol address?" answered yes, so the local protocol address is what lands there.
 * ar$tha arrives don't care and is overwritten by the requester's ar$sha.
 */
EMBED_INLINE void arp_reply_in_place(const ArpCtx *c)
{
    // Explicit cast narrows the read to its width.
    embed_u32 spa = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->w + IDEMIP_ARP_OFF_SPA,
                                          .width = MMGR_ENDIAN_32);
    // Explicit cast narrows the read to its width.
    embed_u32 tpa = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->w + IDEMIP_ARP_OFF_TPA,
                                          .width = MMGR_ENDIAN_32);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = c->w + IDEMIP_ARP_OFF_THA, .at = c->w + IDEMIP_ARP_OFF_SHA,
               .size = IDEMIP_ARP_HLN_ETHERNET);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = c->w + IDEMIP_ARP_OFF_SHA, .at = c->sha,
               .size = IDEMIP_ARP_HLN_ETHERNET);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_ARP_OFF_SPA, .val = tpa, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_ARP_OFF_TPA, .val = spa, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_ARP_OFF_OP, .val = (embed_u16)IDEMIP_ARP_OP_REPLY,
               .width = MMGR_ENDIAN_16);
}

/* The namespaces are tables of function pointers with the caller's argument lists in their types,
   so these are what they point at. Each builds the context and hands it to the body above. */

embed_u16 idemip_arp_hrd(const embed_u8 *h)
{
    return EMBED_CALL(arp_hrd, ArpCtx, .h = h);
}

embed_u16 idemip_arp_pro(const embed_u8 *h)
{
    return EMBED_CALL(arp_pro, ArpCtx, .h = h);
}

embed_u8 idemip_arp_hln(const embed_u8 *h)
{
    return EMBED_CALL(arp_hln, ArpCtx, .h = h);
}

embed_u8 idemip_arp_pln(const embed_u8 *h)
{
    return EMBED_CALL(arp_pln, ArpCtx, .h = h);
}

embed_u16 idemip_arp_op(const embed_u8 *h)
{
    return EMBED_CALL(arp_op, ArpCtx, .h = h);
}

const embed_u8 *idemip_arp_sha(const embed_u8 *h)
{
    return EMBED_CALL(arp_sha, ArpCtx, .h = h);
}

embed_u32 idemip_arp_spa(const embed_u8 *h)
{
    return EMBED_CALL(arp_spa, ArpCtx, .h = h);
}

const embed_u8 *idemip_arp_tha(const embed_u8 *h)
{
    return EMBED_CALL(arp_tha, ArpCtx, .h = h);
}

embed_u32 idemip_arp_tpa(const embed_u8 *h)
{
    return EMBED_CALL(arp_tpa, ArpCtx, .h = h);
}

embed_bool idemip_arp_is_ethernet_ipv4(const embed_u8 *h)
{
    return EMBED_CALL(arp_is_ethernet_ipv4, ArpCtx, .h = h);
}

embed_bool idemip_arp_is_request(const embed_u8 *h)
{
    return EMBED_CALL(arp_is_request, ArpCtx, .h = h);
}

embed_bool idemip_arp_is_reply(const embed_u8 *h)
{
    return EMBED_CALL(arp_is_reply, ArpCtx, .h = h);
}

embed_bool idemip_arp_is_target(const embed_u8 *h, embed_u32 pa)
{
    return EMBED_CALL(arp_is_target, ArpCtx, .h = h, .tpa = pa);
}

// RFC 826 has the octets of each word in one order on the wire: "Therefore, special care must be taken with the opcode
// field (ar$op) described below."
void idemip_arp_build(embed_u8 *p, embed_u16 op, const embed_u8 *sha, embed_u32 spa, embed_u32 tpa)
{
    EMBED_CALL(arp_build_pkt, ArpCtx, .w = p, .op = op, .sha = sha, .spa = spa, .tpa = tpa);
}

void idemip_arp_build_request(embed_u8 *p, const embed_u8 *sha, embed_u32 spa, embed_u32 tpa)
{
    EMBED_CALL(arp_request, ArpCtx, .w = p, .sha = sha, .spa = spa, .tpa = tpa);
}

void idemip_arp_build_reply(embed_u8 *p, const embed_u8 *sha, embed_u32 spa, const embed_u8 *tha, embed_u32 tpa)
{
    EMBED_CALL(arp_reply, ArpCtx, .w = p, .sha = sha, .spa = spa, .tha = tha, .tpa = tpa);
}

void idemip_arp_reply_in_place(embed_u8 *p, const embed_u8 *local_sha)
{
    EMBED_CALL(arp_reply_in_place, ArpCtx, .w = p, .sha = local_sha);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4
