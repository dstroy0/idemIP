// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ethernet.c
 * @brief Ethernet II framing, as RFC 894 defines it for IP.
 *
 * Every entry below takes one parameter, a pointer to EthCtx. A frame access is the bytes and,
 * when it builds, what goes into them, so those are one context.
 *
 * The frame layout lives here rather than in the header. ethernet is the root of the feature tree,
 * so this is the first translation unit that uses it, and a define has no scope: in the header it
 * would be visible to every capability that grows from this one, and each of them could re-derive
 * a field instead of asking for it.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/ethernet/ethernet.h"
#include "src/ethernet/ethernet_defines.h" // the frame layout this file is the first user of

#if IDEMIP_ENABLE_ETHERNET

EMBED_BEGIN_DECLS

/** @brief One frame access. */
typedef struct
{
    const embed_u8 *h;      /**< The frame a read takes its fields out of, or the LLC header. */
    embed_u8 *w;            /**< The frame a build writes into. */
    const embed_u8 *dst;    /**< Destination address a build writes. */
    const embed_u8 *src;    /**< Source address a build writes. */
    embed_word payload_len; /**< Octets of data, before the RFC 894 pad. */
    embed_u16 type;         /**< The type code a build writes. */
} EthCtx;

/** @brief Destination Ethernet Address, IDEMIP_MAC_LEN bytes in the caller's frame. */
EMBED_INLINE const embed_u8 *eth_dst(const EthCtx *c)
{
    return c->h + IDEMIP_ETH_OFF_DST;
}

/** @brief Source Ethernet Address, IDEMIP_MAC_LEN bytes in the caller's frame. */
EMBED_INLINE const embed_u8 *eth_src(const EthCtx *c)
{
    return c->h + IDEMIP_ETH_OFF_SRC;
}

/**
 * @brief The type code, assembled from its two octets.
 *
 * A frame starts wherever the engine wrote it, so the type code is read one byte at a time and the
 * result does not depend on that address.
 */
EMBED_INLINE embed_u16 eth_type(const EthCtx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->h + IDEMIP_ETH_OFF_TYPE,
                                 .width = MMGR_ENDIAN_16);
}

/** @brief The data field: the IP header followed immediately by the IP data (RFC 894). */
EMBED_INLINE const embed_u8 *eth_payload(const EthCtx *c)
{
    return c->h + IDEMIP_ETH_OFF_PAYLOAD;
}

/** @brief True when every octet is ones, which is the RFC 894 broadcast address. */
EMBED_INLINE embed_bool eth_is_broadcast(const EthCtx *c)
{
    const embed_u8 *m = c->h;
    return (embed_bool)((m[0] & m[1] & m[2] & m[3] & m[4] & m[5]) == IDEMIP_ETH_BROADCAST_OCTET);
}

/** @brief True for the eight octets RFC 1042 puts an EtherType behind. The LLC header is read. */
EMBED_INLINE embed_bool llc_is_snap(const EthCtx *c)
{
    const embed_u8 *p = c->h;
    return (p[IDEMIP_LLC_OFF_DSAP] == (embed_u8)IDEMIP_LLC_SAP_SNAP &&
            p[IDEMIP_LLC_OFF_SSAP] == (embed_u8)IDEMIP_LLC_SAP_SNAP &&
            p[IDEMIP_LLC_OFF_CONTROL] == (embed_u8)IDEMIP_LLC_CONTROL_UI && p[IDEMIP_LLC_OFF_ORG] == 0u &&
            p[IDEMIP_LLC_OFF_ORG + 1u] == 0u && p[IDEMIP_LLC_OFF_ORG + 2u] == 0u)
               ? EMBED_TRUE
               : EMBED_FALSE;
}

/** @brief Write the header: destination, source, then type. IDEMIP_ETH_HDR_LEN bytes. */
EMBED_INLINE void eth_build_hdr(const EthCtx *c)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = c->w + IDEMIP_ETH_OFF_DST, .at = c->dst, .size = IDEMIP_MAC_LEN);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = c->w + IDEMIP_ETH_OFF_SRC, .at = c->src, .size = IDEMIP_MAC_LEN);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_ETH_OFF_TYPE, .val = c->type,
               .width = MMGR_ENDIAN_16);
}

/** @brief Data field length RFC 894 sends for the given octets: under 46 goes out as 46. */
EMBED_INLINE embed_word eth_padded_payload(const EthCtx *c)
{
    return (c->payload_len < IDEMIP_ETH_MIN_PAYLOAD) ? (embed_word)IDEMIP_ETH_MIN_PAYLOAD : c->payload_len;
}

/** @brief Frame length for that many octets of data, header and pad included. */
EMBED_INLINE embed_word eth_frame_len(const EthCtx *c)
{
    return IDEMIP_ETH_HDR_LEN + eth_padded_payload(c);
}

/**
 * @brief Zero the pad after the data and report the data length.
 *
 * RFC 894: "the data field should be padded (with octets of zero) to meet the Ethernet minimum
 * frame size." Reaches IDEMIP_ETH_FRAME_MIN bytes from the frame.
 */
EMBED_INLINE embed_word eth_pad(const EthCtx *c)
{
    embed_word padded = eth_padded_payload(c);
    mmgr_buf_zero(c->w + IDEMIP_ETH_OFF_PAYLOAD + c->payload_len, padded - c->payload_len);
    return padded;
}

/* The namespaces are tables of function pointers with the caller's argument lists in their types,
   so these are what they point at. Each builds the context and hands it to the body above. */

const embed_u8 *idemip_eth_dst(const embed_u8 *h)
{
    return EMBED_CALL(eth_dst, EthCtx, .h = h);
}

const embed_u8 *idemip_eth_src(const embed_u8 *h)
{
    return EMBED_CALL(eth_src, EthCtx, .h = h);
}

embed_u16 idemip_eth_type(const embed_u8 *h)
{
    return EMBED_CALL(eth_type, EthCtx, .h = h);
}

const embed_u8 *idemip_eth_payload(const embed_u8 *h)
{
    return EMBED_CALL(eth_payload, EthCtx, .h = h);
}

embed_bool idemip_eth_is_broadcast(const embed_u8 *mac)
{
    return EMBED_CALL(eth_is_broadcast, EthCtx, .h = mac);
}

embed_bool idemip_llc_is_snap(const embed_u8 *p)
{
    return EMBED_CALL(llc_is_snap, EthCtx, .h = p);
}

// RFC 1042: "all hosts must be able to communicate using the standard (non-trailer) method." The header of IP is right
// behind this one.
void idemip_eth_build(embed_u8 *h, const embed_u8 *dst, const embed_u8 *src, embed_u16 type)
{
    EMBED_CALL(eth_build_hdr, EthCtx, .w = h, .dst = dst, .src = src, .type = type);
}

embed_word idemip_eth_padded_payload(embed_word payload_len)
{
    return EMBED_CALL(eth_padded_payload, EthCtx, .payload_len = payload_len);
}

embed_word idemip_eth_frame_len(embed_word payload_len)
{
    return EMBED_CALL(eth_frame_len, EthCtx, .payload_len = payload_len);
}

embed_word idemip_eth_pad(embed_u8 *h, embed_word payload_len)
{
    return EMBED_CALL(eth_pad, EthCtx, .w = h, .payload_len = payload_len);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_ETHERNET
