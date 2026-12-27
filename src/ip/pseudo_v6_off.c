// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file pseudo_v6_off.c
 * @brief The V6 half of pseudo.h in a build without IPv6: no such form.
 *
 * The build selects this instead of pseudo_v6.c, so a caller holding a version it learned at run
 * time takes the same branch and is answered false.
 *
 * The entry below takes one parameter, a pointer to Pseudo6Ctx, so it is the same shape as the
 * half it stands in for. Nothing reads the context: there is no form here to read it for.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/ip/pseudo.h"

// A build that compiles every source compiles pseudo_v6.c too, so each body compiles under its own
// value of the capability and one definition links.
#if !IDEMIP_ENABLE_IPV6

EMBED_BEGIN_DECLS

/** @brief One accumulate that has no form in this build. */
typedef struct
{
    embed_u32 *sum;      /**< The running sum, left as it was. */
    const embed_u8 *src; /**< Source address, unread. */
    const embed_u8 *dst; /**< Destination address, unread. */
    embed_u32 upper_len; /**< The Upper-Layer Packet Length, unread. */
    embed_u8 proto;      /**< The Next Header value, unread. */
} Pseudo6Ctx;

/**
 * @brief Report that this build has no IPv6 pseudo-header.
 * @param c The accumulate, unread.
 * @return EMBED_FALSE always.
 *
 * The sum is left as it was, so a caller that goes on to carry it over the header and data carries
 * a sum nothing was added to.
 */
EMBED_INLINE embed_bool pseudo6_accum(const Pseudo6Ctx *c)
{
    (void)c;
    return EMBED_FALSE;
}

/* The namespace is a table of function pointers with the caller's argument lists in their types,
   so this is what it points at. It builds the context and hands it to the body above. */

embed_bool idemip_pseudo6_accum(embed_u32 *sum, embed_u8 proto, const embed_u8 *src, const embed_u8 *dst,
                                embed_u32 upper_len)
{
    return EMBED_CALL(pseudo6_accum, Pseudo6Ctx, .sum = sum, .proto = proto, .src = src, .dst = dst,
                      .upper_len = upper_len);
}

EMBED_END_DECLS

#endif // !IDEMIP_ENABLE_IPV6
