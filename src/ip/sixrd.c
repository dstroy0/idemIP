// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sixrd.c
 * @brief The addresses of a 6rd domain, RFC 5969 sec 4, sec 7.1.1 and sec 9.2.
 *
 * An IPv6 address is two words of 64 bits here, so a prefix of each length is a shift.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/ip/sixrd.h"

#if IDEMIP_RUNS_SIXRD

#include "src/ip/ipv6_defines.h"

EMBED_BEGIN_DECLS

// An IPv6 address, the first octet at the top of @c high.
typedef struct
{
    embed_u64 high;
    embed_u64 low;
} SixrdBits;

static SixrdBits sixrd_load(const embed_u8 *addr)
{
    return (SixrdBits){.high = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = addr, .width = MMGR_ENDIAN_64),
                       .low = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = addr + 8u, .width = MMGR_ENDIAN_64)};
}

// The first @p len bits of a word, 0 to 64.
static embed_u64 sixrd_lead(embed_u32 len)
{
    return (len == 0u) ? 0u : (~(embed_u64)0u << (64u - len));
}

// The bits of @p word from the bit @p at of an IPv6 address on. Those past its end are lost.
static SixrdBits sixrd_place(embed_u64 word, embed_u32 at)
{
    if (at < 64u)
    {
        return (SixrdBits){.high = word >> at, .low = (at != 0u) ? (word << (64u - at)) : 0u};
    }
    return (SixrdBits){.high = 0u, .low = (at < 128u) ? (word >> (at - 64u)) : 0u};
}

// The 32 bits of an address from the bit @p at on, with zeros past its end. The bit is one of the 128.
static embed_u32 sixrd_take(SixrdBits addr, embed_u32 at)
{
    if (at < 64u)
    {
        const embed_u64 word = (addr.high << at) | ((at != 0u) ? (addr.low >> (64u - at)) : 0u);
        // Explicit cast narrows the shifted word to the 32 bits that are left.
        return (embed_u32)(word >> 32);
    }
    // Explicit cast narrows the shifted word to the 32 bits that are left.
    return (embed_u32)((addr.low << (at - 64u)) >> 32);
}

// The IPv4 address in an address of the domain. The bits that the domain does not carry are the ones of @p site.
//
// RFC 5969 sec 7: "IPv4MaskLen high-order bits are stripped from the IPv4 address before constructing the corresponding
// 6rd delegated prefix."
static embed_u32 sixrd_embedded(const SixrdDomain *domain, embed_u32 site, const embed_u8 *addr)
{
    if (domain->mask_len >= 32u)
    {
        return site;
    }
    const embed_u32 carried = 0xFFFFFFFFu >> domain->mask_len;
    return (site & ~carried) | (sixrd_take(sixrd_load(addr), domain->prefix_len) >> domain->mask_len);
}

// RFC 5969 sec 7.1.1: "the sum of (32 - IPv4MaskLen) + 6rdPrefixLen MUST be less than or equal to 128."
embed_bool idemip_sixrd_valid(const SixrdDomain *domain)
{
    return (embed_bool)(domain->relay != 0u && domain->mask_len <= 32u &&
                        (32u - domain->mask_len) + domain->prefix_len <= 128u);
}

// RFC 5969 sec 4: "The 6rd delegated prefix is created by concatenating the 6rd prefix and a consecutive set of bits
// from the CE IPv4 address in order."
// RFC 5969 sec 7: "For a given 6rd domain, the BR and CE MUST be configured with the following four 6rd elements."
// RFC 5969 sec 7.1.1: "The bits in the prefix after the 6rdPrefixlen number of bits are reserved and MUST be
// initialized to zero by the sender and ignored by the receiver."
embed_u8 idemip_sixrd_delegated(const SixrdDomain *domain, embed_u32 site, embed_u8 *out)
{
    mmgr_buf_zero(out, IDEMIP_IP6_ADDR_LEN);
    if (!idemip_sixrd_valid(domain))
    {
        return 0u;
    }
    const embed_u32 len = domain->prefix_len;
    const SixrdBits prefix = sixrd_load(domain->prefix);
    // The bits that the domain carries are at the top of the word.
    const embed_u64 carried = (domain->mask_len < 32u) ? ((embed_u64)(site << domain->mask_len) << 32) : 0u;
    const SixrdBits own = sixrd_place(carried, len);
    const embed_u64 high = (prefix.high & sixrd_lead((len < 64u) ? len : 64u)) | own.high;
    const embed_u64 low = (prefix.low & sixrd_lead((len < 64u) ? 0u : (len - 64u))) | own.low;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out, .val = high, .width = MMGR_ENDIAN_64);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 8u, .val = low, .width = MMGR_ENDIAN_64);
    // Explicit cast narrows a sum that the test above holds at 128.
    return (embed_u8)(len + 32u - domain->mask_len);
}

// RFC 7084 sec 4.4.1: "the CE router MUST support 6rd in "hub and spoke" mode."
embed_u32 idemip_sixrd_endpoint(const SixrdDomain *domain, embed_u32 site, const embed_u8 *dst, embed_bool hub)
{
    if (!idemip_sixrd_valid(domain))
    {
        return 0u;
    }
    if (hub || !idemip_ip6_addr_prefix_eq(domain->prefix, dst, domain->prefix_len))
    {
        return domain->relay;
    }
    return sixrd_embedded(domain, site, dst);
}

// RFC 4213 sec 3.6: "After the decapsulation, the node MUST silently discard a packet with an invalid IPv6 source
// address."
// RFC 5969 sec 9.2: "the 6rd BR and CE MUST validate the embedded IPv4 source address of the encapsulated IPv6 packet
// with the IPv4 source address it is encapsulated by according to the configured parameters of the 6rd domain."
// RFC 5969 sec 9.2: "If the two source addresses do not match, the packet MUST be dropped and a counter incremented to
// indicate that a potential spoofing attack may be underway."
// RFC 5969 sec 9.2: "Additionally, a CE MUST allow forwarding of packets sourced by the configured BR IPv4 address."
// RFC 5969 sec 9.2: "By default, the CE router MUST drop packets received on the 6rd virtual interface (i.e., after
// decapsulation of IPv4) for IPv6 destinations not within its own 6rd delegated prefix."
// RFC 4213 sec 5: "IPv4 source address of the packet MUST be the same as configured for the tunnel end-point"
// RFC 4213 sec 5: "IPv6 packets with several, obviously invalid IPv6 source addresses received from the tunnel MUST be
// discarded"
// RFC 4213 sec 3.6: "The list of invalid source addresses SHOULD include at least"
SixrdVerdict idemip_sixrd_accepts(const SixrdDomain *domain, embed_u32 site, embed_u32 from, const embed_u8 *packet)
{
    embed_u8 own[IDEMIP_IP6_ADDR_LEN];
    const embed_u8 len = idemip_sixrd_delegated(domain, site, own);
    if (len == 0u)
    {
        return IDEMIP_SIXRD_ELSEWHERE;
    }
    const embed_u8 *const src = packet + IDEMIP_IP6_OFF_SRC;
    const IdemIpIp6Type type = idemip_ip6_addr_type(src);
    if (type == IDEMIP_IP6_TYPE_MULTICAST || type == IDEMIP_IP6_TYPE_LOOPBACK || type == IDEMIP_IP6_TYPE_V4_COMPAT ||
        type == IDEMIP_IP6_TYPE_V4_MAPPED)
    {
        return IDEMIP_SIXRD_SOURCE;
    }
    if (from != domain->relay && (!idemip_ip6_addr_prefix_eq(domain->prefix, src, domain->prefix_len) ||
                                  sixrd_embedded(domain, site, src) != from))
    {
        return IDEMIP_SIXRD_SPOOFED;
    }
    return idemip_ip6_addr_prefix_eq(own, packet + IDEMIP_IP6_OFF_DST, len) ? IDEMIP_SIXRD_OK : IDEMIP_SIXRD_ELSEWHERE;
}

// RFC 5969 sec 7.1.1: "a CE MUST support at least one BR IPv4 address and MAY support more than one." The first one
// counts here.
embed_bool idemip_sixrd_option(const embed_u8 *content, embed_u8 len, SixrdDomain *out)
{
    // The addresses of the relays have four octets each, behind the 18 octets of the block.
    if (len < IDEMIP_SIXRD_DHCP4_OPTION_MIN || ((len - IDEMIP_SIXRD_DHCP4_OPTION_MIN) & 3u) != 0u)
    {
        return EMBED_FALSE;
    }
    // Explicit cast narrows the read to its width.
    SixrdDomain got = {
        .relay = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = content + 18u, .width = MMGR_ENDIAN_32),
        .prefix_len = content[1],
        .mask_len = content[0]};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = got.prefix, .src = content + 2u, .bytes = IDEMIP_IP6_ADDR_LEN);
    if (!idemip_sixrd_valid(&got))
    {
        return EMBED_FALSE;
    }
    *out = got;
    return EMBED_TRUE;
}

EMBED_END_DECLS

#endif // IDEMIP_RUNS_SIXRD
