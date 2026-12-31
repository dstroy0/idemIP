// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file nat64.c
 * @brief The PREF64 option of RFC 8781, the discovery of RFC 7050 and the address format of RFC 6052.
 *
 * The list holds one entry for each prefix, packed from slot zero in the order in which they came. Each
 * entry point is a function of its borrow alone.
 */

#include "src/idemip_config.h"

#include "endian/endian.h"
#include "src/ip/ip6_addr.h"
#include "src/ip/ipv6_defines.h"
#include "src/nd/nat64.h"

#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_NAT64

EMBED_BEGIN_DECLS

// The mark that clear leaves in the context.
#define NAT64_READY 0x4E363431u

// One prefix.
typedef struct
{
    embed_stored_u64 expire_at;
    embed_u8 prefix[IDEMIP_IP6_ADDR_LEN]; ///< with zeros past its length
    embed_u8 len;                         ///< 0 in a slot that holds no prefix
    embed_bool from_dns;
    embed_bool ask; ///< a tick still has to report the query that comes before the deadline
    embed_u8 pad[(1u << IDEMIP_NAT64_ENTRY_SHIFT) -
                 (EMBED_SIZEOF(IdemIpMs) + IDEMIP_IP6_ADDR_LEN + 1u + (2u * EMBED_SIZEOF(embed_bool)))];
} Nat64Entry;

// The mark, and the two readings that carry the caller's 32-bit clock across its wrap.
typedef struct
{
    embed_u32 ready;
    embed_u32 tick_ms;
    embed_u32 tick_hi;
} Nat64Ctx;

IDEMIP_ASSERT_REGION(IDEMIP_NAT64_OFF_CTX, EMBED_SIZEOF(Nat64Ctx), IDEMIP_NAT64_OFF_ENTRIES, "nat64's context");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(Nat64Entry) == (1u << IDEMIP_NAT64_ENTRY_SHIFT),
                    "a NAT64 entry must be 1 << IDEMIP_NAT64_ENTRY_SHIFT wide");
EMBED_STATIC_ASSERT(IDEMIP_NAT64_OFF_END <= IDEMIP_NAT64_BORROW,
                    "IDEMIP_NAT64_BORROW is short of the map - raise IDEMIP_NAT64_CTX_BYTES in idemip_config.h");

// The regions, at their offsets in the caller's borrow.
#define NAT64_IO(w) IDEMIP_NAT64_IO(w)
#define NAT64_CTX(w) ((Nat64Ctx *)(void *)((w) + IDEMIP_NAT64_OFF_CTX))
#define NAT64_AT(w, i)                                                                                                 \
    ((Nat64Entry *)(void *)((w) + IDEMIP_NAT64_OFF_ENTRIES + ((embed_word)(i) << IDEMIP_NAT64_ENTRY_SHIFT)))
#define NAT64_STATE_BYTES ((embed_word)IDEMIP_NAT64_OFF_END - (embed_word)IDEMIP_NAT64_OFF_CTX)
#define NAT64_ENTRIES ((embed_u8)IDEMIP_NAT64_PREFIXES)

// RFC 6052 sec 2.2: a prefix has "one of the following lengths: 32, 40, 48, 56, 64, or 96", here in the order of the
// RFC 8781 sec 4 Prefix Length Code.
#define NAT64_LENGTHS 6u
#define NAT64_LEN_LONGEST 96u
static const embed_u8 nat64_len[NAT64_LENGTHS] = {96u, 64u, 56u, 48u, 40u, 32u};

// RFC 6052 sec 2.1, the Well-Known Prefix 64:ff9b::/96.
static const embed_u8 nat64_well_known[IDEMIP_NAT64_PREFIX_BYTES] = {0x00u, 0x64u, 0xFFu, 0x9Bu};

// The blocks of the RFC 5735 sec 4 summary table, which has the private addresses of RFC 1918, and the shared address
// space of RFC 6890 Table 3. The block 240.0.0.0/4 has the limited broadcast address in it.
typedef struct
{
    embed_u32 net;
    embed_u32 netmask;
} Nat64Block;

#define NAT64_BLOCKS 15u
static const Nat64Block nat64_not_global[NAT64_BLOCKS] = {
    {0x00000000u, 0xFF000000u}, // 0.0.0.0/8
    {0x0A000000u, 0xFF000000u}, // 10.0.0.0/8
    {0x64400000u, 0xFFC00000u}, // 100.64.0.0/10
    {0x7F000000u, 0xFF000000u}, // 127.0.0.0/8
    {0xA9FE0000u, 0xFFFF0000u}, // 169.254.0.0/16
    {0xAC100000u, 0xFFF00000u}, // 172.16.0.0/12
    {0xC0000000u, 0xFFFFFF00u}, // 192.0.0.0/24
    {0xC0000200u, 0xFFFFFF00u}, // 192.0.2.0/24
    {0xC0586300u, 0xFFFFFF00u}, // 192.88.99.0/24
    {0xC0A80000u, 0xFFFF0000u}, // 192.168.0.0/16
    {0xC6120000u, 0xFFFE0000u}, // 198.18.0.0/15
    {0xC6336400u, 0xFFFFFF00u}, // 198.51.100.0/24
    {0xCB007100u, 0xFFFFFF00u}, // 203.0.113.0/24
    {0xE0000000u, 0xF0000000u}, // 224.0.0.0/4
    {0xF0000000u, 0xF0000000u}  // 240.0.0.0/4
};

static embed_bool nat64_ready(embed_u8 *work)
{
    return (embed_bool)(NAT64_CTX(work)->ready == NAT64_READY);
}

static IdemIpMs nat64_now(embed_u8 *work, embed_u32 now_ms)
{
    return idemip_ms_extend(&NAT64_CTX(work)->tick_ms, &NAT64_CTX(work)->tick_hi, now_ms);
}

// --- the address format ----------------------------------------------------

// Where octet @p at of the IPv4 address goes behind a prefix of @p len bits. RFC 6052 sec 2.2: "the 4 octets of the
// address may be separated by the reserved octet "u"", which the count steps over.
static embed_u32 nat64_octet(embed_u8 len, embed_u32 at)
{
    const embed_u32 straight = ((embed_u32)len >> 3u) + at;
    return straight + ((len != NAT64_LEN_LONGEST && straight >= IDEMIP_NAT64_OFF_U) ? 1u : 0u);
}

static embed_u32 nat64_ip4_of(const embed_u8 *addr, embed_u8 len)
{
    embed_u32 ip4 = 0u;
    for (embed_u32 at = 0u; at < 4u; at++)
    {
        ip4 = (ip4 << 8u) | addr[nat64_octet(len, at)];
    }
    return ip4;
}

// RFC 6052 sec 3.1: "The Well-Known Prefix MUST NOT be used to represent non-global IPv4 addresses, such as those
// defined in [RFC1918] or listed in Section 3 of [RFC5735]."
static embed_bool nat64_pair_ok(const embed_u8 *prefix, embed_u8 len, embed_u32 ip4)
{
    if (len != NAT64_LEN_LONGEST || !idemip_bytes_eq(prefix, nat64_well_known, IDEMIP_NAT64_PREFIX_BYTES))
    {
        return EMBED_TRUE;
    }
    for (embed_u32 at = 0u; at < NAT64_BLOCKS; at++)
    {
        if ((ip4 & nat64_not_global[at].netmask) == nat64_not_global[at].net)
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

// The prefix of @p len bits that an address starts with, with zeros behind it. False for one that cannot make a unicast
// address: all zeros, or the FF00::/8 of RFC 4291 sec 2.7. RFC 6052 sec 2.2 has the octet "u" zero for a /96 also.
//
// RFC 6052 sec 2.2: "When using a /96 Network-Specific Prefix, the administrators MUST ensure that the bits 64 to 71
// are set to zero."
static embed_bool nat64_prefix_take(embed_u8 *prefix, const embed_u8 *from, embed_u8 len)
{
    const embed_word whole = (embed_word)len >> 3u;
    mmgr_buf_zero(prefix, IDEMIP_IP6_ADDR_LEN);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = prefix, .at = from, .size = whole);
    return (embed_bool)(prefix[0] != 0xFFu && prefix[IDEMIP_NAT64_OFF_U] == 0u &&
                        !idemip_bytes_zero(prefix, IDEMIP_IP6_ADDR_LEN));
}

// The length of the prefix in front of a well-known IPv4 address, or 0. RFC 7050 sec 3: "The node MUST check on octet
// boundaries to ensure a 32-bit well-known IPv4 address value is present only once in an IPv6 address." The first loop
// counts it at the places of RFC 6052 sec 2.2, and the second counts it at each other octet.
//
// RFC 7050 sec 3: "the node SHALL determine the used address format by searching the received IPv6 addresses for the
// WKN's well-known IPv4 addresses."
// RFC 7050 sec 3: "The node SHALL assume the well-known IPv4 addresses might be found at the locations specified by
// [RFC6052],"
static embed_u8 nat64_wka_len(const embed_u8 *addr, embed_u32 wka)
{
    embed_u8 found = 0u;
    embed_u32 seen = 0u;
    for (embed_u32 at = 0u; at < NAT64_LENGTHS; at++)
    {
        if (nat64_ip4_of(addr, nat64_len[at]) == wka)
        {
            found = nat64_len[at];
            seen++;
        }
    }
    for (embed_u32 at = 0u; at + 4u <= IDEMIP_IP6_ADDR_LEN; at++)
    {
        // Explicit cast narrows the read to its width.
        const embed_bool counted = (embed_bool)(at == 4u || at == 9u || at == 12u);
        seen += (!counted && (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = addr + at,
                                                   .width = MMGR_ENDIAN_32) == wka)
                    ? 1u
                    : 0u;
    }
    return (seen == 1u && addr[IDEMIP_NAT64_OFF_U] == 0u) ? found : 0u;
}

// --- the list --------------------------------------------------------------

static embed_u8 nat64_count(embed_u8 *work)
{
    embed_u8 count = 0u;
    while (count < NAT64_ENTRIES && NAT64_AT(work, count)->len != 0u)
    {
        count++;
    }
    return count;
}

static IdemIpMs nat64_expire_at(const Nat64Entry *entry)
{
    return EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &entry->expire_at);
}

static embed_u8 nat64_find(embed_u8 *work, const embed_u8 *prefix, embed_u8 len)
{
    const embed_u8 count = nat64_count(work);
    for (embed_u8 at = 0u; at < count; at++)
    {
        const Nat64Entry *const entry = NAT64_AT(work, at);
        if (entry->len == len && idemip_bytes_eq(entry->prefix, prefix, IDEMIP_IP6_ADDR_LEN))
        {
            return at;
        }
    }
    return (embed_u8)IDEMIP_NAT64_NONE;
}

// One entry out of the list. The ones behind it move up, so the order stays.
static void nat64_delete_at(embed_u8 *work, embed_u8 index)
{
    const embed_u8 count = nat64_count(work);
    for (embed_u8 at = index; (embed_u8)(at + 1u) < count; at++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = NAT64_AT(work, at), .src = NAT64_AT(work, at + 1u),
                   .bytes = EMBED_SIZEOF(Nat64Entry));
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = NAT64_AT(work, count - 1u), .val = 0, .bytes = EMBED_SIZEOF(Nat64Entry));
}

static embed_u8 nat64_soonest(embed_u8 *work)
{
    embed_u8 best = 0u;
    for (embed_u8 at = 1u; at < NAT64_ENTRIES; at++)
    {
        if (nat64_expire_at(NAT64_AT(work, at)) < nat64_expire_at(NAT64_AT(work, best)))
        {
            best = at;
        }
    }
    return best;
}

static void nat64_clear_results(Nat64Io *io)
{
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &io->expire_at, .count = 0u);
    io->ip4 = 0u;
    mmgr_buf_zero(io->addr, EMBED_SIZEOF(io->addr));
    mmgr_buf_zero(io->prefix, EMBED_SIZEOF(io->prefix));
    io->len = 0u;
    io->entry = (embed_u8)IDEMIP_NAT64_NONE;
    io->prefixes = 0u;
    io->ignored = EMBED_FALSE;
    io->changed = EMBED_FALSE;
    io->expired = EMBED_FALSE;
    io->refresh = EMBED_FALSE;
    io->from_dns = EMBED_FALSE;
}

static void nat64_publish(embed_u8 *work, embed_u8 index)
{
    Nat64Io *const io = NAT64_IO(work);
    const Nat64Entry *const entry = NAT64_AT(work, index);
    io->entry = index;
    io->len = entry->len;
    io->from_dns = entry->from_dns;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = io->prefix, .at = entry->prefix, .size = IDEMIP_IP6_ADDR_LEN);
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &io->expire_at,
               .count = nat64_expire_at(entry));
}

// The start of each call: the results cleared and the status at ERR. False when the borrow had no clear.
static embed_bool nat64_begin(embed_u8 *work)
{
    Nat64Io *const io = NAT64_IO(work);
    io->status = IDEMIP_ERR;
    nat64_clear_results(io);
    if (!nat64_ready(work))
    {
        return EMBED_FALSE;
    }
    io->prefixes = nat64_count(work);
    return EMBED_TRUE;
}

// One prefix with its lifetime into the list. RFC 8781 sec 4.1: "A lifetime of 0 indicates that the prefix SHOULD NOT
// be used anymore." A record with a TTL of 0 is for its own query alone (RFC 1035 sec 3.2.1), so the list drops that
// also.
//
// RFC 7050 sec 3: "The node SHALL cache the replies it receives during the Pref64::/n discovery procedure, and it
// SHOULD repeat the discovery process ten seconds before the TTL"
// RFC 8781 sec 5.1: "hosts SHOULD select one source of information only."
static void nat64_apply(embed_u8 *work, const embed_u8 *prefix, embed_u8 len, embed_u32 lifetime_s, embed_bool from_dns,
                        IdemIpMs now)
{
    Nat64Io *const io = NAT64_IO(work);
    embed_u8 index = nat64_find(work, prefix, len);
    if (lifetime_s == 0u)
    {
        if (index != (embed_u8)IDEMIP_NAT64_NONE && NAT64_AT(work, index)->from_dns == from_dns)
        {
            nat64_delete_at(work, index);
            io->changed = EMBED_TRUE;
        }
        io->prefixes = nat64_count(work);
        return;
    }
    // A router gives a prefix, so the list lets go of those that came from records.
    if (!from_dns && NAT64_AT(work, 0u)->from_dns)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = NAT64_AT(work, 0u), .val = 0,
                   .bytes = (embed_word)NAT64_ENTRIES << IDEMIP_NAT64_ENTRY_SHIFT);
        index = (embed_u8)IDEMIP_NAT64_NONE;
    }
    if (index == (embed_u8)IDEMIP_NAT64_NONE)
    {
        if (nat64_count(work) == NAT64_ENTRIES)
        {
            nat64_delete_at(work, nat64_soonest(work));
        }
        index = nat64_count(work);
        io->changed = EMBED_TRUE;
    }
    Nat64Entry *const entry = NAT64_AT(work, index);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = entry->prefix, .at = prefix, .size = IDEMIP_IP6_ADDR_LEN);
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &entry->expire_at,
               .count = now + idemip_ms_from_s(lifetime_s));
    entry->len = len;
    entry->from_dns = from_dns;
    // A TTL that is not past the ten seconds has its query when it ends, which bounds the rate of the queries.
    entry->ask = (embed_bool)(from_dns && lifetime_s > IDEMIP_NAT64_REFRESH_S);
    nat64_publish(work, index);
    io->prefixes = nat64_count(work);
}

// Each entry whose time does not end at @p end out of the list. The records of one answer end together.
static void nat64_keep_alone(embed_u8 *work, IdemIpMs end)
{
    Nat64Io *const io = NAT64_IO(work);
    for (embed_u8 at = nat64_count(work); at > 0u; at--)
    {
        if (nat64_expire_at(NAT64_AT(work, at - 1u)) != end)
        {
            // Explicit cast narrows the index, which is below the count.
            nat64_delete_at(work, (embed_u8)(at - 1u));
            io->changed = EMBED_TRUE;
        }
    }
    io->prefixes = nat64_count(work);
}

// --- the entry points --------------------------------------------------------

void idemip_nat64_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_NAT64_OFF_CTX, .val = 0, .bytes = NAT64_STATE_BYTES);
    NAT64_CTX(work)->ready = NAT64_READY;
    NAT64_IO(work)->status = IDEMIP_OK;
}

// RFC 8781 sec 4: "The receiver MUST ignore the PREF64 option if the Length field value is not 2", and also "if the
// Prefix Length Code field is not set to one of those values", which are 0 to 5.
void idemip_nat64_option_in(embed_u8 *work)
{
    if (!work || !nat64_begin(work))
    {
        return;
    }
    Nat64Io *const io = NAT64_IO(work);
    const embed_u8 *const opt = io->option_args.option;
    if (opt == EMBED_NULL || io->option_args.len < IDEMIP_NAT64_OPT_OFF_LIFETIME)
    {
        return;
    }
    io->status = IDEMIP_OK;
    io->ignored = EMBED_TRUE;
    if (opt[IDEMIP_NAT64_OPT_OFF_TYPE] != IDEMIP_NAT64_OPT_TYPE ||
        opt[IDEMIP_NAT64_OPT_OFF_LEN] != IDEMIP_NAT64_OPT_LEN || io->option_args.len < IDEMIP_NAT64_OPT_BYTES)
    {
        return;
    }
    // Explicit cast narrows the read to its width.
    const embed_u32 scaled = (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                   .src = opt + IDEMIP_NAT64_OPT_OFF_LIFETIME, .width = MMGR_ENDIAN_16);
    const embed_u32 code = scaled & IDEMIP_NAT64_OPT_PLC_MASK;
    embed_u8 prefix[IDEMIP_IP6_ADDR_LEN];
    if (code >= NAT64_LENGTHS || !nat64_prefix_take(prefix, opt + IDEMIP_NAT64_OPT_OFF_PREFIX, nat64_len[code]))
    {
        return;
    }
    io->ignored = EMBED_FALSE;
    // sec 4.1: "The receiver MUST multiply the Scaled Lifetime value by 8". The field is 3 bits up, so the octets with
    // the code cleared are that product.
    nat64_apply(work, prefix, nat64_len[code], scaled - code, EMBED_FALSE, nat64_now(work, io->option_args.now_ms));
}

// RFC 7050 sec 3: "A node MUST look through all of the received AAAA resource records", so the caller has one call for
// each. When the first well-known IPv4 address is not there exactly once, "the node SHALL repeat the search with the
// other well-known IPv4 address."
//
// RFC 2181 sec 5.4 has the records of a new answer take the place of the old ones, and none of the two sets is a merge.
// RFC 8781 sec 5.1: "The RECOMMENDED order is"
void idemip_nat64_aaaa_in(embed_u8 *work)
{
    if (!work || !nat64_begin(work))
    {
        return;
    }
    Nat64Io *const io = NAT64_IO(work);
    const embed_u8 *const addr = io->aaaa_args.addr;
    if (addr == EMBED_NULL)
    {
        return;
    }
    io->status = IDEMIP_OK;
    io->ignored = EMBED_TRUE;
    embed_u8 len = nat64_wka_len(addr, IDEMIP_NAT64_WKA_FIRST);
    len = (len != 0u) ? len : nat64_wka_len(addr, IDEMIP_NAT64_WKA_SECOND);
    const embed_bool router = (embed_bool)(io->prefixes != 0u && !NAT64_AT(work, 0u)->from_dns);
    embed_u8 prefix[IDEMIP_IP6_ADDR_LEN];
    if (router)
    {
        return;
    }
    const IdemIpMs now = nat64_now(work, io->aaaa_args.now_ms);
    if (len != 0u && nat64_prefix_take(prefix, addr, len))
    {
        io->ignored = EMBED_FALSE;
        nat64_apply(work, prefix, len, io->aaaa_args.ttl_s, EMBED_TRUE, now);
    }
    if (io->aaaa_args.last)
    {
        nat64_keep_alone(work, now + idemip_ms_from_s(io->aaaa_args.ttl_s));
    }
}

void idemip_nat64_get(embed_u8 *work)
{
    if (!work || !nat64_begin(work))
    {
        return;
    }
    Nat64Io *const io = NAT64_IO(work);
    if (io->map_args.index < io->prefixes)
    {
        nat64_publish(work, io->map_args.index);
        io->status = IDEMIP_OK;
    }
}

// RFC 6052 sec 2.3: "Concatenate the prefix, the 32 bits of the IPv4 address, and the suffix", with the octet "u" at
// zero.
//
// RFC 7050 sec 3: "a node SHALL use that Pref64::/n for both local synthesis and for detecting synthesis done by the
// DNS64 server on the network."
// RFC 6052 sec 2.2: "These bits MUST be set to zero."
// RFC 6052 sec 2.2: "These bits are reserved for future extensions and SHOULD be set to zero."
// RFC 6052 sec 3.3: "IPv4-translatable and IPv4-converted IPv6 addresses MUST be constructed as specified in Section
// 2.2."
void idemip_nat64_synth(embed_u8 *work)
{
    if (!work || !nat64_begin(work))
    {
        return;
    }
    Nat64Io *const io = NAT64_IO(work);
    const embed_u32 ip4 = io->map_args.ip4;
    if (io->map_args.index >= io->prefixes)
    {
        return;
    }
    nat64_publish(work, io->map_args.index);
    if (!nat64_pair_ok(io->prefix, io->len, ip4))
    {
        return;
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = io->addr, .at = io->prefix, .size = IDEMIP_IP6_ADDR_LEN);
    for (embed_u32 at = 0u; at < 4u; at++)
    {
        // Explicit cast narrows to one octet, the most significant first.
        io->addr[nat64_octet(io->len, at)] = (embed_u8)(ip4 >> (24u - (at << 3u)));
    }
    io->status = IDEMIP_OK;
}

// RFC 7050 sec 3 has a node use each prefix "when determining whether other received IPv6 addresses are synthetic". The
// longest prefix that the address has is the one, as in a route. RFC 6052 sec 2.2 has the receiver ignore the suffix.
//
// RFC 7050 sec 3: "a node SHOULD use all of them when determining whether other received IPv6 addresses are synthetic."
// RFC 6052 sec 2.2: "SHOULD ignore the bits' value and proceed as if the bits' value were zero."
// RFC 8781 sec 5: "SHOULD follow the recommendations given in Section 3 of [RFC7050], limited to the NAT64 prefixes
// that have a nonzero lifetime."
// RFC 8781 sec 5.1: "SHOULD follow the recommendations given in Section 3 of [RFC7050], limited to the NAT64 prefixes
// that have a nonzero lifetime."
void idemip_nat64_extract(embed_u8 *work)
{
    if (!work || !nat64_begin(work))
    {
        return;
    }
    Nat64Io *const io = NAT64_IO(work);
    const embed_u8 *const addr = io->map_args.addr;
    if (addr == EMBED_NULL || addr[IDEMIP_NAT64_OFF_U] != 0u)
    {
        return;
    }
    embed_u8 best = (embed_u8)IDEMIP_NAT64_NONE;
    embed_u8 best_len = 0u;
    for (embed_u8 at = 0u; at < io->prefixes; at++)
    {
        const Nat64Entry *const entry = NAT64_AT(work, at);
        if (entry->len > best_len && idemip_ip6_addr_prefix_eq(addr, entry->prefix, entry->len))
        {
            best = at;
            best_len = entry->len;
        }
    }
    if (best == (embed_u8)IDEMIP_NAT64_NONE)
    {
        return;
    }
    nat64_publish(work, best);
    io->ip4 = nat64_ip4_of(addr, best_len);
    io->status = nat64_pair_ok(io->prefix, best_len, io->ip4) ? IDEMIP_OK : IDEMIP_ERR;
}

// RFC 7050 sec 3: "The node SHALL cache the replies it receives during the Pref64::/n discovery procedure, and it
// SHOULD repeat the discovery process ten seconds before the TTL"
void idemip_nat64_tick(embed_u8 *work)
{
    if (!work || !nat64_begin(work))
    {
        return;
    }
    Nat64Io *const io = NAT64_IO(work);
    const IdemIpMs now = nat64_now(work, io->tick_args.now_ms);
    for (embed_u8 at = 0u; at < io->prefixes; at++)
    {
        Nat64Entry *const entry = NAT64_AT(work, at);
        const IdemIpMs expire_at = nat64_expire_at(entry);
        const embed_bool expired = (embed_bool)(now >= expire_at);
        if (expired || (entry->ask && now + idemip_ms_from_s(IDEMIP_NAT64_REFRESH_S) >= expire_at))
        {
            nat64_publish(work, at);
            entry->ask = EMBED_FALSE;
            io->refresh = io->from_dns;
            io->expired = expired;
            if (expired)
            {
                nat64_delete_at(work, at);
                io->entry = (embed_u8)IDEMIP_NAT64_NONE;
                io->prefixes = nat64_count(work);
            }
            io->status = IDEMIP_OK;
            return;
        }
    }
    io->status = IDEMIP_BUSY;
}

void idemip_nat64_wait(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Nat64Io *const io = NAT64_IO(work);
    io->status = IDEMIP_ERR;
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (NAT64_CTX(work)->ready != NAT64_READY)
    {
        return;
    }
    embed_u32 last = NAT64_CTX(work)->tick_ms;
    embed_u32 high = NAT64_CTX(work)->tick_hi;
    const IdemIpMs now = idemip_ms_extend(&last, &high, io->tick_args.now_ms);
    const embed_u8 count = nat64_count(work);
    for (embed_u8 at = 0u; at < count; at++)
    {
        const Nat64Entry *const entry = NAT64_AT(work, at);
        const IdemIpMs advance = entry->ask ? idemip_ms_from_s(IDEMIP_NAT64_REFRESH_S) : (IdemIpMs)0;
        // An entry asks only where its lifetime is past that time, so the difference has no wrap.
        io->until_ms = ms.nearer(io->until_ms, now, nat64_expire_at(entry) - advance);
    }
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_NAT64
