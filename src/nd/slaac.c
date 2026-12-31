// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file slaac.c
 * @brief RFC 4862 sec 5.3 and sec 5.5 over one interface's address list, in the caller's borrow.
 *
 * The context holds the mark clear leaves; the list holds one entry per autoconfigured address, each
 * with the prefix length it was formed at and its two lifetimes as millisecond deadlines. Every entry
 * is a function of the one pointer it is handed: the operand block, the context and the list are all
 * regions of that borrow, at compile-time offsets, and no entry reads or writes a byte outside it.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/ip/ipv6_defines.h"
#include "src/nd/slaac.h"

#if IDEMIP_ENABLE_IPV6

EMBED_BEGIN_DECLS

// The mark clear leaves in the context. A borrow that was never cleared reads something else here and
// every entry but clear refuses it.
#define SLAAC_READY 0x534C4131u

// One autoconfigured address and its lifetimes (RFC 4862 sec 5.2's "list of addresses together with
// their corresponding lifetimes"). prefix_len is what sec 5.5.3 (e) compares an advertised prefix
// against, "the two prefix lengths are the same and the first prefix-length bits of the prefixes are
// identical".
//
// A temporary address also holds what RFC 8981 sec 3.4 step 2 bounds its lifetimes by: "a creation
// time (called CREATION_TIME) that indicates the time at which the address was created", and the
// DESYNC_FACTOR "computed when the address was created". regen marks that a tick has already asked
// for its successor.
typedef struct
{
    embed_stored_u64 valid_at;
    embed_stored_u64 preferred_at;
    embed_stored_u64 created_at;
    embed_u8 addr[IDEMIP_IP6_ADDR_LEN];
    embed_u32 desync_s;
    embed_u8 prefix_len;
    IdemIpSlaacAddrState state;
    embed_bool valid_infinite;
    embed_bool preferred_infinite;
    embed_bool used;
    embed_bool temporary;
    embed_bool regen;
    embed_u8 pad[(1u << IDEMIP_SLAAC_ENTRY_SHIFT) -
                 ((3u * EMBED_SIZEOF(IdemIpMs)) + IDEMIP_IP6_ADDR_LEN + 4u + 2u + (5u * EMBED_SIZEOF(embed_bool)))];
} SlaacEntry;

// The running context: the mark clear leaves, and the two readings that carry the caller's 32-bit
// millisecond clock across its wrap onto the one every deadline sits on.
typedef struct
{
    embed_u32 ready;
    embed_u32 tick_ms;
    embed_u32 tick_hi;
} SlaacCtx;

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_SLAAC_OFF_CTX, EMBED_SIZEOF(SlaacCtx), IDEMIP_SLAAC_OFF_ENTRIES, "slaac's context");

// An index is (i << SHIFT), so each entry is exactly its width.
EMBED_STATIC_ASSERT(EMBED_SIZEOF(SlaacEntry) == (1u << IDEMIP_SLAAC_ENTRY_SHIFT),
                    "a SLAAC entry must be 1 << IDEMIP_SLAAC_ENTRY_SHIFT wide");

// The caller's borrow, split: the operand block, the context, then the list. slaac.h publishes the
// offsets; these two asserts prove the span covers them before anything runs. The first keeps the
// context inside the region ahead of the list, the second the whole map inside the borrow.
EMBED_STATIC_ASSERT(
    IDEMIP_SLAAC_OFF_CTX + EMBED_SIZEOF(SlaacCtx) <= IDEMIP_SLAAC_OFF_ENTRIES,
    "IDEMIP_SLAAC_CTX_BYTES is short of the operand block and the context - raise it in idemip_config.h");
EMBED_STATIC_ASSERT(IDEMIP_SLAAC_OFF_END <= IDEMIP_SLAAC_BORROW,
                    "IDEMIP_SLAAC_BORROW is short of the map - raise IDEMIP_SLAAC_CTX_BYTES in idemip_config.h");

// clear zeroes the list, so the state a cleared slot reads is the free one.
EMBED_STATIC_ASSERT(IDEMIP_SLAAC_ADDR_FREE == 0, "IDEMIP_SLAAC_ADDR_FREE must be zero: clear zeroes the list");

// The regions, at their offsets in the caller's borrow.
#define SLAAC_IO(w) IDEMIP_SLAAC_IO(w)
#define SLAAC_CTX(w) ((SlaacCtx *)(void *)((w) + IDEMIP_SLAAC_OFF_CTX))
#define SLAAC_AT(w, i)                                                                                                 \
    ((SlaacEntry *)(void *)((w) + IDEMIP_SLAAC_OFF_ENTRIES + ((embed_word)(i) << IDEMIP_SLAAC_ENTRY_SHIFT)))

// Octets the context and the list span, which is what clear zeroes.
#define SLAAC_STATE_BYTES ((embed_word)IDEMIP_SLAAC_OFF_END - (embed_word)IDEMIP_SLAAC_OFF_CTX)

// The count as the octet an index is compared against.
#define SLAAC_ENTRIES ((embed_u8)IDEMIP_IP6_ADDRESSES)

// A deadline is one absolute millisecond on the 64-bit clock, so every finite value RFC 4861 sec
// 4.6.2's 32-bit seconds fields can name is representable and none is held at a bound.

// RFC 4291 sec 2.5.6 gives the link-local prefix FE80::/10, which sec 5.3 forms an address on and
// sec 5.5.3 (b) refuses to autoconfigure from.
#define SLAAC_LINK_LOCAL_LEN 10u

// The whole address, in bits, which sec 5.5.3 (d) requires the prefix length and the interface
// identifier length to sum to.
#define SLAAC_ADDR_BITS 128u

// A borrow clear has not run on holds no mark, so every entry but clear refuses it.
static embed_bool slaac_ready(embed_u8 *work)
{
    return (embed_bool)(SLAAC_CTX(work)->ready == SLAAC_READY);
}

// --- addresses -------------------------------------------------------------

static embed_bool slaac_addr_eq(const embed_u8 *a, const embed_u8 *b)
{
    return (idemip_bytes_eq(a, b, IDEMIP_IP6_ADDR_LEN));
}

// sec 5.5.3 (d): "equal" over the first @p len bits. The (len >> 3) whole octets compare exactly, and
// the remaining (len & 7) bits compare under a mask of that many leading bits.
static embed_bool slaac_prefix_eq(const embed_u8 *a, const embed_u8 *b, embed_u8 len)
{
    embed_word whole = (embed_word)(len >> 3);
    embed_u8 bits = (embed_u8)(len & 7u);
    if (whole != 0u && !idemip_bytes_eq(a, b, whole))
    {
        return EMBED_FALSE;
    }
    if (bits != 0u)
    {
        embed_u8 mask = (embed_u8)(0xFFu << (8u - bits));
        // Not measured on the equal arm: the only length in the list that is not whole octets is the
        // link-local prefix's ten bits, and a prefix equal to that one over those bits is the
        // link-local prefix - which sec 5.5.3 (b) has already silently ignored before the list is
        // walked. It is written because the walk compares whatever length it is handed.
        if ((embed_u8)((a[whole] ^ b[whole]) & mask) != 0u) // GCOVR_EXCL_BR_LINE
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

// RFC 4291 sec 2.5.6: the first ten bits of a link-local address are 1111111010.
static embed_bool slaac_is_link_local(const embed_u8 *addr)
{
    return (embed_bool)(addr[0] == 0xFEu && (embed_u8)(addr[1] & 0xC0u) == 0x80u);
}

// sec 5.3 step 3 and sec 5.5.3 (d): "the right-most N bits of the address are replaced by the
// interface identifier". N arrives in octets, so the identifier lands at (16 - (N >> 3)).
static void slaac_place_iid(embed_u8 *out, const embed_u8 *iid, embed_u8 iid_bits)
{
    embed_word octets = (embed_word)(iid_bits >> 3);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out + (IDEMIP_IP6_ADDR_LEN - octets), .at = iid, .size = octets);
}

// The left-most bits are the link-local prefix that RFC 4291 sec 2.5.6 gives as FE80::/10. RFC 4862 sec 5.3: "the
// bits in the address to the right of the link-local prefix are set to all zeroes", and the
// right-most N bits are the interface identifier.
static void slaac_form_link_local(embed_u8 *out, const embed_u8 *iid, embed_u8 iid_bits)
{
    mmgr_buf_zero(out, IDEMIP_IP6_ADDR_LEN);
    out[0] = 0xFEu;
    out[1] = 0x80u;
    slaac_place_iid(out, iid, iid_bits);
}

// sec 5.5.3 (d): the link prefix over 128 - N bits, then the interface identifier over N. The sum is
// exactly 128, checked by the caller, so the prefix octets and the identifier octets meet with no gap.
static void slaac_form_global(embed_u8 *out, const embed_u8 *prefix, embed_u8 prefix_len, const embed_u8 *iid,
                              embed_u8 iid_bits)
{
    mmgr_buf_zero(out, IDEMIP_IP6_ADDR_LEN);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = prefix, .size = (embed_word)(prefix_len >> 3));
    slaac_place_iid(out, iid, iid_bits);
}

// RFC 4862 sec 5.3: "If the sum of the link-local prefix length and N is larger than 128, autoconfiguration
// fails and manual configuration is required." The identifier arrives as whole octets, so a length
// that is not a multiple of eight cannot be laid into an address held as octets. RFC 2464 sec 4 fixes
// N at 64 for Ethernet, and this stack's link layer is Ethernet II.
static embed_bool slaac_iid_ok(const embed_u8 *iid, embed_u8 iid_bits, embed_u8 prefix_len)
{
    // The identifier is whole octets and the two lengths sum to 128 at most, so the octets of the two fit in the
    // address.
    return (embed_bool)(iid != EMBED_NULL && iid_bits != 0u && (embed_u8)(iid_bits & 7u) == 0u &&
                        (embed_u32)prefix_len + (embed_u32)iid_bits <= SLAAC_ADDR_BITS);
}

// --- the clock -------------------------------------------------------------

// True once @p now has reached @p deadline. Both sit on the same 64-bit millisecond clock, so this is
// one comparison and nothing wraps under it.
static embed_bool slaac_due(IdemIpMs now, IdemIpMs deadline)
{
    return (now >= deadline) ? EMBED_TRUE : EMBED_FALSE;
}

// Milliseconds still to run on a deadline, and zero once it is due.
static IdemIpMs slaac_remaining(IdemIpMs now, IdemIpMs deadline)
{
    return slaac_due(now, deadline) ? (IdemIpMs)0 : (deadline - now);
}

// --- the list --------------------------------------------------------------

static embed_u8 slaac_find_addr(embed_u8 *work, const embed_u8 *addr)
{
    for (embed_u8 i = 0; i < SLAAC_ENTRIES; i++)
    {
        const SlaacEntry *e = SLAAC_AT(work, i);
        if (e->used && slaac_addr_eq(e->addr, addr))
        {
            return i;
        }
    }
    return (embed_u8)IDEMIP_SLAAC_NONE;
}

// An entry holds an address on the prefix: the same prefix length and the same leading bits.
static embed_bool slaac_on_prefix(const SlaacEntry *e, const embed_u8 *prefix, embed_u8 prefix_len)
{
    return (embed_bool)(e->used && e->prefix_len == prefix_len && slaac_prefix_eq(e->addr, prefix, prefix_len));
}

// RFC 4862 sec 5.5.3 (d) and (e) match "the prefix of an address configured by stateless autoconfiguration
// already in the list", which is the same prefix length and the same leading bits. That is the
// stable address of the prefix. The temporary addresses on it follow it, and RFC 8981 sec 3.4 step 1
// adjusts them separately.
static embed_u8 slaac_find_prefix(embed_u8 *work, const embed_u8 *prefix, embed_u8 prefix_len)
{
    for (embed_u8 i = 0; i < SLAAC_ENTRIES; i++)
    {
        const SlaacEntry *e = SLAAC_AT(work, i);
        if (!e->temporary && slaac_on_prefix(e, prefix, prefix_len))
        {
            return i;
        }
    }
    return (embed_u8)IDEMIP_SLAAC_NONE;
}

// RFC 8981 sec 3.5: "at most one temporary address per prefix should be in a nondeprecated state at
// any given time on a given interface". This finds that one.
static embed_bool slaac_has_preferred_temporary(embed_u8 *work, const embed_u8 *prefix, embed_u8 prefix_len)
{
    for (embed_u8 i = 0; i < SLAAC_ENTRIES; i++)
    {
        const SlaacEntry *e = SLAAC_AT(work, i);
        if (e->temporary && e->state == IDEMIP_SLAAC_ADDR_PREFERRED && slaac_on_prefix(e, prefix, prefix_len))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

static embed_u8 slaac_free_slot(embed_u8 *work)
{
    for (embed_u8 i = 0; i < SLAAC_ENTRIES; i++)
    {
        if (!SLAAC_AT(work, i)->used)
        {
            return i;
        }
    }
    return (embed_u8)IDEMIP_SLAAC_NONE;
}

static embed_u8 slaac_count(embed_u8 *work)
{
    embed_u8 n = 0u;
    for (embed_u8 i = 0; i < SLAAC_ENTRIES; i++)
    {
        if (SLAAC_AT(work, i)->used)
        {
            n++;
        }
    }
    return n;
}

// Every result member, cleared, so an entry reports what this call found and never what the last one
// did.
static void slaac_clear_results(SlaacIo *io)
{
    mmgr_buf_zero(io->addr, EMBED_SIZEOF(io->addr));
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &io->valid_at, .count = 0u);
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &io->preferred_at, .count = 0u);
    io->entry = (embed_u8)IDEMIP_SLAAC_NONE;
    io->state = IDEMIP_SLAAC_ADDR_FREE;
    io->prefix_len = 0u;
    io->addresses = 0u;
    io->valid_infinite = EMBED_FALSE;
    io->preferred_infinite = EMBED_FALSE;
    io->event.created = EMBED_FALSE;
    io->event.updated = EMBED_FALSE;
    io->event.ignored = EMBED_FALSE;
    io->event.two_hour = EMBED_FALSE;
    io->event.deprecated = EMBED_FALSE;
    io->event.invalidated = EMBED_FALSE;
    io->temporary = EMBED_FALSE;
    io->temporary_wanted = EMBED_FALSE;
    io->regenerate = EMBED_FALSE;
}

// One entry, into the result members of the operand block. The address is copied rather than pointed
// at, so an invalidated one is still readable after its slot is freed.
static void slaac_publish(embed_u8 *work, embed_u8 index)
{
    SlaacIo *io = SLAAC_IO(work);
    const SlaacEntry *e = SLAAC_AT(work, index);
    io->entry = index;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = io->addr, .at = e->addr, .size = IDEMIP_IP6_ADDR_LEN);
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &io->valid_at,
               .count = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &e->valid_at));
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &io->preferred_at,
               .count = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &e->preferred_at));
    io->state = e->state;
    io->prefix_len = e->prefix_len;
    io->valid_infinite = e->valid_infinite;
    io->preferred_infinite = e->preferred_infinite;
    io->temporary = e->temporary;
    io->addresses = slaac_count(work);
}

// --- lifetimes -------------------------------------------------------------

// sec 5.5.3 (e): "the preferred lifetime of the corresponding address is always reset to the Preferred
// Lifetime in the received Prefix Information option, regardless of whether the valid lifetime is also
// reset or ignored". A preferred lifetime of zero deprecates the address at once, sec 5.5.4 making an
// address deprecated "when its preferred lifetime expires".
static void slaac_set_preferred(SlaacEntry *e, IdemIpMs now, embed_u32 preferred_s)
{
    e->preferred_infinite = (embed_bool)(preferred_s == IDEMIP_SLAAC_LIFETIME_INFINITE);
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &e->preferred_at,
               .count = e->preferred_infinite ? (IdemIpMs)0 : (now + idemip_ms_from_s(preferred_s)));
    e->state = (preferred_s != 0u) ? IDEMIP_SLAAC_ADDR_PREFERRED : IDEMIP_SLAAC_ADDR_DEPRECATED;
}

static void slaac_set_valid(SlaacEntry *e, IdemIpMs now, embed_u32 valid_s)
{
    e->valid_infinite = (embed_bool)(valid_s == IDEMIP_SLAAC_LIFETIME_INFINITE);
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &e->valid_at,
               .count = e->valid_infinite ? (IdemIpMs)0 : (now + idemip_ms_from_s(valid_s)));
}

/*
 * sec 5.5.3 (e), the two-hour rule, over the remaining time to the valid lifetime expiration of the
 * address already in the list, which the section calls RemainingLifetime:
 *
 *   1. "If the received Valid Lifetime is greater than 2 hours or greater than RemainingLifetime, set
 *      the valid lifetime of the corresponding address to the advertised Valid Lifetime."
 *   2. "If RemainingLifetime is less than or equal to 2 hours, ignore the Prefix Information option
 *      with regards to the valid lifetime, unless the Router Advertisement from which this option was
 *      obtained has been authenticated... If the Router Advertisement was authenticated, the valid
 *      lifetime of the corresponding address should be set to the Valid Lifetime in the received
 *      option."
 *   3. "Otherwise, reset the valid lifetime of the corresponding address to 2 hours."
 *
 * An infinite received lifetime is greater than 2 hours, so it takes rule 1. An infinite
 * RemainingLifetime is neither less than the received lifetime nor at or under 2 hours, so it takes
 * rule 1 or rule 3.
 */
static void slaac_two_hour_rule(embed_u8 *work, SlaacEntry *e, IdemIpMs now, embed_u32 valid_s,
                                embed_bool authenticated)
{
    SlaacIo *io = SLAAC_IO(work);
    embed_bool received_infinite = (embed_bool)(valid_s == IDEMIP_SLAAC_LIFETIME_INFINITE);
    IdemIpMs received_ms = idemip_ms_from_s(valid_s);
    IdemIpMs remaining_ms = e->valid_infinite
                                ? (IdemIpMs)0
                                : slaac_remaining(now, EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg,
                                                                  .stored = &e->valid_at));

    if (received_infinite || received_ms > (IdemIpMs)IDEMIP_SLAAC_TWO_HOURS_MS ||
        (!e->valid_infinite && received_ms > remaining_ms))
    {
        slaac_set_valid(e, now, valid_s);
        return;
    }
    if (!e->valid_infinite && remaining_ms <= (IdemIpMs)IDEMIP_SLAAC_TWO_HOURS_MS)
    {
        if (authenticated)
        {
            slaac_set_valid(e, now, valid_s);
        }
        else
        {
            io->event.two_hour = EMBED_TRUE;
        }
        return;
    }
    e->valid_infinite = EMBED_FALSE;
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &e->valid_at,
               .count = now + (IdemIpMs)IDEMIP_SLAAC_TWO_HOURS_MS);
    io->event.two_hour = EMBED_TRUE;
}

// --- temporary addresses, RFC 8981 -------------------------------------------

// A deadline on the 64-bit clock, read out of its stored form.
static IdemIpMs slaac_at(const embed_stored_u64 *stored)
{
    return EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = stored);
}

static void slaac_set_at(embed_stored_u64 *stored, IdemIpMs count)
{
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = stored, .count = count);
}

// RFC 8981 sec 3.4 step 2: an update sets the preferred lifetime "to expire at whichever time is
// earlier: the time indicated by the received lifetime or (CREATION_TIME + TEMP_PREFERRED_LIFETIME -
// DESYNC_FACTOR). A similar approach can be used with the valid lifetime." The section bounds a
// temporary address so it never stays "valid" or "preferred" past TEMP_VALID_LIFETIME or
// (TEMP_PREFERRED_LIFETIME - DESYNC_FACTOR). An infinite lifetime is past both.
static void slaac_cap(SlaacEntry *e, IdemIpMs now)
{
    const IdemIpMs created = slaac_at(&e->created_at);
    const IdemIpMs valid_cap = created + idemip_ms_from_s(IDEMIP_SLAAC_TEMP_VALID_S);
    const IdemIpMs preferred_cap = created + idemip_ms_from_s(IDEMIP_SLAAC_TEMP_PREFERRED_S - e->desync_s);
    if (e->valid_infinite || slaac_at(&e->valid_at) > valid_cap)
    {
        e->valid_infinite = EMBED_FALSE;
        slaac_set_at(&e->valid_at, valid_cap);
    }
    if (e->preferred_infinite || slaac_at(&e->preferred_at) > preferred_cap)
    {
        e->preferred_infinite = EMBED_FALSE;
        slaac_set_at(&e->preferred_at, preferred_cap);
    }
    if (slaac_due(now, slaac_at(&e->preferred_at)))
    {
        e->state = IDEMIP_SLAAC_ADDR_DEPRECATED;
    }
}

// RFC 8981 sec 3.4 step 1: "Process the Prefix Information option as specified in [RFC4862],
// adjusting the lifetimes of existing temporary addresses". Each temporary address on the prefix takes
// the option as sec 5.5.3 (e) gives it, then the bound of step 2.
static void slaac_adjust_temporaries(embed_u8 *work, IdemIpMs now)
{
    const SlaacPrefixArgs *a = &SLAAC_IO(work)->prefix_args;
    for (embed_u8 i = 0; i < SLAAC_ENTRIES; i++)
    {
        SlaacEntry *e = SLAAC_AT(work, i);
        if (!e->temporary || !slaac_on_prefix(e, a->prefix, a->prefix_len))
        {
            continue;
        }
        slaac_two_hour_rule(work, e, now, a->valid_s, a->authenticated);
        slaac_set_preferred(e, now, a->preferred_s);
        slaac_cap(e, now);
    }
}

// RFC 8981 sec 3.4 step 4: the lower of the prefix's lifetime and the bound. The prefix's lifetime is
// what is left of its stable address's, and an infinite one leaves the bound.
static IdemIpMs slaac_lower(embed_bool infinite, IdemIpMs now, IdemIpMs deadline, IdemIpMs bound)
{
    if (infinite)
    {
        return bound;
    }
    const IdemIpMs left = slaac_remaining(now, deadline);
    return (left < bound) ? left : bound;
}

// --- the entries -----------------------------------------------------------

// The context and the list, zeroed, then the mark. A zeroed slot is IDEMIP_SLAAC_ADDR_FREE and holds
// no address. The operand block is the caller's and is left as it stands.
void idemip_slaac_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_SLAAC_OFF_CTX, .val = 0, .bytes = SLAAC_STATE_BYTES);
    SLAAC_CTX(work)->ready = SLAAC_READY;
    SLAAC_IO(work)->status = IDEMIP_OK;
}

// sec 5.3: "A node forms a link-local address whenever an interface becomes enabled", and that
// address "has an infinite preferred and valid lifetime; it is never timed out". An address already in
// the list is reported rather than added twice.
void idemip_slaac_link_local(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    SlaacIo *io = SLAAC_IO(work);
    io->status = IDEMIP_ERR;
    slaac_clear_results(io);
    if (!slaac_ready(work) ||
        !slaac_iid_ok(io->link_local_args.iid, io->link_local_args.iid_bits, SLAAC_LINK_LOCAL_LEN))
    {
        return;
    }
    slaac_form_link_local(io->addr, io->link_local_args.iid, io->link_local_args.iid_bits);
    embed_u8 index = slaac_find_addr(work, io->addr);
    if (index != (embed_u8)IDEMIP_SLAAC_NONE)
    {
        slaac_publish(work, index);
        io->status = IDEMIP_OK;
        return;
    }
    index = slaac_free_slot(work);
    if (index == (embed_u8)IDEMIP_SLAAC_NONE)
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    SlaacEntry *e = SLAAC_AT(work, index);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = e->addr, .at = io->addr, .size = IDEMIP_IP6_ADDR_LEN);
    e->prefix_len = SLAAC_LINK_LOCAL_LEN;
    e->used = EMBED_TRUE;
    slaac_set_preferred(e, 0u, IDEMIP_SLAAC_LIFETIME_INFINITE);
    slaac_set_valid(e, 0u, IDEMIP_SLAAC_LIFETIME_INFINITE);
    slaac_publish(work, index);
    io->event.created = EMBED_TRUE;
    io->status = IDEMIP_OK;
}

// sec 5.5.3, one Prefix Information option, rule by rule. Rules (a), (b), (c) and the two tests in (d)
// each "silently ignore the Prefix Information option", which is IDEMIP_OK with ignored set: the
// option was well formed and this node has nothing to do with it.
//
// RFC 7084 sec 4.2: "The IPv6 CE router MUST support Stateless Address Autoconfiguration (SLAAC) [RFC4862]."
// RFC 8981 sec 3.4: "carrying a prefix for the purposes of address autoconfiguration (i.e., the A bit is set), the host
// MUST perform the following steps"
void idemip_slaac_prefix_in(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    SlaacIo *io = SLAAC_IO(work);
    io->status = IDEMIP_ERR;
    slaac_clear_results(io);
    const SlaacPrefixArgs *a = &io->prefix_args;
    // The caller's 32-bit reading, on the one clock every deadline this sets sits on.
    const IdemIpMs now = idemip_ms_extend(&SLAAC_CTX(work)->tick_ms, &SLAAC_CTX(work)->tick_hi, a->now_ms);
    // RFC 4861 sec 4.6.2 puts Prefix Length "from 0 to 128", so anything above is not a field this
    // unit can match or form on.
    if (!slaac_ready(work) || a->prefix == EMBED_NULL || a->prefix_len > SLAAC_ADDR_BITS)
    {
        return;
    }

    // (a) "If the Autonomous flag is not set, silently ignore the Prefix Information option."
    // (b) "If the prefix is the link-local prefix, silently ignore the Prefix Information option."
    // (c) "If the preferred lifetime is greater than the valid lifetime, silently ignore the Prefix
    //     Information option."
    // RFC 9762 sec 9.2 adds the P flag: the node "SHOULD treat the Autonomous flag as if it was unset".
#if IDEMIP_ENABLE_PD_PREFERRED
    const embed_bool autonomous = (embed_bool)(a->autonomous && !a->pd_preferred);
#else
    const embed_bool autonomous = a->autonomous;
#endif
    if (!autonomous || slaac_is_link_local(a->prefix) || a->preferred_s > a->valid_s)
    {
        io->event.ignored = EMBED_TRUE;
        io->addresses = slaac_count(work);
        io->status = IDEMIP_OK;
        return;
    }

    embed_u8 index = slaac_find_prefix(work, a->prefix, a->prefix_len);
    if (index == (embed_u8)IDEMIP_SLAAC_NONE)
    {
        // (d) forms an address when the prefix is not one already in the list "and if the Valid
        // Lifetime is not 0". "If the sum of the prefix length and interface identifier length does
        // not equal 128 bits, the Prefix Information option MUST be ignored."
        if (a->valid_s == 0u || (embed_u32)a->prefix_len + (embed_u32)a->iid_bits != SLAAC_ADDR_BITS)
        {
            io->event.ignored = EMBED_TRUE;
            io->addresses = slaac_count(work);
            io->status = IDEMIP_OK;
            return;
        }
        if (!slaac_iid_ok(a->iid, a->iid_bits, a->prefix_len))
        {
            return;
        }
        slaac_form_global(io->addr, a->prefix, a->prefix_len, a->iid, a->iid_bits);
        // "If an address is formed successfully and the address is not yet in the list, the host adds
        // it to the list", so one already there is reported and not added twice.
        embed_u8 held = slaac_find_addr(work, io->addr);
        if (held != (embed_u8)IDEMIP_SLAAC_NONE)
        {
            slaac_publish(work, held);
            io->status = IDEMIP_OK;
            return;
        }
        // A full list frees a slot when a valid lifetime expires or the caller removes an address, so
        // this is a retry and not a fault.
        embed_u8 slot = slaac_free_slot(work);
        if (slot == (embed_u8)IDEMIP_SLAAC_NONE)
        {
            io->status = IDEMIP_BUSY;
            return;
        }
        SlaacEntry *e = SLAAC_AT(work, slot);
        EMBED_CALL(proxim.read, ProximusCfg, .dst = e->addr, .at = io->addr, .size = IDEMIP_IP6_ADDR_LEN);
        e->prefix_len = a->prefix_len;
        e->used = EMBED_TRUE;
        // "initializing its preferred and valid lifetime values from the Prefix Information option"
        slaac_set_preferred(e, now, a->preferred_s);
        slaac_set_valid(e, now, a->valid_s);
        slaac_publish(work, slot);
        io->event.created = EMBED_TRUE;
    }
    else
    {
        // (e) the prefix is one an address in the list was configured from.
        SlaacEntry *e = SLAAC_AT(work, index);
        slaac_two_hour_rule(work, e, now, a->valid_s, a->authenticated);
        slaac_set_preferred(e, now, a->preferred_s);
        slaac_publish(work, index);
        io->event.updated = EMBED_TRUE;
    }

    // RFC 8981 sec 3.4 steps 1 and 3. sec 3.5: "if a temporary address becomes deprecated as result of
    // processing a Prefix Information option with a zero preferred lifetime, then a new temporary
    // address MUST NOT be generated (in response to the same Prefix Information option)".
    slaac_adjust_temporaries(work, now);
    io->temporary_wanted =
        (embed_bool)(a->preferred_s != 0u && !slaac_has_preferred_temporary(work, a->prefix, a->prefix_len));
    io->status = IDEMIP_OK;
}

void idemip_slaac_find(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    SlaacIo *io = SLAAC_IO(work);
    io->status = IDEMIP_ERR;
    slaac_clear_results(io);
    if (!slaac_ready(work) || io->addr_args.addr == EMBED_NULL)
    {
        return;
    }
    embed_u8 index = slaac_find_addr(work, io->addr_args.addr);
    if (index == (embed_u8)IDEMIP_SLAAC_NONE)
    {
        return;
    }
    slaac_publish(work, index);
    io->status = IDEMIP_OK;
}

void idemip_slaac_get(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    SlaacIo *io = SLAAC_IO(work);
    io->status = IDEMIP_ERR;
    slaac_clear_results(io);
    if (!slaac_ready(work) || io->addr_args.index >= SLAAC_ENTRIES || !SLAAC_AT(work, io->addr_args.index)->used)
    {
        return;
    }
    slaac_publish(work, io->addr_args.index);
    io->status = IDEMIP_OK;
}

// sec 5.5.4: an address "becomes invalid when its valid lifetime expires", and an invalid address is
// "an address that is not assigned to any interface", so its slot is freed.
void idemip_slaac_remove(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    SlaacIo *io = SLAAC_IO(work);
    io->status = IDEMIP_ERR;
    slaac_clear_results(io);
    if (!slaac_ready(work) || io->addr_args.addr == EMBED_NULL)
    {
        return;
    }
    embed_u8 index = slaac_find_addr(work, io->addr_args.addr);
    if (index == (embed_u8)IDEMIP_SLAAC_NONE)
    {
        return;
    }
    slaac_publish(work, index);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = SLAAC_AT(work, index), .val = 0, .bytes = EMBED_SIZEOF(SlaacEntry));
    io->addresses = slaac_count(work);
    io->status = IDEMIP_OK;
}

// RFC 4862 sec 5.5.4, one event per call: "A preferred address becomes deprecated when its preferred lifetime
// expires" and "An address (and its association with an interface) becomes invalid when its valid
// lifetime expires". A slot with both due is invalidated, the valid lifetime being the outer one.
//
// Nothing due reports BUSY, since the same call on a later tick fires one.
//
// RFC 8981 sec 3.5: "a new temporary address SHOULD be regenerated slightly before its predecessor is deprecated."
void idemip_slaac_tick(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    SlaacIo *io = SLAAC_IO(work);
    io->status = IDEMIP_ERR;
    slaac_clear_results(io);
    if (!slaac_ready(work))
    {
        return;
    }
    const IdemIpMs now = idemip_ms_extend(&SLAAC_CTX(work)->tick_ms, &SLAAC_CTX(work)->tick_hi, io->tick_args.now_ms);
    for (embed_u8 i = 0; i < SLAAC_ENTRIES; i++)
    {
        SlaacEntry *e = SLAAC_AT(work, i);
        if (!e->used)
        {
            continue;
        }
        if (!e->valid_infinite &&
            slaac_due(now, EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &e->valid_at)))
        {
            slaac_publish(work, i);
            mmgr_buf_zero(e, EMBED_SIZEOF(*e));
            io->addresses = slaac_count(work);
            io->event.invalidated = EMBED_TRUE;
            io->status = IDEMIP_OK;
            return;
        }
        // RFC 8981 sec 3.5: "The host SHOULD start the process of address regeneration REGEN_ADVANCE
        // time units before a temporary address is deprecated." This comes before the deprecation
        // test, so a successor is asked for before its predecessor deprecates, as sec 3.5 says: "When a
        // temporary address becomes deprecated, a new one MUST be generated." The bound of sec 3.4
        // step 2 keeps a temporary preferred lifetime finite.
        if (e->temporary && e->state == IDEMIP_SLAAC_ADDR_PREFERRED && !e->regen &&
            slaac_due(now + idemip_ms_from_s(IDEMIP_SLAAC_REGEN_ADVANCE_S), slaac_at(&e->preferred_at)))
        {
            e->regen = EMBED_TRUE;
            slaac_publish(work, i);
            io->regenerate = EMBED_TRUE;
            io->status = IDEMIP_OK;
            return;
        }
        if (e->state == IDEMIP_SLAAC_ADDR_PREFERRED && !e->preferred_infinite &&
            slaac_due(now, EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &e->preferred_at)))
        {
            e->state = IDEMIP_SLAAC_ADDR_DEPRECATED;
            slaac_publish(work, i);
            io->event.deprecated = EMBED_TRUE;
            io->status = IDEMIP_OK;
            return;
        }
    }
    io->addresses = slaac_count(work);
    io->status = IDEMIP_BUSY;
}

// RFC 8981 sec 3.4 steps 4 to 6, on a prefix the list holds a stable address for. Step 4: "Its valid
// lifetime is the lower of the Valid Lifetime of the prefix and TEMP_VALID_LIFETIME", and "Its
// preferred lifetime is the lower of the Preferred Lifetime of the prefix and TEMP_PREFERRED_LIFETIME -
// DESYNC_FACTOR." Step 5: "A temporary address is created only if this calculated preferred lifetime is
// greater than REGEN_ADVANCE time units." Step 6: "New temporary addresses MUST be created by appending
// a randomized IID to the prefix that was received."
//
// RFC 8981 sec 3.4: "DESYNC_FACTOR MUST be computed and associated with the newly created address,"
// RFC 8981 sec 3.4: "the address lifetime values MUST be derived from the corresponding prefix as follows:"
void idemip_slaac_temporary_in(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    SlaacIo *io = SLAAC_IO(work);
    io->status = IDEMIP_ERR;
    slaac_clear_results(io);
    const SlaacPrefixArgs *a = &io->prefix_args;
    const IdemIpMs now = idemip_ms_extend(&SLAAC_CTX(work)->tick_ms, &SLAAC_CTX(work)->tick_hi, a->now_ms);
    // The prefix and the identifier sum to the whole address, as sec 5.5.3 (d) of RFC 4862 requires.
    if (!slaac_ready(work) || a->prefix == EMBED_NULL ||
        (embed_u32)a->prefix_len + (embed_u32)a->iid_bits != SLAAC_ADDR_BITS ||
        !slaac_iid_ok(a->iid, a->iid_bits, a->prefix_len))
    {
        return;
    }
    // RFC 8981 sec 3.2 assumes "an implementation can determine the prefix from which it was
    // generated". The lifetimes of the prefix are its stable address's, so a prefix with none is ERR.
    const embed_u8 index = slaac_find_prefix(work, a->prefix, a->prefix_len);
    if (index == (embed_u8)IDEMIP_SLAAC_NONE)
    {
        return;
    }
    const SlaacEntry *stable = SLAAC_AT(work, index);
    // sec 3.8: DESYNC_FACTOR is "A random value within the range 0 - MAX_DESYNC_FACTOR". The word scales
    // onto that range by a multiply and a shift.
    // Explicit cast narrows the top half of the product, which is MAX_DESYNC_S at most.
    const embed_u32 desync_s = (embed_u32)(((embed_u64)a->rand * ((embed_u64)IDEMIP_SLAAC_MAX_DESYNC_S + 1u)) >> 32u);
    const IdemIpMs valid_ms = slaac_lower(stable->valid_infinite, now, slaac_at(&stable->valid_at),
                                          idemip_ms_from_s(IDEMIP_SLAAC_TEMP_VALID_S));
    const IdemIpMs preferred_ms = slaac_lower(stable->preferred_infinite, now, slaac_at(&stable->preferred_at),
                                              idemip_ms_from_s(IDEMIP_SLAAC_TEMP_PREFERRED_S - desync_s));
    // sec 3.4 step 5: "an implementation MUST NOT create a temporary address with a zero preferred
    // lifetime." The option was not a fault, so this is OK with ignored set.
    if (preferred_ms <= idemip_ms_from_s(IDEMIP_SLAAC_REGEN_ADVANCE_S))
    {
        io->event.ignored = EMBED_TRUE;
        io->addresses = slaac_count(work);
        io->status = IDEMIP_OK;
        return;
    }
    slaac_form_global(io->addr, a->prefix, a->prefix_len, a->iid, a->iid_bits);
    // RFC 8981 sec 3.3.1 step 3 compares the identifier "against those IIDs already employed in an
    // address of the same network interface and the same network prefix". One already in the list is
    // ERR with its entry named, and the caller draws another.
    const embed_u8 held = slaac_find_addr(work, io->addr);
    if (held != (embed_u8)IDEMIP_SLAAC_NONE)
    {
        slaac_publish(work, held);
        return;
    }
    const embed_u8 slot = slaac_free_slot(work);
    if (slot == (embed_u8)IDEMIP_SLAAC_NONE)
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    SlaacEntry *e = SLAAC_AT(work, slot);
    mmgr_buf_zero(e, EMBED_SIZEOF(*e));
    EMBED_CALL(proxim.read, ProximusCfg, .dst = e->addr, .at = io->addr, .size = IDEMIP_IP6_ADDR_LEN);
    e->prefix_len = a->prefix_len;
    e->used = EMBED_TRUE;
    e->temporary = EMBED_TRUE;
    e->desync_s = desync_s;
    e->state = IDEMIP_SLAAC_ADDR_PREFERRED;
    slaac_set_at(&e->created_at, now);
    slaac_set_at(&e->valid_at, now + valid_ms);
    slaac_set_at(&e->preferred_at, now + preferred_ms);
    slaac_publish(work, slot);
    io->event.created = EMBED_TRUE;
    io->status = IDEMIP_OK;
}

// RFC 8981 sec 3.6: "when an interface connects to a new (different) link, existing temporary addresses
// for the corresponding interface MUST be removed, and new temporary addresses MUST be generated for
// use on the new link". This is the removal. The stable addresses stay.
void idemip_slaac_drop_temporaries(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    SlaacIo *io = SLAAC_IO(work);
    io->status = IDEMIP_ERR;
    slaac_clear_results(io);
    if (!slaac_ready(work))
    {
        return;
    }
    for (embed_u8 i = 0; i < SLAAC_ENTRIES; i++)
    {
        SlaacEntry *e = SLAAC_AT(work, i);
        if (e->temporary)
        {
            mmgr_buf_zero(e, EMBED_SIZEOF(*e));
        }
    }
    io->addresses = slaac_count(work);
    io->status = IDEMIP_OK;
}

// The three tests of the tick, each at its time.
void idemip_slaac_wait(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    SlaacIo *const io = SLAAC_IO(work);
    io->status = IDEMIP_ERR;
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (!slaac_ready(work))
    {
        return;
    }
    embed_u32 last = SLAAC_CTX(work)->tick_ms;
    embed_u32 high = SLAAC_CTX(work)->tick_hi;
    const IdemIpMs now = idemip_ms_extend(&last, &high, io->tick_args.now_ms);
    for (embed_u8 i = 0u; i < SLAAC_ENTRIES; i++)
    {
        const SlaacEntry *const e = SLAAC_AT(work, i);
        if (!e->used)
        {
            continue;
        }
        io->until_ms = e->valid_infinite ? io->until_ms : ms.nearer(io->until_ms, now, slaac_at(&e->valid_at));
        if (e->state != IDEMIP_SLAAC_ADDR_PREFERRED || e->preferred_infinite)
        {
            continue;
        }
        const IdemIpMs advance =
            (e->temporary && !e->regen) ? idemip_ms_from_s(IDEMIP_SLAAC_REGEN_ADVANCE_S) : (IdemIpMs)0;
        const IdemIpMs end = slaac_at(&e->preferred_at);
        io->until_ms = ms.nearer(io->until_ms, now, (end > advance) ? end - advance : (IdemIpMs)0);
    }
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6
