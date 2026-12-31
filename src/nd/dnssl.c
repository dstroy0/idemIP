// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dnssl.c
 * @brief The DNS Search List of RFC 8106 sec 6.1, and its synchronization of sec 6.3.
 *
 * RFC 8106 sec 6.3: "The processing of DNSSL option(s) is the same as the processing of RDNSS option(s) as described in
 * Section 6.2." The list is packed from slot zero. Each entry point is a function of its borrow alone.
 */

#include "src/idemip_config.h"

#include "endian/endian.h"

#include "src/nd/dnssl.h"

#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_DNSSL

#include "ascii_persona_bitorum/ascii_persona_bitorum.h" // the fold of a letter

EMBED_BEGIN_DECLS

// The mark that clear leaves in the context.
#define DNSSL_READY 0x44534C31u

// One name. Its length is 0 in a slot that holds none.
typedef struct
{
    embed_stored_u64 expire_at;
    embed_u8 len;
    embed_bool infinite;
    embed_u8 name[IDEMIP_DNSSL_NAME_MAX];
    embed_u8 pad[IDEMIP_DNSSL_ENTRY_BYTES -
                 (EMBED_SIZEOF(IdemIpMs) + 1u + EMBED_SIZEOF(embed_bool) + IDEMIP_DNSSL_NAME_MAX)];
} DnsslEntry;

// The mark, and the two readings that carry the caller's 32-bit clock across its wrap.
typedef struct
{
    embed_u32 ready;
    embed_u32 tick_ms;
    embed_u32 tick_hi;
} DnsslCtx;

IDEMIP_ASSERT_REGION(IDEMIP_DNSSL_OFF_CTX, EMBED_SIZEOF(DnsslCtx), IDEMIP_DNSSL_OFF_ENTRIES, "dnssl's context");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(DnsslEntry) == IDEMIP_DNSSL_ENTRY_BYTES,
                    "a DNSSL entry must be IDEMIP_DNSSL_ENTRY_BYTES wide");
EMBED_STATIC_ASSERT(IDEMIP_DNSSL_OFF_END <= IDEMIP_DNSSL_BORROW,
                    "IDEMIP_DNSSL_BORROW is short of the map - raise IDEMIP_DNSSL_CTX_BYTES in idemip_config.h");

// The regions, at their offsets in the caller's borrow.
#define DNSSL_IO(w) IDEMIP_DNSSL_IO(w)
#define DNSSL_CTX(w) ((DnsslCtx *)(void *)((w) + IDEMIP_DNSSL_OFF_CTX))
#define DNSSL_AT(w, i)                                                                                                 \
    ((DnsslEntry *)(void *)((w) + IDEMIP_DNSSL_OFF_ENTRIES + ((embed_word)(i) * IDEMIP_DNSSL_ENTRY_BYTES)))
#define DNSSL_STATE_BYTES ((embed_word)IDEMIP_DNSSL_OFF_END - (embed_word)IDEMIP_DNSSL_OFF_CTX)
#define DNSSL_ENTRIES ((embed_u8)IDEMIP_DNSSL_NAMES)

static embed_u8 dnssl_count(embed_u8 *work)
{
    embed_u8 count = 0u;
    while (count < DNSSL_ENTRIES && DNSSL_AT(work, count)->len != 0u)
    {
        count++;
    }
    return count;
}

// The start of each call: the results of the last one go, and a borrow with no clear is refused.
static embed_bool dnssl_begin(embed_u8 *work)
{
    DnsslIo *const io = DNSSL_IO(work);
    io->status = IDEMIP_ERR;
    io->name = EMBED_NULL;
    io->name_len = 0u;
    io->names = 0u;
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    io->ignored = EMBED_FALSE;
    io->changed = EMBED_FALSE;
    if (DNSSL_CTX(work)->ready != DNSSL_READY)
    {
        return EMBED_FALSE;
    }
    io->names = dnssl_count(work);
    return EMBED_TRUE;
}

static IdemIpMs dnssl_end(const DnsslEntry *entry)
{
    return EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &entry->expire_at);
}

// Whether two names of @p len octets are the same one. RFC 4343 sec 3 has no difference between the cases of a letter.
// The length octet of a label is less than each letter, so the fold does not change one. A name can be the last octets
// that the call can read, so no read goes past it.
static embed_bool dnssl_same(const embed_u8 *name, const embed_u8 *other, embed_word len)
{
    embed_word at = 0u;
    while (at < len &&
           EMBED_CALL(ascii.lower, AsciiCfg, .byte = name[at]) == EMBED_CALL(ascii.lower, AsciiCfg, .byte = other[at]))
    {
        at++;
    }
    return (embed_bool)(at == len);
}

// The slot of a name, or the count of the list.
static embed_u8 dnssl_find(embed_u8 *work, const embed_u8 *name, embed_word len, embed_u8 count)
{
    embed_u8 at = 0u;
    while (at < count && (DNSSL_AT(work, at)->len != len || !dnssl_same(DNSSL_AT(work, at)->name, name, len)))
    {
        at++;
    }
    return at;
}

// One name out of the list. The ones behind it close up, so the order holds.
static void dnssl_delete(embed_u8 *work, embed_u8 index, embed_u8 count)
{
    for (embed_u8 i = index; i + 1u < count; i++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = DNSSL_AT(work, i), .src = DNSSL_AT(work, i + 1u),
                   .bytes = IDEMIP_DNSSL_ENTRY_BYTES);
    }
    mmgr_buf_zero(DNSSL_AT(work, count - 1u), IDEMIP_DNSSL_ENTRY_BYTES);
}

// The name that expires first. One with no end is the choice only where each one has none.
static embed_u8 dnssl_soonest(embed_u8 *work)
{
    embed_u8 best = 0u;
    for (embed_u8 i = 1u; i < DNSSL_ENTRIES; i++)
    {
        const DnsslEntry *const entry = DNSSL_AT(work, i);
        const DnsslEntry *const least = DNSSL_AT(work, best);
        if (!entry->infinite && (least->infinite || dnssl_end(entry) < dnssl_end(least)))
        {
            best = i;
        }
    }
    return best;
}

// A place for a name at @p cursor. The return is the place, which a name that goes out ahead of it moves.
//
// RFC 8106 sec 5.3.1: "the ability to store a total of at least three RDNSS addresses (or DNSSL domain names) from the
// multiple sources is RECOMMENDED."
static embed_u8 dnssl_open(embed_u8 *work, embed_u8 cursor)
{
    embed_u8 count = dnssl_count(work);
    embed_u8 at = cursor;
    if (count == DNSSL_ENTRIES)
    {
        const embed_u8 victim = dnssl_soonest(work);
        dnssl_delete(work, victim, count);
        count--;
        at = (embed_u8)(cursor - ((cursor > victim) ? 1u : 0u));
    }
    for (embed_u8 i = count; i > at; i--)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = DNSSL_AT(work, i), .src = DNSSL_AT(work, i - 1u),
                   .bytes = IDEMIP_DNSSL_ENTRY_BYTES);
    }
    return at;
}

// Steps (b) to (d) of RFC 8106 sec 6.2 for one name. The return is the place of the next new name.
//
// RFC 8106 sec 5.2: "A value of zero means that the DNSSL domain names MUST no longer be used."
// RFC 8106 sec 5.3.1: "If the DNS options are valid, the host SHOULD copy the values of the options into the DNS
// Repository and the Resolver Repository in order."
static embed_u8 dnssl_apply(embed_u8 *work, const embed_u8 *name, embed_word len, embed_u32 lifetime_s, embed_u8 cursor)
{
    const DnsslCtx *const ctx = DNSSL_CTX(work);
    const embed_u8 count = dnssl_count(work);
    embed_u8 index = dnssl_find(work, name, len, count);
    const embed_bool there = (embed_bool)(index < count);
    embed_u8 next = cursor;
    DNSSL_IO(work)->changed = (embed_bool)(DNSSL_IO(work)->changed || there == (embed_bool)(lifetime_s == 0u));
    if (lifetime_s == 0u)
    {
        if (there)
        {
            dnssl_delete(work, index, count);
        }
        return next;
    }
    if (!there)
    {
        index = dnssl_open(work, cursor);
        next = (embed_u8)(index + 1u);
        DnsslEntry *const made = DNSSL_AT(work, index);
        mmgr_buf_zero(made, EMBED_SIZEOF(*made));
        EMBED_CALL(proxim.read, ProximusCfg, .dst = made->name, .at = name, .size = len);
        // Explicit cast narrows the length, IDEMIP_DNSSL_NAME_MAX at most.
        made->len = (embed_u8)len;
    }
    DnsslEntry *const entry = DNSSL_AT(work, index);
    const IdemIpMs now = ((IdemIpMs)ctx->tick_hi << 32) | ctx->tick_ms;
    entry->infinite = (embed_bool)(lifetime_s == IDEMIP_DNSSL_LIFETIME_INFINITE);
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &entry->expire_at,
               .count = now + idemip_ms_from_s(lifetime_s));
    return next;
}

void idemip_dnssl_clear(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    mmgr_buf_zero(work + IDEMIP_DNSSL_OFF_CTX, DNSSL_STATE_BYTES);
    DNSSL_CTX(work)->ready = DNSSL_READY;
    DNSSL_IO(work)->status = IDEMIP_OK;
}

// The octets of the names, or 0 where the option has a fault. Each name is whole, and zeros follow the last one.
//
// RFC 8106 sec 5.3.1: "The value of the Length field in the DNSSL option is greater than or equal to the minimum value
// (2)."
static embed_word dnssl_names(const embed_u8 *option, embed_word bytes)
{
    embed_word at = IDEMIP_DNSSL_OPT_OFF_NAMES;
    while (at < bytes && option[at] != 0u)
    {
        const embed_word len = idemip_dnssl_name_len(option + at, bytes - at);
        if (len == 0u)
        {
            return 0u;
        }
        at += len;
    }
    // Explicit cast narrows an offset that starts at the names.
    return (embed_word)(at - IDEMIP_DNSSL_OPT_OFF_NAMES);
}

// RFC 8106 sec 1.2: "Hosts conforming to this specification MUST extract DNS information from RA messages, unless
// static DNS configuration has been specified by the user." RFC 8106 sec 5.3.1: "If the DNS options are valid, the host
// SHOULD copy the values of the options into the DNS Repository and the Resolver Repository in order."
void idemip_dnssl_option_in(embed_u8 *work)
{
    if (!work || !dnssl_begin(work))
    {
        return;
    }
    DnsslIo *const io = DNSSL_IO(work);
    const embed_u8 *const option = io->option_args.option;
    if (option == EMBED_NULL || io->option_args.len < 2u)
    {
        return;
    }
    io->status = IDEMIP_OK;
    const embed_word bytes = (embed_word)option[1] << 3;
    const embed_bool fits = (embed_bool)(option[0] == IDEMIP_DNSSL_OPT_TYPE && option[1] >= IDEMIP_DNSSL_OPT_LEN_MIN &&
                                         bytes <= io->option_args.len);
    const embed_word names = fits ? dnssl_names(option, bytes) : 0u;
    io->ignored = (embed_bool)(names == 0u);
    if (io->ignored)
    {
        return;
    }
    DnsslCtx *const ctx = DNSSL_CTX(work);
    (void)idemip_ms_extend(&ctx->tick_ms, &ctx->tick_hi, io->option_args.now_ms);
    // Explicit cast narrows the read to its width.
    const embed_u32 lifetime_s = (embed_u32)EMBED_CALL(
        magna_extremitas.rd, EndianCfg, .src = option + IDEMIP_DNSSL_OPT_OFF_LIFETIME, .width = MMGR_ENDIAN_32);
    const embed_u8 *const first = option + IDEMIP_DNSSL_OPT_OFF_NAMES;
    embed_u8 cursor = 0u;
    for (embed_word at = 0u; at < names;)
    {
        const embed_word len = idemip_dnssl_name_len(first + at, names - at);
        cursor = dnssl_apply(work, first + at, len, lifetime_s, cursor);
        at += len;
    }
    io->names = dnssl_count(work);
}

void idemip_dnssl_get(embed_u8 *work)
{
    if (!work || !dnssl_begin(work))
    {
        return;
    }
    DnsslIo *const io = DNSSL_IO(work);
    if (io->name_args.index < io->names)
    {
        io->name = DNSSL_AT(work, io->name_args.index)->name;
        io->name_len = DNSSL_AT(work, io->name_args.index)->len;
        io->status = IDEMIP_OK;
    }
}

// RFC 8106 sec 6.1: "When the current time becomes larger than Expiration-time, this entry is regarded as expired, so
// it should not be used any more."
void idemip_dnssl_tick(embed_u8 *work)
{
    if (!work || !dnssl_begin(work))
    {
        return;
    }
    DnsslIo *const io = DNSSL_IO(work);
    DnsslCtx *const ctx = DNSSL_CTX(work);
    const IdemIpMs now = idemip_ms_extend(&ctx->tick_ms, &ctx->tick_hi, io->tick_args.now_ms);
    io->status = IDEMIP_BUSY;
    for (embed_u8 i = 0u; i < io->names; i++)
    {
        const DnsslEntry *const entry = DNSSL_AT(work, i);
        if (!entry->infinite && now > dnssl_end(entry))
        {
            dnssl_delete(work, i, io->names);
            io->names--;
            io->changed = EMBED_TRUE;
            io->status = IDEMIP_OK;
            return;
        }
    }
}

void idemip_dnssl_wait(embed_u8 *work)
{
    if (!work || !dnssl_begin(work))
    {
        return;
    }
    DnsslIo *const io = DNSSL_IO(work);
    embed_u32 last = DNSSL_CTX(work)->tick_ms;
    embed_u32 high = DNSSL_CTX(work)->tick_hi;
    const IdemIpMs now = idemip_ms_extend(&last, &high, io->tick_args.now_ms);
    for (embed_u8 i = 0u; i < io->names; i++)
    {
        const DnsslEntry *const entry = DNSSL_AT(work, i);
        // A name stands at its Expiration-time, and it is expired in the millisecond after it.
        io->until_ms = entry->infinite ? io->until_ms : ms.nearer(io->until_ms, now, dnssl_end(entry) + 1u);
    }
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_DNSSL
