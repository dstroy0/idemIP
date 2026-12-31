// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip6_reass.c
 * @brief The RFC 8200 sec 4.5 reassembly tables, in the caller's borrow.
 *
 * Three tables: one datagram entry per packet being reassembled, one fragment entry per held
 * fragment, and the RFC 815 hole list that says which octets are still missing. Every entry is a
 * function of the one pointer it is handed: the operand block, the context and the tables are all
 * regions of that borrow, at compile-time offsets, and no entry reads or writes a byte outside it.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/common_defines.h"
#include "src/ip/ecn.h"
#include "src/ip/ip6_reass.h"

#if IDEMIP_ENABLE_IPV6

#include "src/ip/ipv6_defines.h"

EMBED_BEGIN_DECLS

// What a datagram entry is doing. Only HOLDING takes fragments. The other two take none, and reclaim gives their
// descriptors back. RFC 8200 sec 4.5 has the further fragments of a completed packet "processed independently", so
// RECLAIM matches no key. RFC 5722 sec 4 discards the fragments of an overlapped packet that are "not yet received",
// so ABANDONED keeps its key until the deadline.
#define IP6_REASS_HOLDING 0u   ///< fragments are held and the hole list is not empty
#define IP6_REASS_RECLAIM 1u   ///< the packet is whole or timed out, and its descriptors wait
#define IP6_REASS_ABANDONED 2u ///< sec 4.5's fifth error condition, or a packet with no room at the caller

// What a scan of a datagram's held fragments found the arriving one to be.
#define IP6_REASS_SCAN_CLEAR 0u   ///< it reaches no held fragment
#define IP6_REASS_SCAN_DUP 1u     ///< same Fragment Offset and same length as one already held
#define IP6_REASS_SCAN_OVERLAP 2u ///< it reaches into one, which sec 4.5 abandons the packet for

// RFC 815 sec 3: "hole.last equals infinity. (Infinity is presumably implemented by a very large
// integer ... of the implementor's choice.)" The Fragmentable Part reaches at most the Payload
// Length RFC 8200 sec 3 carries, so the last octet a hole can name is inside sixteen bits.
#define IP6_REASS_INFINITY 0xFFFFu

// One packet being reassembled. RFC 8200 sec 4.5 keys it on "the same IPv6 Source Address, IPv6
// Destination Address, and Fragment Identification", and holds it for 60 seconds from the first
// arriving fragment. next_hdr and total_len come from the offset-zero fragment, which sec 4.5 makes
// the reassembled packet's.
typedef struct
{
    embed_u32 ident;
    embed_u32 deadline_ms;
    embed_u8 src[IDEMIP_IP6_ADDR_LEN];
    embed_u8 dst[IDEMIP_IP6_ADDR_LEN];
    embed_u16 total_len;
    embed_u16 frag_end; ///< where the M flag zero fragment put the end of the Fragmentable Part
    embed_u16 hdr_len;  ///< octets of the first fragment in front of its Fragment header
    embed_u8 frag_head;
    embed_u8 hole_head;
    embed_u8 frag_count;
    embed_u8 next_hdr;
    embed_bool first_seen; ///< the Fragment Offset zero fragment has arrived
    embed_bool last_seen;  ///< the M flag zero fragment has arrived, so frag_end stands
    embed_bool used;
    embed_u8 state;       ///< IP6_REASS_HOLDING, RECLAIM or ABANDONED
    embed_u8 ecn_bits;    ///< the ECN codepoints of the held fragments, one bit each
    embed_bool timed_out; ///< sec 4.5 owes a Time Exceeded, and reclaim has not reported the first fragment
    embed_u8 pad[8];
} Ip6ReassDatagram;

// One held fragment. The octets stay in the buffer the engine wrote them to, pinned by desc.
// The pointer has the room of the widest one, so the entry has one width on each target.
typedef struct
{
    union {
        const embed_u8 *data; ///< the fragment data, in the pinned receive buffer
        embed_u8 data_room[8];
    };
    embed_u16 desc;
    embed_u16 offset; ///< Fragment Offset, in octets (RFC 8200 sec 4.5)
    embed_u16 len;    ///< octets of fragment data following the Fragment header
    embed_u8 next;
    embed_bool used;
} Ip6ReassFrag;

// One hole descriptor, at RFC 815 sec 3's own eight octets: "To store hole.first and hole.last will
// presumably require two octets each. An additional two octets will be required to thread together
// the entries on the hole descriptor list."
typedef struct
{
    embed_u16 first;
    embed_u16 last;
    embed_u8 next;
    embed_bool used;
    embed_u8 pad[2];
} Ip6ReassHole;

// The running context. ready is the mark clear leaves, so a borrow no one cleared is refused.
typedef struct
{
    embed_u32 now_ms;
    embed_u8 datagrams;
    embed_u8 frags;
    embed_u8 holes;
    embed_u32 ready;
} Ip6ReassCtx;

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_IP6_REASS_OFF_CTX, EMBED_SIZEOF(Ip6ReassCtx), IDEMIP_IP6_REASS_OFF_END,
                     "ip6_reass's context");

// An index is (i << SHIFT), so each entry is exactly its width.
EMBED_STATIC_ASSERT(EMBED_SIZEOF(Ip6ReassDatagram) == (1u << IDEMIP_IP6_REASS_DATAGRAM_ENTRY_SHIFT),
                    "a datagram entry must be 1 << IDEMIP_IP6_REASS_DATAGRAM_ENTRY_SHIFT wide");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(Ip6ReassFrag) == (1u << IDEMIP_IP6_REASS_FRAG_ENTRY_SHIFT),
                    "a fragment entry must be 1 << IDEMIP_IP6_REASS_FRAG_ENTRY_SHIFT wide");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(Ip6ReassHole) == (1u << IDEMIP_IP6_REASS_HOLE_ENTRY_SHIFT),
                    "a hole entry must be 1 << IDEMIP_IP6_REASS_HOLE_ENTRY_SHIFT wide (RFC 815 sec 3)");
// The caller's borrow, split: the operand block, the context, then the three tables. ip6_reass.h
// publishes the offsets; these two asserts prove the span covers them before anything runs. The first
// keeps the context inside the region ahead of the datagram table, the second the whole map inside
// the borrow.
EMBED_STATIC_ASSERT(IDEMIP_IP6_REASS_OFF_CTX + EMBED_SIZEOF(Ip6ReassCtx) <= IDEMIP_IP6_REASS_OFF_DATAGRAMS,
                    "IDEMIP_IP6_REASS_CTX_BYTES is short of the operand block and the context - raise it in "
                    "idemip_config.h");
EMBED_STATIC_ASSERT(IDEMIP_IP6_REASS_OFF_END <= IDEMIP_IP6_REASS_BORROW,
                    "IDEMIP_IP6_REASS_BORROW is short of the map - raise IDEMIP_IP6_REASS_CTX_BYTES in "
                    "idemip_config.h");

// Every table index counts the entries the borrow holds, so IDEMIP_IP6_REASS_NONE names none of them.
EMBED_STATIC_ASSERT(IDEMIP_IP6_REASS_DATAGRAMS < IDEMIP_IP6_REASS_NONE &&
                        IDEMIP_IP6_REASS_FRAGS < IDEMIP_IP6_REASS_NONE &&
                        IDEMIP_IP6_REASS_HOLES < IDEMIP_IP6_REASS_NONE,
                    "a table is wider than the index a result member carries");

// A datagram opens with one hole and each fragment splits at most one hole in two, so the list holds
// at most one descriptor per datagram plus one per fragment. The carve below writes the first
// replacement where the hole was, so that count is the peak and not a step below it.
EMBED_STATIC_ASSERT(IDEMIP_IP6_REASS_HOLES >= IDEMIP_IP6_REASS_DATAGRAMS + IDEMIP_IP6_REASS_FRAGS,
                    "the hole table must hold one descriptor per datagram plus one per fragment (RFC 815 sec 3)");

// The regions, at their offsets in the caller's borrow.
#define IP6_REASS_IO(w) IDEMIP_IP6_REASS_IO(w)
#define IP6_REASS_CTX(w) ((Ip6ReassCtx *)(void *)((w) + IDEMIP_IP6_REASS_OFF_CTX))

// The mark that clear leaves. A borrow of other octets does not have it.
#define IP6_REASS_READY 0x52534D36u
#define IP6_REASS_DATAGRAM_AT(w, i)                                                                                    \
    ((Ip6ReassDatagram *)(void *)((w) + IDEMIP_IP6_REASS_OFF_DATAGRAMS +                                               \
                                  ((embed_word)(i) << IDEMIP_IP6_REASS_DATAGRAM_ENTRY_SHIFT)))
#define IP6_REASS_FRAG_AT(w, i)                                                                                        \
    ((Ip6ReassFrag *)(void *)((w) + IDEMIP_IP6_REASS_OFF_FRAGS +                                                       \
                              ((embed_word)(i) << IDEMIP_IP6_REASS_FRAG_ENTRY_SHIFT)))
#define IP6_REASS_HOLE_AT(w, i)                                                                                        \
    ((Ip6ReassHole *)(void *)((w) + IDEMIP_IP6_REASS_OFF_HOLES +                                                       \
                              ((embed_word)(i) << IDEMIP_IP6_REASS_HOLE_ENTRY_SHIFT)))

// Octets the context and the three tables span, which is what clear zeroes.
#define IP6_REASS_STATE_BYTES (IDEMIP_IP6_REASS_OFF_END - IDEMIP_IP6_REASS_OFF_CTX)

// Octets from a fragment packet's IPv6 header to its fragment data, less the unfragmentable part:
// the fixed header of RFC 8200 sec 3 and the Fragment header of sec 4.5.
#define IP6_REASS_FIXED (IDEMIP_IPV6_HDR_LEN + IDEMIP_IP6_FRAG_HDR_LEN)

// --- the tables ------------------------------------------------------------

// The first free entry of a table, or IDEMIP_IP6_REASS_NONE. The context's count answers a full table
// without a walk, and otherwise the walk is bounded by the compile-time count.
static embed_u8 ip6_reass_take_datagram(embed_u8 *work)
{
    if (IP6_REASS_CTX(work)->datagrams >= IDEMIP_IP6_REASS_DATAGRAMS)
    {
        return IDEMIP_IP6_REASS_NONE;
    }
    // The empty search is written out because a caller must be able to read a table with nothing left
    // in it, and it is not measured: ip6_reass_input answers BUSY at the count before it asks, and the
    // count and the table are the same thing.
    for (embed_u8 i = 0u; i < IDEMIP_IP6_REASS_DATAGRAMS; i++) // GCOVR_EXCL_BR_LINE
    {
        if (!IP6_REASS_DATAGRAM_AT(work, i)->used)
        {
            EMBED_CALL(memor.set, MemoriaCfg, .dst = IP6_REASS_DATAGRAM_AT(work, i), .val = 0,
                       .bytes = EMBED_SIZEOF(Ip6ReassDatagram));
            IP6_REASS_DATAGRAM_AT(work, i)->used = EMBED_TRUE;
            IP6_REASS_DATAGRAM_AT(work, i)->frag_head = IDEMIP_IP6_REASS_NONE;
            IP6_REASS_DATAGRAM_AT(work, i)->hole_head = IDEMIP_IP6_REASS_NONE;
            IP6_REASS_CTX(work)->datagrams++;
            return i;
        }
    }
    return IDEMIP_IP6_REASS_NONE; // GCOVR_EXCL_LINE
}

static embed_u8 ip6_reass_take_frag(embed_u8 *work)
{
    if (IP6_REASS_CTX(work)->frags >= IDEMIP_IP6_REASS_FRAGS)
    {
        return IDEMIP_IP6_REASS_NONE;
    }
    // Not measured, for the reason written at the datagram search above.
    for (embed_u8 i = 0u; i < IDEMIP_IP6_REASS_FRAGS; i++) // GCOVR_EXCL_BR_LINE
    {
        if (!IP6_REASS_FRAG_AT(work, i)->used)
        {
            EMBED_CALL(memor.set, MemoriaCfg, .dst = IP6_REASS_FRAG_AT(work, i), .val = 0,
                       .bytes = EMBED_SIZEOF(Ip6ReassFrag));
            IP6_REASS_FRAG_AT(work, i)->used = EMBED_TRUE;
            IP6_REASS_FRAG_AT(work, i)->next = IDEMIP_IP6_REASS_NONE;
            IP6_REASS_CTX(work)->frags++;
            return i;
        }
    }
    return IDEMIP_IP6_REASS_NONE; // GCOVR_EXCL_LINE
}

static embed_u8 ip6_reass_take_hole(embed_u8 *work)
{
    // Not measured, for the reason idemip_config.h states beside IDEMIP_IP6_REASS_HOLES: RFC 815 opens
    // a packet with one hole and steps four through six leave at most one more per fragment, so D
    // packets holding N fragments reach at most D + N descriptors, and the table is sized at or above
    // that. Both bounds are enforced ahead of every call. The count is written because a table that
    // can be full must be read as though it is.
    if (IP6_REASS_CTX(work)->holes >= IDEMIP_IP6_REASS_HOLES) // GCOVR_EXCL_BR_LINE
    {
        return IDEMIP_IP6_REASS_NONE; // GCOVR_EXCL_LINE
    }
    for (embed_u8 i = 0u; i < IDEMIP_IP6_REASS_HOLES; i++) // GCOVR_EXCL_BR_LINE
    {
        if (!IP6_REASS_HOLE_AT(work, i)->used)
        {
            EMBED_CALL(memor.set, MemoriaCfg, .dst = IP6_REASS_HOLE_AT(work, i), .val = 0,
                       .bytes = EMBED_SIZEOF(Ip6ReassHole));
            IP6_REASS_HOLE_AT(work, i)->used = EMBED_TRUE;
            IP6_REASS_HOLE_AT(work, i)->next = IDEMIP_IP6_REASS_NONE;
            IP6_REASS_CTX(work)->holes++;
            return i;
        }
    }
    return IDEMIP_IP6_REASS_NONE; // GCOVR_EXCL_LINE
}

// The hole entries of a packet go back to their table. A packet that is done has none, because its fragment entries go
// to other packets, and the table has one hole for each fragment and one for each packet.
static void ip6_reass_free_holes(embed_u8 *work, Ip6ReassDatagram *dg)
{
    embed_u8 i = dg->hole_head;
    while (i != IDEMIP_IP6_REASS_NONE)
    {
        const embed_u8 next = IP6_REASS_HOLE_AT(work, i)->next;
        IP6_REASS_HOLE_AT(work, i)->used = EMBED_FALSE;
        IP6_REASS_CTX(work)->holes--;
        i = next;
    }
    dg->hole_head = IDEMIP_IP6_REASS_NONE;
}

// RFC 8200 sec 4.5: "reassembly of that packet must be abandoned". The entry keeps its key, and reclaim gives its
// descriptors back.
//
// RFC 8200 sec B: "the entire datagram (and any constituent fragments) must be silently discarded."
static void ip6_reass_abandon(embed_u8 *work, embed_u8 d, IdemIpIp6ReassError err)
{
    Ip6ReassIo *const io = IP6_REASS_IO(work);
    Ip6ReassDatagram *const dg = IP6_REASS_DATAGRAM_AT(work, d);
    ip6_reass_free_holes(work, dg);
    dg->state = IP6_REASS_ABANDONED;
    io->err = err;
    io->datagram = d;
    io->frag_count = dg->frag_count;
}

// The datagram entry goes free. Reclaim has given its fragment entries back by then, or it never had one.
static void ip6_reass_put_datagram(embed_u8 *work, embed_u8 d)
{
    Ip6ReassDatagram *dg = IP6_REASS_DATAGRAM_AT(work, d);
    ip6_reass_free_holes(work, dg);
    mmgr_buf_zero(dg, EMBED_SIZEOF(*dg));
    IP6_REASS_CTX(work)->datagrams--;
}

// RFC 8200 sec 4.5: "An original packet is reassembled only from fragment packets that have the same
// Source Address, Destination Address, and Fragment Identification." An abandoned entry still matches
// its key, because RFC 5722 sec 4 discards "any constituent fragments, including those not yet
// received", so a later fragment of a poisoned datagram must not open a fresh reassembly.
static embed_u8 ip6_reass_match(embed_u8 *work, const embed_u8 *src, const embed_u8 *dst, embed_u32 ident)
{
    for (embed_u8 i = 0u; i < IDEMIP_IP6_REASS_DATAGRAMS; i++)
    {
        const Ip6ReassDatagram *dg = IP6_REASS_DATAGRAM_AT(work, i);
        if (dg->used && (dg->state == IP6_REASS_HOLDING || dg->state == IP6_REASS_ABANDONED) && dg->ident == ident &&
            idemip_bytes_eq(dg->src, src, IDEMIP_IP6_ADDR_LEN) && idemip_bytes_eq(dg->dst, dst, IDEMIP_IP6_ADDR_LEN))
        {
            return i;
        }
    }
    return IDEMIP_IP6_REASS_NONE;
}

// What the arriving fragment [first, end) is against the ones already held, and where it belongs in
// the list. RFC 8200 sec 4.5 abandons the packet when fragments "overlap with any other fragments
// being reassembled for the same packet", and permits the one exception: "an implementation may
// choose to detect this case and drop exact duplicate fragments while keeping the other fragments".
// A network that duplicates a packet delivers the same fragment twice, so taking that exception is
// what keeps reassembly working under ordinary duplication.
static embed_u8 ip6_reass_scan(embed_u8 *work, embed_u8 d, embed_u16 offset, embed_u16 frag_len, embed_u8 *prev_out)
{
    const Ip6ReassDatagram *dg = IP6_REASS_DATAGRAM_AT(work, d);
    embed_u32 first = offset;
    embed_u32 end = (embed_u32)offset + (embed_u32)frag_len;
    embed_u8 prev = IDEMIP_IP6_REASS_NONE;
    embed_u8 cur = dg->frag_head;
    while (cur != IDEMIP_IP6_REASS_NONE)
    {
        const Ip6ReassFrag *fr = IP6_REASS_FRAG_AT(work, cur);
        if (fr->offset == offset && fr->len == frag_len)
        {
            return IP6_REASS_SCAN_DUP;
        }
        if (first < (embed_u32)fr->offset + (embed_u32)fr->len && (embed_u32)fr->offset < end)
        {
            return IP6_REASS_SCAN_OVERLAP;
        }
        if (fr->offset < offset)
        {
            prev = cur; // the list rises with Fragment Offset, so the new entry goes behind this one
        }
        cur = fr->next;
    }
    *prev_out = prev;
    return IP6_REASS_SCAN_CLEAR;
}

// RFC 815 sec 3 steps one through seven, over one datagram's hole list. A hole the fragment reaches
// is deleted, and step five puts back the part in front of the fragment and step six the part behind
// it, the second only if "fragment.more fragments is true". The fragment is [first, end), so RFC
// 815's fragment.last is end - 1 and its two tests read as end <= hole.first and end <= hole.last.
// Returns false when the second replacement has no free descriptor.
static embed_bool ip6_reass_carve(embed_u8 *work, embed_u8 d, embed_u32 first, embed_u32 end, embed_bool more)
{
    Ip6ReassDatagram *dg = IP6_REASS_DATAGRAM_AT(work, d);
    embed_u8 prev = IDEMIP_IP6_REASS_NONE;
    embed_u8 cur = dg->hole_head;
    while (cur != IDEMIP_IP6_REASS_NONE)
    {
        Ip6ReassHole *h = IP6_REASS_HOLE_AT(work, cur);
        embed_u8 next = h->next;
        embed_u32 hole_first = h->first;
        embed_u32 hole_last = h->last;
        if (first > hole_last || end <= hole_first)
        {
            prev = cur; // steps two and three: no reach, so the hole stands
            cur = next;
            continue;
        }
        embed_bool head = (first > hole_first) ? EMBED_TRUE : EMBED_FALSE;       // step five
        embed_bool tail = (end <= hole_last && more) ? EMBED_TRUE : EMBED_FALSE; // step six
        if (head)
        {
            h->first = (embed_u16)hole_first;
            h->last = (embed_u16)(first - 1u);
        }
        else if (tail)
        {
            h->first = (embed_u16)end;
            h->last = (embed_u16)hole_last;
        }
        if (head && tail)
        {
            embed_u8 h2 = ip6_reass_take_hole(work);
            // Not measured, for the reason written at ip6_reass_take_hole: the table is sized for one
            // hole per packet and one more per fragment, and both bounds are enforced before this
            // walk is entered. The arm is here because a walk that hands the list back must not hand
            // back one it has torn.
            if (h2 == IDEMIP_IP6_REASS_NONE) // GCOVR_EXCL_BR_LINE
            {
                return EMBED_FALSE; // GCOVR_EXCL_LINE
            }
            IP6_REASS_HOLE_AT(work, h2)->first = (embed_u16)end;
            IP6_REASS_HOLE_AT(work, h2)->last = (embed_u16)hole_last;
            IP6_REASS_HOLE_AT(work, h2)->next = next;
            IP6_REASS_HOLE_AT(work, cur)->next = h2;
            prev = h2;
        }
        else if (head || tail)
        {
            prev = cur;
        }
        else
        {
            // step four with nothing to put back: the fragment covers the hole whole
            if (prev == IDEMIP_IP6_REASS_NONE)
            {
                dg->hole_head = next;
            }
            else
            {
                IP6_REASS_HOLE_AT(work, prev)->next = next;
            }
            h->used = EMBED_FALSE;
            IP6_REASS_CTX(work)->holes--;
        }
        cur = next;
    }
    return EMBED_TRUE;
}

// RFC 815 sec 3 step six's reason for testing more fragments: "that hole descriptor which reaches
// from the last octet of the buffer to infinity can be discarded". The last fragment fixes the end
// of the Fragmentable Part at end, so no hole survives at or past it and none crosses it.
static void ip6_reass_trim(embed_u8 *work, embed_u8 d, embed_u32 end)
{
    Ip6ReassDatagram *dg = IP6_REASS_DATAGRAM_AT(work, d);
    embed_u8 prev = IDEMIP_IP6_REASS_NONE;
    embed_u8 cur = dg->hole_head;
    while (cur != IDEMIP_IP6_REASS_NONE)
    {
        Ip6ReassHole *h = IP6_REASS_HOLE_AT(work, cur);
        embed_u8 next = h->next;
        // A hole left past the reassembled length is the trailing one, and there is only ever the one:
        // every other hole lies between fragments that arrived, so it ends before the last of them.
        // That makes it the head of what is left by the time the trim walks, and the unlink from
        // further down the list is not measured. Neither is the clip below it: a hole that straddles
        // the end was reached by the last fragment's own carve, which cut it back to the piece in
        // front of the fragment - the last fragment sets no tail. Both are written because the trim
        // reads a list it did not build.
        if ((embed_u32)h->first >= end)
        {
            if (prev == IDEMIP_IP6_REASS_NONE) // GCOVR_EXCL_BR_LINE
            {
                dg->hole_head = next;
            }
            else
            {
                IP6_REASS_HOLE_AT(work, prev)->next = next; // GCOVR_EXCL_LINE
            }
            h->used = EMBED_FALSE;
            IP6_REASS_CTX(work)->holes--;
        }
        else
        {
            if ((embed_u32)h->last >= end) // GCOVR_EXCL_BR_LINE
            {
                h->last = (embed_u16)(end - 1u); // GCOVR_EXCL_LINE
            }
            prev = cur;
        }
        cur = next;
    }
}

// RFC 8200 sec 4.5 builds the whole from the Per-Fragment headers of the first fragment and the data of each one at its
// offset. "The Next Header field of the last header of the Per-Fragment headers is obtained from the Next Header field
// of the first fragment's Fragment header." The Payload Length is by the formula "PL.orig = PL.first - FL.first - 8 +
// (8 * FO.last) + FL.last": hdr_len has the first three terms and the fixed header, and frag_end has the last two. RFC
// 3168 sec 5.3: a router can set CE on any fragment, so the ECN codepoint comes from all of them.
static void ip6_reass_write(embed_u8 *work, const Ip6ReassDatagram *dg)
{
    embed_u8 *const whole = IP6_REASS_IO(work)->input_args.whole;
    const embed_u8 *const first = IP6_REASS_FRAG_AT(work, dg->frag_head)->data - IDEMIP_IP6_FRAG_HDR_LEN - dg->hdr_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = whole, .src = first, .bytes = dg->hdr_len);
    for (embed_u8 at = dg->frag_head; at != IDEMIP_IP6_REASS_NONE; at = IP6_REASS_FRAG_AT(work, at)->next)
    {
        const Ip6ReassFrag *const held = IP6_REASS_FRAG_AT(work, at);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = whole + dg->hdr_len + held->offset, .src = held->data,
                   .bytes = held->len);
    }
    embed_word field = IDEMIP_IP6_OFF_NEXT_HDR;
    embed_word header = IDEMIP_IPV6_HDR_LEN;
    while (header < dg->hdr_len)
    {
        field = header + IDEMIP_IP6_EXT_OFF_NEXT_HDR;
        header += idemip_ip6_ext_len(whole + header);
    }
    whole[field] = dg->next_hdr;
    idemip_ip6_set_payload_len(whole, dg->total_len);
    // RFC 8200 sec 3 has the Traffic Class across the first two octets, so its two low bits are bits 5 and 4 of the
    // second one.
    const embed_u8 ecn = idemip_ecn_whole(dg->ecn_bits, idemip_ip6_traffic_class(first));
    whole[1] = (embed_u8)((whole[1] & (embed_u8) ~(embed_u8)(IDEMIP_ECN_MASK << 4u)) | (embed_u8)(ecn << 4u));
}

// Whether any fragment already held reaches past @p end. RFC 8200 sec 4.5 computes the reassembled
// Payload Length from "the length and offset of the last fragment", so the M flag zero fragment fixes
// where the Fragmentable Part ends and nothing of the same packet can lie beyond it.
static embed_bool ip6_reass_past_end(embed_u8 *work, embed_u8 d, embed_u32 end)
{
    embed_u8 cur = IP6_REASS_DATAGRAM_AT(work, d)->frag_head;
    while (cur != IDEMIP_IP6_REASS_NONE)
    {
        const Ip6ReassFrag *fr = IP6_REASS_FRAG_AT(work, cur);
        if ((embed_u32)fr->offset + (embed_u32)fr->len > end)
        {
            return EMBED_TRUE;
        }
        cur = fr->next;
    }
    return EMBED_FALSE;
}

// --- the arriving fragment -------------------------------------------------

// The sec 4.5 fields of one fragment packet, read once where the engine left it.
typedef struct
{
    embed_u32 ident;
    embed_u32 end;      ///< one past the last octet of this fragment in the Fragmentable Part
    embed_u16 offset;   ///< Fragment Offset, in octets
    embed_u16 frag_len; ///< FL, the fragment data following the Fragment header
    embed_u16 hdr_len;  ///< octets from the IPv6 header to that data
    embed_u8 next_hdr;  ///< Next Header of the Fragment header
    embed_bool more;    ///< the M flag
} Ip6ReassFields;

// Reads the RFC 8200 sec 4.5 Fragment header and derives the fragment length "as derived from the
// fragment packet's Payload Length field". False when the packet cannot carry the header the caller
// named, or names more octets than the buffer holds, or seats its fragment data past sixteen bits.
static embed_bool ip6_reass_fields(const embed_u8 *pkt, embed_word len, embed_word fh, Ip6ReassFields *f)
{
    // The offsets that this unit holds are 16 bits wide, and the offset and the length of a caller are not.
    if (fh < IDEMIP_IPV6_HDR_LEN || fh + IDEMIP_IP6_FRAG_HDR_LEN > len ||
        fh + IDEMIP_IP6_FRAG_HDR_LEN > IP6_REASS_INFINITY)
    {
        return EMBED_FALSE;
    }
    embed_word pl = (embed_word)idemip_ip6_payload_len(pkt);
    if (pl + IDEMIP_IPV6_HDR_LEN > len)
    {
        return EMBED_FALSE;
    }
    // Explicit cast narrows an offset that the test above holds at the header or more.
    embed_word unfrag = (embed_word)(fh - IDEMIP_IPV6_HDR_LEN); // the per-fragment headers between the two
    if (pl < unfrag + IDEMIP_IP6_FRAG_HDR_LEN)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *hdr = pkt + fh;
    f->frag_len = (embed_u16)(pl - unfrag - IDEMIP_IP6_FRAG_HDR_LEN);
    f->hdr_len = (embed_u16)(fh + IDEMIP_IP6_FRAG_HDR_LEN);
    f->offset = idemip_ip6_frag_offset_bytes(hdr);
    f->more = idemip_ip6_frag_more(hdr);
    f->ident = idemip_ip6_frag_ident(hdr);
    f->next_hdr = hdr[IDEMIP_IP6_FRAG_OFF_NEXT_HDR];
    f->end = (embed_u32)f->offset + (embed_u32)f->frag_len;
    return EMBED_TRUE;
}

// The whole of RFC 8200 sec 4.5 input: the three error conditions a fragment carries on its own, the
// match, the overlap rule, the RFC 815 hole list, and the completed packet's Payload Length.
//
// RFC 8504 sec 5.1: "if one or more of its constituent fragments is determined to be an overlapping fragment, the
// entire datagram (and any constituent fragments) MUST be silently discarded."
// RFC 8504 sec 5.7.1: "The rules in [RFC8200] and [RFC5722] MUST be followed for packet fragmentation and reassembly."
//
// RFC 7112 sec 5: "SHOULD discard the packet and SHOULD send an ICMPv6 error message to the source address of the
// offending packet"
//
// RFC 6946 sec 4: "MUST process that packet in isolation from any other packets/fragments, even if such
// packets/fragments contain the same set {IPv6 Source Address, IPv6 Destination Address, Fragment Identification}." RFC
// 6946 sec 4: "such fragments MUST NOT be discarded upon receipt of the 'colliding' IPv6 atomic fragment, since IPv6
// atomic fragments MUST NOT interfere with 'normal' fragmented traffic."
static void ip6_reass_file(embed_u8 *work)
{
    Ip6ReassIo *io = IP6_REASS_IO(work);
    const embed_u8 *pkt = io->input_args.pkt;
    embed_word len = io->input_args.len;
    Ip6ReassFields f;

    if (!ip6_reass_fields(pkt, len, io->input_args.frag_hdr, &f))
    {
        return; // the caller named a Fragment header this packet does not carry
    }

    // sec 4.5: "If the length of a fragment ... is not a multiple of 8 octets and the M flag of that
    // fragment is 1, then that fragment must be discarded and an ICMP Parameter Problem, Code 0,
    // message should be sent ... pointing to the Payload Length field".
    if (f.more && (f.frag_len & 7u) != 0u)
    {
        io->err = IDEMIP_IP6_REASS_ERR_PAYLOAD_LEN;
        return;
    }

    // sec 4.5: "If the length and offset of a fragment are such that the Payload Length of the packet
    // reassembled from that fragment would exceed 65,535 octets, then that fragment must be
    // discarded", pointing at the Fragment Offset field. The per-fragment headers only add to it.
    if (f.end > IDEMIP_IP6_PAYLOAD_MAX)
    {
        io->err = IDEMIP_IP6_REASS_ERR_FRAG_OFFSET;
        return;
    }

    // RFC 8200 sec 4.5: "If the first fragment does not include all headers through an Upper-Layer header,
    // then that fragment should be discarded and an ICMP Parameter Problem, Code 3, message should be
    // sent ... with the Pointer field set to zero." The chain walk of sec 4 answers both halves: it
    // stops short when a header runs past the packet, and it ends on the upper-layer header. RFC 7112
    // sec 5 gives the same rule: "A host that receives a First Fragment that does not satisfy the
    // above-stated requirement SHOULD discard the packet".
    if (f.offset == 0u)
    {
        embed_word bound = (embed_word)idemip_ip6_payload_len(pkt) + IDEMIP_IPV6_HDR_LEN;
        IdemIpIp6Chain chain = idemip_ip6_walk(pkt, bound);
        if (!chain.ok || (chain.next_hdr != IDEMIP_IP6_NH_NONE && chain.offset >= bound))
        {
            io->err = IDEMIP_IP6_REASS_ERR_HEADER_CHAIN;
            return;
        }
    }

    const embed_u8 *src = idemip_ip6_src(pkt);
    const embed_u8 *dst = idemip_ip6_dst(pkt);
    // RFC 8200 sec 4.5: "If the fragment is a whole datagram (that is, both the Fragment Offset field and the M
    // flag are zero), then it does not need any further reassembly and should be processed as a fully
    // reassembled packet ... Any other fragments that match this packet (i.e., the same IPv6 Source
    // Address, IPv6 Destination Address, and Fragment Identification) should be processed
    // independently." It joins nothing already held, so one of these cannot reach into a reassembly it
    // shares a key with. RFC 6946 sec 4 requires both halves. A host "MUST process that packet in
    // isolation from any other packets/fragments", and fragments held under its key "MUST NOT be
    // discarded upon receipt of the" atomic fragment.
    const embed_bool atomic = (embed_bool)(f.offset == 0u && !f.more);
    embed_u8 d = atomic ? (embed_u8)IDEMIP_IP6_REASS_NONE : ip6_reass_match(work, src, dst, f.ident);
    embed_u8 prev = IDEMIP_IP6_REASS_NONE;
    embed_u8 ecn_bits = idemip_ecn_bit(idemip_ip6_traffic_class(pkt));

    if (d != IDEMIP_IP6_REASS_NONE)
    {
        if (IP6_REASS_DATAGRAM_AT(work, d)->state == IP6_REASS_ABANDONED)
        {
            // RFC 5722 sec 4: the overlap discards "the entire datagram (and any constituent
            // fragments, including those not yet received)", so a later fragment of this key is
            // dropped rather than allowed to open a fresh reassembly. The entry holds the key until
            // its deadline retires it.
            return;
        }
        embed_u8 scan = ip6_reass_scan(work, d, f.offset, f.frag_len, &prev);
        if (scan == IP6_REASS_SCAN_DUP)
        {
            return; // an exact duplicate is dropped and the rest of the packet kept, sec 4.5
        }
        if (scan == IP6_REASS_SCAN_OVERLAP)
        {
            // sec 4.5: "reassembly of that packet must be abandoned and all the fragments that have
            // been received for that packet must be discarded, and no ICMP error messages should be
            // sent". Reclaim gives the pinned descriptors of the entry back.
            ip6_reass_abandon(work, d, IDEMIP_IP6_REASS_ERR_OVERLAP);
            return;
        }
        // The M flag zero fragment fixes where the Fragmentable Part ends, so a fragment held past
        // that end, a fragment arriving past it, or a second last fragment naming a different one is a
        // packet that cannot be reassembled. sec 4.5's disposition for that is the one it gives
        // overlap: "reassembly of that packet must be abandoned and all the fragments that have been
        // received for that packet must be discarded, and no ICMP error messages should be sent."
        const Ip6ReassDatagram *dg = IP6_REASS_DATAGRAM_AT(work, d);
        embed_bool inconsistent = EMBED_FALSE;
        //
        // Sec 4.5 fixes the length at the last fragment, and two fragments cannot fix it twice. A second
        // one that ends where the first one did does not come here: it is the same fragment again, which
        // the duplicate above drops, or it covers octets that are held, which the overlap above abandons.
        if (!f.more)
        {
            inconsistent = (embed_bool)(dg->last_seen || ip6_reass_past_end(work, d, f.end));
        }
        else if (dg->last_seen && f.end > (embed_u32)dg->frag_end)
        {
            inconsistent = EMBED_TRUE;
        }
        if (inconsistent)
        {
            ip6_reass_abandon(work, d, IDEMIP_IP6_REASS_ERR_OVERLAP);
            return;
        }
        // RFC 3168 sec 5.3 drops the packet where one fragment has CE and another has Not-ECT.
        ecn_bits = (embed_u8)(ecn_bits | dg->ecn_bits);
        if (idemip_ecn_conflict(ecn_bits))
        {
            ip6_reass_abandon(work, d, IDEMIP_IP6_REASS_ERR_ECN);
            return;
        }
    }

    // The length that is known so far, with this fragment. The one that completes the packet knows both parts of it, so
    // no packet completes past either bound. The headers are those of the newest offset-zero fragment, because that one
    // is the head of the list.
    const Ip6ReassDatagram *const row = (d != IDEMIP_IP6_REASS_NONE) ? IP6_REASS_DATAGRAM_AT(work, d) : EMBED_NULL;
    embed_u32 known = IDEMIP_IPV6_HDR_LEN;
    if (f.offset == 0u)
    {
        known = (embed_u32)f.hdr_len - IDEMIP_IP6_FRAG_HDR_LEN;
    }
    else if (row != EMBED_NULL && row->first_seen)
    {
        known = row->hdr_len;
    }
    known += (row != EMBED_NULL && (embed_u32)row->frag_end > f.end) ? (embed_u32)row->frag_end : f.end;
    // sec 4.5 again: past 65,535 octets of payload "that fragment must be discarded", and the packet stands.
    if (known > IDEMIP_IPV6_HDR_LEN + IDEMIP_IP6_PAYLOAD_MAX)
    {
        io->err = IDEMIP_IP6_REASS_ERR_FRAG_OFFSET;
        return;
    }
    // sec 5 lets a node have a limit of its own, and has no message for a packet over it. A caller with no buffer has
    // room for no packet.
    const embed_word room = (io->input_args.whole != EMBED_NULL) ? io->input_args.whole_cap : 0u;
    if (known > room)
    {
        if (row != EMBED_NULL)
        {
            ip6_reass_abandon(work, d, IDEMIP_IP6_REASS_ERR_NONE);
        }
        return;
    }

    embed_u8 fi = ip6_reass_take_frag(work);
    if (fi == IDEMIP_IP6_REASS_NONE)
    {
        io->status = IDEMIP_BUSY; // an entry frees when a datagram is dropped, so a retry can land
        return;
    }
    if (d == IDEMIP_IP6_REASS_NONE)
    {
        d = ip6_reass_take_datagram(work);
        if (d == IDEMIP_IP6_REASS_NONE)
        {
            IP6_REASS_FRAG_AT(work, fi)->used = EMBED_FALSE;
            IP6_REASS_CTX(work)->frags--;
            io->status = IDEMIP_BUSY;
            return;
        }
        embed_u8 h = ip6_reass_take_hole(work);
        // Not measured, for the reason written at ip6_reass_take_hole: the table holds one opening
        // hole for every packet on top of one per fragment. The packet and the fragment entry it just
        // took both go back rather than being left half-open.
        if (h == IDEMIP_IP6_REASS_NONE) // GCOVR_EXCL_BR_LINE
        {
            // GCOVR_EXCL_START
            IP6_REASS_FRAG_AT(work, fi)->used = EMBED_FALSE;
            IP6_REASS_CTX(work)->frags--;
            ip6_reass_put_datagram(work, d);
            io->status = IDEMIP_BUSY;
            return;
            // GCOVR_EXCL_STOP
        }
        // RFC 815 sec 3: "one entry in its hole descriptor list, the entry which describes the
        // datagram as being completely missing"
        IP6_REASS_HOLE_AT(work, h)->first = 0u;
        IP6_REASS_HOLE_AT(work, h)->last = IP6_REASS_INFINITY;
        Ip6ReassDatagram *fresh = IP6_REASS_DATAGRAM_AT(work, d);
        fresh->hole_head = h;
        fresh->ident = f.ident;
        EMBED_CALL(proxim.read, ProximusCfg, .dst = fresh->src, .at = src, .size = IDEMIP_IP6_ADDR_LEN);
        EMBED_CALL(proxim.read, ProximusCfg, .dst = fresh->dst, .at = dst, .size = IDEMIP_IP6_ADDR_LEN);
        // sec 4.5: 60 seconds "of the reception of the first-arriving fragment of that packet"
        fresh->deadline_ms = IP6_REASS_CTX(work)->now_ms + IDEMIP_IP6_REASS_MAXAGE_MS;
    }

    Ip6ReassDatagram *dg = IP6_REASS_DATAGRAM_AT(work, d);
    Ip6ReassFrag *fr = IP6_REASS_FRAG_AT(work, fi);
    fr->data = pkt + f.hdr_len;
    fr->desc = io->input_args.desc;
    fr->offset = f.offset;
    fr->len = f.frag_len;
    if (prev == IDEMIP_IP6_REASS_NONE)
    {
        fr->next = dg->frag_head;
        dg->frag_head = fi;
    }
    else
    {
        fr->next = IP6_REASS_FRAG_AT(work, prev)->next;
        IP6_REASS_FRAG_AT(work, prev)->next = fi;
    }
    dg->frag_count++;
    dg->ecn_bits = ecn_bits;

    // sec 4.5: "Only those headers in the Offset zero fragment packet are retained", and "The Next
    // Header field of the last header of the Per-Fragment headers is obtained from the Next Header
    // field of the first fragment's Fragment header."
    if (f.offset == 0u)
    {
        dg->next_hdr = f.next_hdr;
        // Explicit cast narrows the offset, which ip6_reass_fields holds inside 16 bits.
        dg->hdr_len = (embed_u16)(f.hdr_len - IDEMIP_IP6_FRAG_HDR_LEN);
        dg->first_seen = EMBED_TRUE;
    }
    // "FO.last" and "FL.last" come from the fragment packet whose M flag is zero, so that is where the
    // Fragmentable Part ends and what the sec 4.5 Payload Length formula reads.
    if (!f.more)
    {
        dg->frag_end = (embed_u16)f.end;
        dg->last_seen = EMBED_TRUE;
    }

    io->datagram = d;
    io->frag_count = dg->frag_count;
    io->next_hdr = dg->next_hdr;

    // Not measured, for the reason written at ip6_reass_take_hole: the walk cannot run the table out.
    // The arm is here because a torn hole list describes a packet that can never be told apart from a
    // complete one, so the packet is given up rather than reassembled from a list that lies.
    if (!ip6_reass_carve(work, d, (embed_u32)f.offset, f.end, f.more)) // GCOVR_EXCL_BR_LINE
    {
        // GCOVR_EXCL_START
        ip6_reass_abandon(work, d, IDEMIP_IP6_REASS_ERR_NONE);
        return;
        // GCOVR_EXCL_STOP
    }
    if (!f.more)
    {
        ip6_reass_trim(work, d, f.end);
    }

    if (dg->hole_head == IDEMIP_IP6_REASS_NONE) // RFC 815 sec 3 step eight
    {
        dg->total_len = (embed_u16)((embed_u32)dg->hdr_len - IDEMIP_IPV6_HDR_LEN + (embed_u32)dg->frag_end);
        ip6_reass_write(work, dg);
        dg->state = IP6_REASS_RECLAIM;
        io->total_len = dg->total_len;
        io->complete = EMBED_TRUE;
    }
    io->status = IDEMIP_OK;
}

// --- the entries -----------------------------------------------------------

// Zeroes the context and the three tables, then marks the borrow this module's. The operand block is
// the caller's and is left alone.
void idemip_ip6_reass_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    Ip6ReassIo *io = IP6_REASS_IO(work);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_IP6_REASS_OFF_CTX, .val = 0, .bytes = IP6_REASS_STATE_BYTES);
    IP6_REASS_CTX(work)->ready = IP6_REASS_READY;
    io->status = IDEMIP_OK;
}

// A table with no free entry is BUSY: one frees when a datagram is dropped after completing or
// ageing out, so the same fragment lands on a later tick. Everything sec 4.5 says to discard is ERR
// with err naming the ICMP answer, since no retry of that fragment can ever be taken.
void idemip_ip6_reass_input(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6ReassIo *io = IP6_REASS_IO(work);
    Ip6ReassCtx *ctx = IP6_REASS_CTX(work);
    io->status = IDEMIP_ERR;
    io->err = IDEMIP_IP6_REASS_ERR_NONE;
    io->complete = EMBED_FALSE;
    io->datagram = IDEMIP_IP6_REASS_NONE;
    io->frag_count = 0u;
    io->next_hdr = 0u;
    io->total_len = 0u;
    if (ctx->ready != IP6_REASS_READY || io->input_args.pkt == EMBED_NULL || io->input_args.len < IDEMIP_IPV6_HDR_LEN)
    {
        return;
    }
    ctx->now_ms = io->input_args.now_ms;
    ip6_reass_file(work);
}

// One descriptor for each call, off the front of the fragment list of a packet that is done. The entry is free once its
// last one has gone back, except for an abandoned one, which keeps its key until the deadline.
void idemip_ip6_reass_reclaim(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6ReassIo *io = IP6_REASS_IO(work);
    Ip6ReassCtx *ctx = IP6_REASS_CTX(work);
    io->status = IDEMIP_ERR;
    io->timed_out = EMBED_FALSE;
    io->desc = 0u;
    io->len = 0u;
    io->datagram = IDEMIP_IP6_REASS_NONE;
    if (ctx->ready != IP6_REASS_READY)
    {
        return;
    }
    io->status = IDEMIP_BUSY;
    for (embed_u8 i = 0u; i < IDEMIP_IP6_REASS_DATAGRAMS; i++)
    {
        Ip6ReassDatagram *const dg = IP6_REASS_DATAGRAM_AT(work, i);
        if (!dg->used || dg->state == IP6_REASS_HOLDING || dg->frag_head == IDEMIP_IP6_REASS_NONE)
        {
            continue;
        }
        Ip6ReassFrag *const held = IP6_REASS_FRAG_AT(work, dg->frag_head);
        io->desc = held->desc;
        io->len = held->len;
        io->datagram = i;
        io->timed_out = dg->timed_out;
        dg->timed_out = EMBED_FALSE;
        dg->frag_head = held->next;
        dg->frag_count--;
        held->used = EMBED_FALSE;
        ctx->frags--;
        if (dg->frag_head == IDEMIP_IP6_REASS_NONE && dg->state == IP6_REASS_RECLAIM)
        {
            ip6_reass_put_datagram(work, i);
        }
        io->status = IDEMIP_OK;
        return;
    }
}

// RFC 8200 sec 4.5's 60-second bound, one entry for each call. It owes a Time Exceeded where "the first fragment (i.e.,
// the one with a Fragment Offset of zero) has been received". An abandoned entry owes none, and its key goes free here.
// RFC 8200 sec 4.5: "reassembly of that packet must be abandoned and all the fragments that have been received for that
// packet must be discarded".
void idemip_ip6_reass_tick(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6ReassIo *io = IP6_REASS_IO(work);
    Ip6ReassCtx *ctx = IP6_REASS_CTX(work);
    io->status = IDEMIP_ERR;
    io->err = IDEMIP_IP6_REASS_ERR_NONE;
    io->datagram = IDEMIP_IP6_REASS_NONE;
    io->frag_count = 0u;
    if (ctx->ready != IP6_REASS_READY)
    {
        return;
    }
    ctx->now_ms = io->tick_args.now_ms;
    io->status = IDEMIP_BUSY;
    for (embed_u8 i = 0u; i < IDEMIP_IP6_REASS_DATAGRAMS; i++)
    {
        Ip6ReassDatagram *const dg = IP6_REASS_DATAGRAM_AT(work, i);
        // the clock wraps, so the deadline is compared as a signed difference
        if (!dg->used || dg->state == IP6_REASS_RECLAIM || (embed_i32)(ctx->now_ms - dg->deadline_ms) < 0)
        {
            continue;
        }
        dg->timed_out = (embed_bool)(dg->state == IP6_REASS_HOLDING && dg->first_seen);
        ip6_reass_free_holes(work, dg);
        dg->state = IP6_REASS_RECLAIM;
        io->datagram = i;
        io->frag_count = dg->frag_count;
        io->err = dg->timed_out ? IDEMIP_IP6_REASS_ERR_TIMEOUT : IDEMIP_IP6_REASS_ERR_NONE;
        if (dg->frag_head == IDEMIP_IP6_REASS_NONE)
        {
            ip6_reass_put_datagram(work, i);
        }
        io->status = IDEMIP_OK;
        return;
    }
}

void idemip_ip6_reass_wait(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6ReassIo *const io = IP6_REASS_IO(work);
    io->status = IDEMIP_ERR;
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (IP6_REASS_CTX(work)->ready != IP6_REASS_READY)
    {
        return;
    }
    for (embed_u8 i = 0u; i < IDEMIP_IP6_REASS_DATAGRAMS; i++)
    {
        const Ip6ReassDatagram *const dg = IP6_REASS_DATAGRAM_AT(work, i);
        if (dg->used)
        {
            io->until_ms =
                (dg->state == IP6_REASS_RECLAIM) ? 0u : ms.sooner(io->until_ms, io->tick_args.now_ms, dg->deadline_ms);
        }
    }
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6
