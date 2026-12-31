// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip4_reass.c
 * @brief The rows of the RFC 791 sec 3.2 reassembler and the RFC 815 hole descriptor list.
 *
 * The three row types are this file's. Every entry is a function of the one pointer it is handed: the
 * operand block, the context and all three tables are regions of that borrow, at compile-time
 * offsets, and no entry reads or writes a byte outside it.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/common_defines.h"
#include "src/ip/ecn.h"
#include "src/ip/ip4_reass.h"

#if IDEMIP_ENABLE_IPV4

#include "src/ip/ipv4_defines.h"

EMBED_BEGIN_DECLS

// The mark clear leaves in the context. A borrow that was never cleared reads zero here and every
// entry refuses it, because a zeroed borrow reads each list link as row zero and not as
// IDEMIP_IP4_REASS_INDEX_NONE.
#define IP4_REASS_READY 0x52415334u

// The list terminator and the "no row" result, as the octet a link field holds.
#define IP4_REASS_NONE ((embed_u8)IDEMIP_IP4_REASS_INDEX_NONE)

// RFC 791 sec 3.2 states the reassembly timer in seconds and PLAN sec 5.2 holds every deadline in
// milliseconds, so a seconds value scales by this and no conversion divide exists.
#define IP4_REASS_MS_PER_S 1000u

// One datagram: the RFC 791 sec 3.2 buffer identifier, "the concatenation of the source, destination,
// protocol, and identification fields", with TDL, the deadline, the heads of its fragment and hole
// lists, the fragment carrying octet zero and so the header, and whether the timer ended it. Padded to
// 1 << IDEMIP_IP4_REASS_DATAGRAM_ENTRY_SHIFT.
typedef struct
{
    embed_u32 src;
    embed_u32 dst;
    embed_u32 deadline_ms;
    embed_u16 id;
    embed_u16 total_len;
    embed_u8 proto;
    embed_u8 frag_head;
    embed_u8 hole_head;
    embed_u8 first_frag;
    embed_u8 state;
    embed_u8 ecn_bits;    ///< the ECN codepoints of the held fragments, one bit each
    embed_bool timed_out; ///< the timer ended the row, and reclaim has not reported its first descriptor
#if IDEMIP_ENABLE_IP4_SECURITY
    embed_u8 spare;
    Ip4SecurityLabel label;
    embed_u8 reserved[4];
#else
    embed_u8 reserved[9];
#endif
} Ip4ReassDatagram;

// One held fragment: its header in the pinned receive buffer, the descriptor that pins it, where its
// data starts and how much of it there is, and the next fragment of the datagram. The pointer has the
// room of the widest one, so the entry is 1 << IDEMIP_IP4_REASS_FRAG_ENTRY_SHIFT on each target.
typedef struct
{
    union {
        const embed_u8 *hdr;
        embed_u8 hdr_room[8];
    };
    embed_u16 desc;
    embed_u16 off;
    embed_u16 len;
    embed_u8 next;
    embed_u8 state;
} Ip4ReassFrag;

// One hole, RFC 815 sec 4: "To store hole.first and hole.last will presumably require two octets
// each. An additional two octets will be required to thread together the entries on the hole
// descriptor list." Padded to 1 << IDEMIP_IP4_REASS_HOLE_ENTRY_SHIFT.
typedef struct
{
    embed_u16 first;
    embed_u16 last;
    embed_u8 next;
    embed_u8 state;
    embed_u8 reserved[2];
} Ip4ReassHole;

// The context: the mark, and how many descriptors are pinned across the fragment table. No sweep
// clock: every row carries its own RFC 1122 sec 3.3.2 deadline and the sweep compares against that,
// so there is nothing a last-sweep millisecond would decide. ip4_route keeps one because its PMTU
// sweep ages every route on a period and has no per-row deadline to compare.
typedef struct
{
    embed_u32 ready;
    embed_u8 held;
    embed_u8 reserved[3];
} Ip4ReassCtx;

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_IP4_REASS_OFF_CTX, EMBED_SIZEOF(Ip4ReassCtx), IDEMIP_IP4_REASS_BORROW,
                     "ip4_reass's context");

// Row i of each table is at (i << SHIFT), so each width has to be exactly its shift.
EMBED_STATIC_ASSERT(
    EMBED_SIZEOF(Ip4ReassDatagram) == (1u << IDEMIP_IP4_REASS_DATAGRAM_ENTRY_SHIFT),
    "an Ip4ReassDatagram must be exactly 1 << IDEMIP_IP4_REASS_DATAGRAM_ENTRY_SHIFT wide - pad it, or raise "
    "the shift");
EMBED_STATIC_ASSERT(
    EMBED_SIZEOF(Ip4ReassFrag) == (1u << IDEMIP_IP4_REASS_FRAG_ENTRY_SHIFT),
    "an Ip4ReassFrag must be exactly 1 << IDEMIP_IP4_REASS_FRAG_ENTRY_SHIFT wide - pad it, or raise the "
    "shift");
EMBED_STATIC_ASSERT(
    EMBED_SIZEOF(Ip4ReassHole) == (1u << IDEMIP_IP4_REASS_HOLE_ENTRY_SHIFT),
    "an Ip4ReassHole must be exactly 1 << IDEMIP_IP4_REASS_HOLE_ENTRY_SHIFT wide - pad it, or raise the "
    "shift");

// The head region carries the operand block and the context, both outside all three tables.
EMBED_STATIC_ASSERT(IDEMIP_IP4_REASS_OFF_CTX + EMBED_SIZEOF(Ip4ReassCtx) <= IDEMIP_IP4_REASS_CTX_BYTES,
                    "IDEMIP_IP4_REASS_CTX_BYTES is short of the operand block and the context - raise it in "
                    "idemip_config.h");

// The caller's borrow, split: the head region, then the datagrams, the fragments and the holes.
// ip4_reass.h publishes the offsets; the assert proves the span covers them before anything runs.
EMBED_STATIC_ASSERT(IDEMIP_IP4_REASS_OFF_HOLE + (IDEMIP_IP4_REASS_HOLES << IDEMIP_IP4_REASS_HOLE_ENTRY_SHIFT) <=
                        IDEMIP_IP4_REASS_BORROW,
                    "IDEMIP_IP4_REASS_BORROW is short of the head region and the three tables - raise it in "
                    "idemip_config.h");

// clear zeroes all three tables, so the empty row is the zero state.
EMBED_STATIC_ASSERT(IDEMIP_IP4_REASS_FREE == 0, "IDEMIP_IP4_REASS_FREE must be zero: clear zeroes the tables");

// ip4_reass_holes reports the holes RFC 815 sec 3 step 4 deleted, and IP4_REASS_NONE when the table
// ran out, so the whole table must stay below that value.
EMBED_STATIC_ASSERT(IDEMIP_IP4_REASS_HOLES < IDEMIP_IP4_REASS_INDEX_NONE,
                    "a deleted-hole count shares its octet with IDEMIP_IP4_REASS_INDEX_NONE");

// RFC 815 sec 3 opens hole.last at infinity, and step 6 stores fragment.last plus one into a hole,
// so the largest fragment.last RFC 791's Total Length permits must stay below that value.
EMBED_STATIC_ASSERT(IDEMIP_IP4_TOTAL_LEN_MAX - IDEMIP_IPV4_HDR_LEN < IDEMIP_IP4_REASS_INFINITY,
                    "RFC 815 sec 3 step 6 stores fragment.last plus one: infinity must stay above every fragment");

// The regions, at their offsets in the caller's borrow.
#define IP4_REASS_IO(w) IDEMIP_IP4_REASS_IO(w)
#define IP4_REASS_CTX(w) ((Ip4ReassCtx *)(void *)((w) + IDEMIP_IP4_REASS_OFF_CTX))
#define IP4_REASS_DGRAM_AT(w, i)                                                                                       \
    ((Ip4ReassDatagram *)(void *)((w) + IDEMIP_IP4_REASS_OFF_DGRAM +                                                   \
                                  ((embed_word)(i) << IDEMIP_IP4_REASS_DATAGRAM_ENTRY_SHIFT)))
#define IP4_REASS_FRAG_AT(w, i)                                                                                        \
    ((Ip4ReassFrag *)(void *)((w) + IDEMIP_IP4_REASS_OFF_FRAG + ((embed_word)(i) << IDEMIP_IP4_REASS_FRAG_ENTRY_SHIFT)))
#define IP4_REASS_HOLE_AT(w, i)                                                                                        \
    ((Ip4ReassHole *)(void *)((w) + IDEMIP_IP4_REASS_OFF_HOLE + ((embed_word)(i) << IDEMIP_IP4_REASS_HOLE_ENTRY_SHIFT)))

// A borrow clear has not run on holds no list terminator, so every entry but clear refuses it.
static embed_bool ip4_reass_ready(embed_u8 *work)
{
    return (embed_bool)(IP4_REASS_CTX(work)->ready == IP4_REASS_READY);
}

// --- the tables ------------------------------------------------------------

// True once the millisecond clock has reached the deadline. The difference is taken in the clock's
// own width and read against a half span, so a clock that wrapped past the deadline still compares
// as reached.
static embed_bool ip4_reass_reached(embed_u32 now_ms, embed_u32 deadline_ms)
{
    return (embed_bool)((now_ms - deadline_ms) < 0x80000000u);
}

// Two fragments with different labels are not of one datagram: RFC 1108 sec 2 has the option "copied on fragmentation".
// A datagram of both would have the octets of one label under the other.
static embed_bool ip4_reass_same_label(const Ip4ReassDatagram *row, const Ip4ReassHoldArgs *args)
{
#if IDEMIP_ENABLE_IP4_SECURITY
    return (embed_bool)(row->label.level == args->label.level && row->label.authority == args->label.authority);
#else
    (void)row;
    (void)args;
    return EMBED_TRUE;
#endif
}

// The row still gathering fragments under this RFC 791 sec 3.2 buffer identifier, "the concatenation
// of the source, destination, protocol, and identification fields".
static embed_u8 ip4_reass_find(embed_u8 *work, embed_u32 src, embed_u32 dst, embed_u8 proto, embed_u16 id)
{
    for (unsigned int i = 0u; i < IDEMIP_IP4_REASS_DATAGRAMS; i++)
    {
        const Ip4ReassDatagram *row = IP4_REASS_DGRAM_AT(work, i);
        // An abandoned row is matched as well as a gathering one: it holds its buffer identifier so
        // a later fragment of the datagram it gave up on cannot start the reassembly over.
        if ((row->state == (embed_u8)IDEMIP_IP4_REASS_HOLDING || row->state == (embed_u8)IDEMIP_IP4_REASS_ABANDONED) &&
            row->src == src && row->dst == dst && row->proto == proto && row->id == id &&
            ip4_reass_same_label(row, &IDEMIP_IP4_REASS_IO(work)->hold_args))
        {
            return (embed_u8)i;
        }
    }
    return IP4_REASS_NONE;
}

// The first row in the zero state, claimed as gathering so a second call cannot reach it.
static embed_u8 ip4_reass_row_alloc(embed_u8 *work)
{
    for (unsigned int i = 0u; i < IDEMIP_IP4_REASS_DATAGRAMS; i++)
    {
        Ip4ReassDatagram *row = IP4_REASS_DGRAM_AT(work, i);
        if (row->state == (embed_u8)IDEMIP_IP4_REASS_FREE)
        {
            row->state = (embed_u8)IDEMIP_IP4_REASS_HOLDING;
            row->frag_head = IP4_REASS_NONE;
            row->hole_head = IP4_REASS_NONE;
            row->first_frag = IP4_REASS_NONE;
            row->timed_out = EMBED_FALSE;
            row->total_len = 0u;
            row->ecn_bits = 0u;
            return (embed_u8)i;
        }
    }
    return IP4_REASS_NONE;
}

// The failure is written out because a caller must be able to read what an empty table reports, and
// it is not measured, because no call can produce it: ctx->held counts the entries not in the free
// state - one up at the link, one down at reclaim, and nowhere else - and ip4_reass_take answers BUSY
// at ctx->held >= IDEMIP_IP4_REASS_FRAGS before it asks for one. The search is empty only when the
// count it mirrors is already at the bound.
static embed_u8 ip4_reass_frag_alloc(embed_u8 *work)
{
    for (unsigned int i = 0u; i < IDEMIP_IP4_REASS_FRAGS; i++) // GCOVR_EXCL_BR_LINE
    {
        Ip4ReassFrag *frag = IP4_REASS_FRAG_AT(work, i);
        if (frag->state == (embed_u8)IDEMIP_IP4_REASS_FREE)
        {
            frag->state = (embed_u8)IDEMIP_IP4_REASS_HOLDING;
            frag->next = IP4_REASS_NONE;
            return (embed_u8)i;
        }
    }
    return IP4_REASS_NONE; // GCOVR_EXCL_LINE
}

// The failure is written out for the same reason, and is not measured for the reason idemip_config.h
// states beside IDEMIP_IP4_REASS_HOLES: RFC 815 opens a datagram with one hole and steps 4 through 6
// leave at most one more per fragment, so D datagrams holding N fragments reach at most D + N
// descriptors, and the EMBED_STATIC_ASSERT there holds the table at or above that. Both bounds are enforced
// ahead of every call - a row by IDEMIP_IP4_REASS_DATAGRAMS, a fragment by ctx->held - so the search
// has an entry every time it is made.
static embed_u8 ip4_reass_hole_alloc(embed_u8 *work, embed_u32 first, embed_u32 last)
{
    for (unsigned int i = 0u; i < IDEMIP_IP4_REASS_HOLES; i++) // GCOVR_EXCL_BR_LINE
    {
        Ip4ReassHole *hole = IP4_REASS_HOLE_AT(work, i);
        if (hole->state == (embed_u8)IDEMIP_IP4_REASS_FREE)
        {
            hole->first = (embed_u16)first;
            hole->last = (embed_u16)last;
            hole->next = IP4_REASS_NONE;
            hole->state = (embed_u8)IDEMIP_IP4_REASS_HOLDING;
            return (embed_u8)i;
        }
    }
    return IP4_REASS_NONE; // GCOVR_EXCL_LINE
}

// RFC 791 sec 3.2 step (16), "free all reassembly resources for this BUFID": the hole list goes back
// to the table, and the row waits on reclaim while its fragments still pin receive descriptors.
static void ip4_reass_free_holes(embed_u8 *work, Ip4ReassDatagram *row)
{
    embed_u8 h = row->hole_head;
    while (h != IP4_REASS_NONE)
    {
        Ip4ReassHole *hole = IP4_REASS_HOLE_AT(work, h);
        const embed_u8 next = hole->next;
        hole->state = (embed_u8)IDEMIP_IP4_REASS_FREE;
        hole->next = IP4_REASS_NONE;
        h = next;
    }
    row->hole_head = IP4_REASS_NONE;
}

// A flushed row goes free if it holds nothing and waits on reclaim if it does. An abandoned row can hold
// nothing, because reclaim takes its descriptors while the row keeps the buffer identifier.
static void ip4_reass_flush(embed_u8 *work, embed_u8 index)
{
    Ip4ReassDatagram *row = IP4_REASS_DGRAM_AT(work, index);
    ip4_reass_free_holes(work, row);
    row->state =
        (row->frag_head == IP4_REASS_NONE) ? (embed_u8)IDEMIP_IP4_REASS_FREE : (embed_u8)IDEMIP_IP4_REASS_RECLAIM;
}

// Give up on a datagram without giving up its buffer identifier. The hole list goes back, because
// nothing can complete a row whose fragments disagree, but the row keeps its key so a further
// fragment of the same datagram lands on the dead row rather than opening a fresh one - which is the
// disposition RFC 5722 sec 4 states for the IPv6 twin, "any constituent fragments, including those
// not yet received". Reclaim gives the descriptors back from the next call on.
static void ip4_reass_abandon(embed_u8 *work, embed_u8 index)
{
    Ip4ReassDatagram *row = IP4_REASS_DGRAM_AT(work, index);
    ip4_reass_free_holes(work, row);
    row->state = (embed_u8)IDEMIP_IP4_REASS_ABANDONED;
}

// RFC 791 sec 3.2 step (14), as RFC 791 erratum 6356 corrects it: the Total Length of the datagram is TDL and the
// header of the first fragment, whose options the other fragments need not carry. True when the length that is known
// so far, with the fragment at hand, is past @p limit. The fragment that completes a datagram knows both parts, so no
// datagram completes past the limit.
static embed_bool ip4_reass_too_long(embed_u8 *work, const Ip4ReassDatagram *row, const embed_u8 *hdr, embed_u32 end,
                                     embed_u32 limit)
{
    const embed_u32 total = (end > (embed_u32)row->total_len) ? end : (embed_u32)row->total_len;
    embed_u32 first_hdr = 0u;
    if (idemip_ip4_frag_offset_bytes(hdr) == 0u)
    {
        first_hdr = (embed_u32)idemip_ip4_hdr_len(hdr);
    }
    else if (row->first_frag != IP4_REASS_NONE)
    {
        first_hdr = (embed_u32)idemip_ip4_hdr_len(IP4_REASS_FRAG_AT(work, row->first_frag)->hdr);
    }
    return (embed_bool)(total + first_hdr > limit);
}

// Octets of [first, last] that lie in a hole, which is what this fragment would contribute. RFC 815
// sec 2 keeps the holes disjoint and ascending, so summing the intersections counts every octet once
// and the answer is between zero and the fragment's own length.
static embed_u32 ip4_reass_fills(embed_u8 *work, embed_u8 index, embed_u32 first, embed_u32 last)
{
    embed_u32 fills = 0u;
    embed_u8 h = IP4_REASS_DGRAM_AT(work, index)->hole_head;
    while (h != IP4_REASS_NONE)
    {
        const Ip4ReassHole *hole = IP4_REASS_HOLE_AT(work, h);
        const embed_u32 lo = (first > hole->first) ? first : hole->first;
        const embed_u32 hi = (last < hole->last) ? last : (embed_u32)hole->last;
        if (lo <= hi)
        {
            fills += (hi - lo) + 1u;
        }
        h = hole->next;
    }
    return fills;
}

// The fragment list in ascending fragment offset, which is the order next reports it in.
static void ip4_reass_frag_link(embed_u8 *work, embed_u8 index, embed_u8 frag)
{
    Ip4ReassDatagram *row = IP4_REASS_DGRAM_AT(work, index);
    Ip4ReassFrag *added = IP4_REASS_FRAG_AT(work, frag);
    embed_u8 prev = IP4_REASS_NONE;
    embed_u8 cur = row->frag_head;
    while (cur != IP4_REASS_NONE && IP4_REASS_FRAG_AT(work, cur)->off <= added->off)
    {
        prev = cur;
        cur = IP4_REASS_FRAG_AT(work, cur)->next;
    }
    added->next = cur;
    if (prev == IP4_REASS_NONE)
    {
        row->frag_head = frag;
    }
    else
    {
        IP4_REASS_FRAG_AT(work, prev)->next = frag;
    }
}

// The octet past the last one any held fragment of this row covers.
//
// The walk is written as a maximum because that is what it means, and only one arm of it is measured:
// ip4_reass_frag_link keeps the list in ascending Fragment Offset, and a fragment is only linked
// after the measure above found every octet of it missing, so no two held fragments share an octet
// and their ends ascend with their offsets. Each is past the one before it.
static embed_u32 ip4_reass_end(embed_u8 *work, embed_u8 index)
{
    embed_u32 end = 0u;
    embed_u8 f = IP4_REASS_DGRAM_AT(work, index)->frag_head;
    while (f != IP4_REASS_NONE)
    {
        const Ip4ReassFrag *frag = IP4_REASS_FRAG_AT(work, f);
        const embed_u32 frag_end = (embed_u32)frag->off + (embed_u32)frag->len;
        if (frag_end > end) // GCOVR_EXCL_BR_LINE
        {
            end = frag_end;
        }
        f = frag->next;
    }
    return end;
}

// RFC 815 sec 4 threads the hole descriptors onto a list, so the entry after @p at is whatever @p to
// names, and an empty @p at is the head of the row's list.
static void ip4_reass_hole_thread(embed_u8 *work, embed_u8 index, embed_u8 at, embed_u8 to)
{
    if (at == IP4_REASS_NONE)
    {
        IP4_REASS_DGRAM_AT(work, index)->hole_head = to;
    }
    else
    {
        IP4_REASS_HOLE_AT(work, at)->next = to;
    }
}

// RFC 815 sec 3, the eight steps over one datagram's hole descriptor list, with the arriving fragment
// "described by fragment.first, the first octet of the fragment, and fragment.last, the last octet of
// the fragment". Reports the holes step 4 deleted, so zero means steps 2 and 3 passed over every
// hole and the fragment covers nothing missing, and IP4_REASS_NONE means the hole table ran out.
// Step 8 is the caller's: it reads hole_head.
//
// RFC 815 sec 1: "The IP layer at the receiving host must accumulate these fragments until enough have arrived to
// completely reconstitute the original datagram." RFC 815 sec 4: "One must execute the eight step algorithm above
// before copying the data from the fragment into the reassembly buffer." RFC 815 sec 5: "This in turn implies that
// there must be a pointer to the head of the list."
static embed_u8 ip4_reass_holes(embed_u8 *work, embed_u8 index, embed_u32 first, embed_u32 last, embed_bool mf)
{
    embed_u8 prev = IP4_REASS_NONE;
    embed_u8 h = IP4_REASS_DGRAM_AT(work, index)->hole_head;
    embed_u8 deleted = 0u;
    while (h != IP4_REASS_NONE) // step 1, and step 7 returns here
    {
        Ip4ReassHole *hole = IP4_REASS_HOLE_AT(work, h);
        const embed_u8 next = hole->next;
        const embed_u32 hole_first = hole->first;
        const embed_u32 hole_last = hole->last;
        if (first > hole_last || last < hole_first) // steps 2 and 3
        {
            prev = h;
            h = next;
            continue;
        }
        hole->state = (embed_u8)IDEMIP_IP4_REASS_FREE; // step 4
        hole->next = IP4_REASS_NONE;
        deleted++;
        embed_u8 tail = prev;
        if (first > hole_first) // step 5
        {
            const embed_u8 piece = ip4_reass_hole_alloc(work, hole_first, first - 1u);
            // Neither piece can fail to be made, for the reason written at ip4_reass_hole_alloc: the
            // table is sized for one hole per datagram and one more per fragment, and both bounds are
            // enforced before this walk is entered. The arms are here because a walk that hands the
            // list to a caller must not hand back a list it has torn, and they are not measured.
            if (piece == IP4_REASS_NONE) // GCOVR_EXCL_BR_LINE
            {
                // GCOVR_EXCL_START
                ip4_reass_hole_thread(work, index, prev, next); // the rest of the list stays reachable
                return IP4_REASS_NONE;
                // GCOVR_EXCL_STOP
            }
            IP4_REASS_HOLE_AT(work, piece)->next = next;
            ip4_reass_hole_thread(work, index, tail, piece);
            tail = piece;
        }
        if (last < hole_last && mf) // step 6
        {
            const embed_u8 piece = ip4_reass_hole_alloc(work, last + 1u, hole_last);
            if (piece == IP4_REASS_NONE) // GCOVR_EXCL_BR_LINE
            {
                // GCOVR_EXCL_START
                if (tail == prev)
                {
                    ip4_reass_hole_thread(work, index, prev, next);
                }
                return IP4_REASS_NONE;
                // GCOVR_EXCL_STOP
            }
            IP4_REASS_HOLE_AT(work, piece)->next = next;
            ip4_reass_hole_thread(work, index, tail, piece);
            tail = piece;
        }
        if (tail == prev) // neither piece was made, so the deleted hole leaves the thread
        {
            ip4_reass_hole_thread(work, index, prev, next);
        }
        prev = tail;
        h = next;
    }
    return deleted;
}

// --- the bodies ------------------------------------------------------------

// RFC 791 sec 3.2 steps (14) and (15): the header of the first fragment and the data of each fragment at its offset.
// The fields that only a fragment has go to zero, and the Total Length is the one of the whole. RFC 3168 sec 5.3: a
// router can set CE on any fragment, so the ECN codepoint comes from all of them.
static void ip4_reass_write(embed_u8 *work, const Ip4ReassDatagram *row)
{
    embed_u8 *const whole = IP4_REASS_IO(work)->hold_args.whole;
    const embed_u8 *const first = IP4_REASS_FRAG_AT(work, row->first_frag)->hdr;
    const embed_word hdr_len = idemip_ip4_hdr_len(first);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = whole, .src = first, .bytes = hdr_len);
    for (embed_u8 at = row->frag_head; at != IP4_REASS_NONE; at = IP4_REASS_FRAG_AT(work, at)->next)
    {
        const Ip4ReassFrag *const held = IP4_REASS_FRAG_AT(work, at);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = whole + hdr_len + held->off,
                   .src = held->hdr + idemip_ip4_hdr_len(held->hdr), .bytes = held->len);
    }
    const embed_u8 tos = idemip_ip4_tos(first);
    idemip_ip4_set_tos(whole, (embed_u8)((tos & (embed_u8)~IDEMIP_ECN_MASK) | idemip_ecn_whole(row->ecn_bits, tos)));
    // Explicit cast narrows the sum, which ip4_reass_too_long holds inside the 16 bits of the field.
    idemip_ip4_set_total_len(whole, (embed_u16)(hdr_len + row->total_len));
    idemip_ip4_set_flags_frag(whole, 0u);
    idemip_ip4_recksum(whole);
}

// One fragment into its datagram's row. The RFC 791 sec 3.2 buffer identifier picks the row, the
// RFC 815 sec 3 eight steps run over its hole list, and the receive descriptor stays pinned in the
// fragment table until reclaim hands it back. The operand block arrives with status ERR set, so
// every refusal is a return.
//
// RFC 791 sec 3.1: "All hosts must be prepared to accept datagrams of up to 576 octets (whether they arrive whole or in
// fragments)."
//
// RFC 791 sec 3.2: "Every internet destination must be able to receive a datagram of 576 octets either in one piece
// or in fragments to be reassembled."
// RFC 3168 sec 5.3: "Reassembly of a fragmented packet MUST NOT lose indications of congestion."
// RFC 3168 sec 5.3: "if any fragment of an IP packet to be reassembled has the CE codepoint set, then one of two
// actions MUST be taken:"
// RFC 3168 sec 5.3: "this MUST NOT occur if any of the other fragments contributing to this reassembly carries the
// Not-ECT codepoint."
// RFC 3168 sec 5.3: "Reassembly of a fragmented packet MUST NOT change the ECN codepoint when all of the fragments
// carry the same codepoint."
static void ip4_reass_take(embed_u8 *work)
{
    Ip4ReassIo *io = IP4_REASS_IO(work);
    Ip4ReassCtx *ctx = IP4_REASS_CTX(work);
    const embed_u8 *hdr = io->hold_args.hdr;

    // The unit indexes on IHL, Total Length and the Fragment Offset, so the header carrying them is
    // put through RFC 1122 sec 3.2.1's checks over the octets the caller says are readable.
    if (hdr == EMBED_NULL || idemip_ip4_verify(hdr, (embed_word)io->hold_args.len) != IDEMIP_OK)
    {
        return;
    }
    const embed_u8 hdr_len = (embed_u8)idemip_ip4_hdr_len(hdr);
    const embed_u32 data_len = (embed_u32)idemip_ip4_payload_len(hdr);
    const embed_u32 off = idemip_ip4_frag_offset_bytes(hdr);
    const embed_bool mf = idemip_ip4_mf(hdr);
    const embed_u32 src = idemip_ip4_src(hdr);
    const embed_u32 dst = idemip_ip4_dst(hdr);
    const embed_u8 proto = idemip_ip4_proto(hdr);
    const embed_u16 id = idemip_ip4_id(hdr);

    // RFC 791 sec 3.2 steps (2) through (5): "IF FO = 0 AND MF = 0 THEN IF buffer with BUFID is
    // allocated THEN flush all reassembly for this BUFID; Submit datagram to next step". The submit
    // is the caller's, and nothing of a whole datagram is held here, so its descriptor is not pinned
    // and the report is ERR: a datagram that is not a fragment never becomes one on a retry.
    if (off == 0u && !mf)
    {
        io->index = ip4_reass_find(work, src, dst, proto, id);
        if (io->index != IP4_REASS_NONE)
        {
            ip4_reass_flush(work, io->index);
            io->state = (IdemIpIp4ReassState)IP4_REASS_DGRAM_AT(work, io->index)->state;
        }
        return;
    }

    // RFC 791 sec 3.2: "the minimum fragment is 8 octets", and "If an internet datagram is
    // fragmented, its data portion must be broken on 8 octet boundaries", so a fragment that is not
    // the last carries a nonzero multiple of eight octets. Neither can be met on a retry.
    if (data_len == 0u || (mf && (data_len & (IDEMIP_IP4_FRAG_UNIT - 1u)) != 0u))
    {
        return;
    }
    // RFC 791 sec 3.2 step (14), "TL <- TDL+(IHL*4)": the reassembled Total Length is 16 bits.
    if (off + data_len + (embed_u32)hdr_len > (embed_u32)IDEMIP_IP4_TOTAL_LEN_MAX)
    {
        return;
    }
    // Every fragment pins a receive descriptor, and IDEMIP_MAX_PINNED_FRAMES counts
    // IDEMIP_IP4_REASS_FRAGS of them. BUSY, because reclaim and the timeout sweep free one.
    if (ctx->held >= IDEMIP_IP4_REASS_FRAGS)
    {
        io->status = IDEMIP_BUSY;
        return;
    }

    embed_bool opened = EMBED_FALSE;
    embed_u8 index = ip4_reass_find(work, src, dst, proto, id);
    if (index == IP4_REASS_NONE)
    {
        // RFC 791 sec 3.2 step (7): "allocate reassembly resources with BUFID; TIMER <- TLB;
        // TDL <- 0". BUSY on a full table, which the timeout sweep frees.
        index = ip4_reass_row_alloc(work);
        if (index == IP4_REASS_NONE)
        {
            io->status = IDEMIP_BUSY;
            return;
        }
        // RFC 815 sec 3: the first entry "describes the datagram as being completely missing. In this
        // case, hole.first equals zero, and hole.last equals infinity".
        Ip4ReassDatagram *fresh = IP4_REASS_DGRAM_AT(work, index);
        fresh->hole_head = ip4_reass_hole_alloc(work, 0u, IDEMIP_IP4_REASS_INFINITY);
        // Not measured, for the reason written at ip4_reass_hole_alloc: the row this call just took
        // is one of IDEMIP_IP4_REASS_DATAGRAMS, and the table holds one opening hole for every one of
        // them on top of one per fragment. The row is given back rather than left half-open.
        if (fresh->hole_head == IP4_REASS_NONE) // GCOVR_EXCL_BR_LINE
        {
            // GCOVR_EXCL_START
            fresh->state = (embed_u8)IDEMIP_IP4_REASS_FREE;
            io->status = IDEMIP_BUSY;
            return;
            // GCOVR_EXCL_STOP
        }
        fresh->src = src;
        fresh->dst = dst;
        fresh->proto = proto;
        fresh->id = id;
#if IDEMIP_ENABLE_IP4_SECURITY
        fresh->label = IDEMIP_IP4_REASS_IO(work)->hold_args.label;
#endif
        fresh->deadline_ms = io->now_ms + ((embed_u32)IDEMIP_IP_REASS_MAXAGE_S * IP4_REASS_MS_PER_S);
        opened = EMBED_TRUE;
    }

    Ip4ReassDatagram *row = IP4_REASS_DGRAM_AT(work, index);
    const embed_u32 frag_end = off + data_len;

    // The row gave up on this datagram. Its buffer identifier is held until the deadline retires it,
    // so this fragment goes no further and opens nothing.
    if (row->state == (embed_u8)IDEMIP_IP4_REASS_ABANDONED)
    {
        io->index = index;
        io->state = IDEMIP_IP4_REASS_ABANDONED;
        return;
    }

    // RFC 791 sec 3.2 step (10) fixes TDL, so no octet of this datagram lies at or past it, and a last
    // fragment cannot name a TDL below what is already held. A second last fragment with a different
    // TDL has one of the two: the row holds the first one, which ends at the TDL. Neither changes on
    // a retry.
    if ((row->total_len != 0u && frag_end > (embed_u32)row->total_len) ||
        (!mf && frag_end < ip4_reass_end(work, index)))
    {
        // A row this call opened holds one hole from zero to infinity and no TDL, so neither of the
        // two contradictions above can be its first fragment's answer and the flush is not
        // measured. It is here because a row must not be left open by a fragment that was refused.
        if (opened) // GCOVR_EXCL_BR_LINE
        {
            ip4_reass_flush(work, index); // GCOVR_EXCL_LINE
        }
        return;
    }

    // What this fragment contributes, against what it would rewrite. The hole list is what the row
    // is missing, so octets of the fragment that fall in a hole are new and the rest are octets the
    // row already holds and would be written over.
    //
    // Nothing new is a duplicate: a network that duplicates a packet delivers the same fragment
    // twice, and RFC 815 sec 3 steps 2 and 3 pass over every hole for it. It is dropped and the row
    // stands, which is what RFC 8200 sec 4.5 permits its IPv6 twin as "drop exact duplicate
    // fragments while keeping the other fragments".
    //
    // Some new and the rest a rewrite is the RFC 1858 sec 3.2 overlapping fragment: a sender that
    // fragmented one datagram produces disjoint pieces, so two pieces that disagree about an octet
    // did not come from one datagram, and there is no reading of the pair that is the datagram. The
    // row is abandoned rather than reassembled from whichever piece the walk reports last. RFC 5722
    // sec 4 reaches the same disposition for IPv6 and RFC 8200 sec 4.5 carries it: "reassembly of
    // that packet must be abandoned and all the fragments that have been received for that packet
    // must be discarded". No IPv4 RFC requires it, and none forbids it either; what an IPv4 receiver
    // is left to choose is which of two contradicting fragments to believe, and this believes
    // neither.
    //
    // A row opened by this fragment holds one hole spanning the whole datagram, so it always takes
    // the first branch below and neither of the other two can be its first fragment's answer.
    const embed_u32 fills = ip4_reass_fills(work, index, off, frag_end - 1u);
    if (fills == 0u)
    {
        io->index = index;
        io->state = (IdemIpIp4ReassState)row->state;
        return;
    }
    // RFC 3168 sec 5.3 drops the datagram where one fragment has CE and another has Not-ECT.
    const embed_u8 ecn_bits = (embed_u8)(row->ecn_bits | idemip_ecn_bit(idemip_ip4_tos(hdr)));
    // A caller with no buffer has room for no datagram.
    const embed_u32 limit = (io->hold_args.whole != EMBED_NULL) ? (embed_u32)io->hold_args.whole_cap : 0u;
    if (fills != data_len || ip4_reass_too_long(work, row, hdr, frag_end, limit) || idemip_ecn_conflict(ecn_bits))
    {
        ip4_reass_abandon(work, index);
        io->index = index;
        io->state = IDEMIP_IP4_REASS_ABANDONED;
        return;
    }

    const embed_u8 frag = ip4_reass_frag_alloc(work);
    // Not measured, for the reason written at ip4_reass_frag_alloc: ctx->held answered BUSY at the
    // bound before this call was made. The arm is here because a table that can be full must be read
    // as though it is.
    if (frag == IP4_REASS_NONE) // GCOVR_EXCL_BR_LINE
    {
        // GCOVR_EXCL_START
        if (opened)
        {
            ip4_reass_flush(work, index);
        }
        io->status = IDEMIP_BUSY;
        return;
        // GCOVR_EXCL_STOP
    }

    const embed_u8 deleted = ip4_reass_holes(work, index, off, frag_end - 1u, mf);
    if (deleted == IP4_REASS_NONE) // GCOVR_EXCL_BR_LINE
    {
        // GCOVR_EXCL_START
        // The hole table ran out inside the eight steps, which the IDEMIP_IP4_REASS_HOLES bound in
        // idemip_config.h rules out. The list no longer describes what is missing, so the row is
        // flushed and its descriptors go back. BUSY, because a freed row lets the fragment land.
        IP4_REASS_FRAG_AT(work, frag)->state = (embed_u8)IDEMIP_IP4_REASS_FREE;
        ip4_reass_flush(work, index);
        io->status = IDEMIP_BUSY;
        return;
        // GCOVR_EXCL_STOP
    }
    // A fragment reaching here fills a hole, because the measure above admitted only fragments
    // wholly inside them and no fragment is zero octets long, so at least one hole was reached.

    Ip4ReassFrag *held = IP4_REASS_FRAG_AT(work, frag);
    held->hdr = hdr;
    held->desc = io->hold_args.desc;
    held->off = (embed_u16)off;
    held->len = (embed_u16)data_len;
    ip4_reass_frag_link(work, index, frag);
    ctx->held++;
    row->ecn_bits = ecn_bits;

    if (!mf)
    {
        row->total_len = (embed_u16)frag_end; // step (10): "IF MF = 0 THEN TDL <- TL-(IHL*4)+(FO*8)"
    }
    if (off == 0u)
    {
        row->first_frag = frag; // step (11): "IF FO = 0 THEN put header in header buffer"
    }
    // RFC 1122 sec 3.3.2 supersedes RFC 791 sec 3.2 step (17)'s "TIMER <- MAX(TIMER,TTL)": "The
    // reassembly timeout value SHOULD be a fixed value, not set from the remaining TTL." The deadline
    // is the one stamped when the row was opened, and no fragment moves it.

    // RFC 815 sec 3 step 8: "If the hole descriptor list is now empty, the datagram is now complete."
    // The header comes with octet zero, so step (11) has run by then - which is why the second test
    // is not measured. The list opens at a hole starting at zero, step 5 leaves a piece starting at
    // zero behind every fragment that does not begin there, and only a fragment at Fragment Offset
    // zero can delete it. An empty list has taken octet zero, and taking it set first_frag.
    if (row->hole_head == IP4_REASS_NONE && row->first_frag != IP4_REASS_NONE) // GCOVR_EXCL_BR_LINE
    {
        ip4_reass_write(work, row);
        ip4_reass_flush(work, index); // RFC 791 sec 3.2 step (16): "free all reassembly resources for this BUFID"
        io->complete = EMBED_TRUE;
    }
    io->index = index;
    io->state = (IdemIpIp4ReassState)row->state;
    io->total_len = row->total_len;
    io->status = IDEMIP_OK;
}

// PLAN sec 3.5: "A pinned descriptor is released when the retaining unit is done with it: reassembly
// on completion or timeout". One descriptor per call, off the front of the fragment list of a row that is
// done. The row is free once its last one has gone back, except for an abandoned one, which keeps its
// buffer identifier until the deadline.
static void ip4_reass_unpin(embed_u8 *work)
{
    Ip4ReassIo *io = IP4_REASS_IO(work);
    Ip4ReassCtx *ctx = IP4_REASS_CTX(work);
    for (unsigned int i = 0u; i < IDEMIP_IP4_REASS_DATAGRAMS; i++)
    {
        Ip4ReassDatagram *row = IP4_REASS_DGRAM_AT(work, i);
        if ((row->state != (embed_u8)IDEMIP_IP4_REASS_RECLAIM && row->state != (embed_u8)IDEMIP_IP4_REASS_ABANDONED) ||
            row->frag_head == IP4_REASS_NONE)
        {
            continue;
        }
        Ip4ReassFrag *held = IP4_REASS_FRAG_AT(work, row->frag_head);
        io->desc = held->desc;
        io->len = held->len;
        io->index = (embed_u8)i;
        io->timed_out = row->timed_out;
        row->timed_out = EMBED_FALSE;
        row->frag_head = held->next;
        held->state = (embed_u8)IDEMIP_IP4_REASS_FREE;
        held->next = IP4_REASS_NONE;
        // The count is what ip4_reass_take reads to answer BUSY, so it is never let below zero. It
        // cannot reach here at zero - the entry just freed was counted when it was linked - and the
        // floor is not measured.
        if (ctx->held != 0u) // GCOVR_EXCL_BR_LINE
        {
            ctx->held--;
        }
        if (row->frag_head == IP4_REASS_NONE)
        {
            if (row->state == (embed_u8)IDEMIP_IP4_REASS_RECLAIM)
            {
                row->state = (embed_u8)IDEMIP_IP4_REASS_FREE;
            }
            row->first_frag = IP4_REASS_NONE;
            row->total_len = 0u;
        }
        io->status = IDEMIP_OK;
        return;
    }
    io->status = IDEMIP_BUSY; // no row is waiting to hand a descriptor back
}

// RFC 791 sec 3.2 step (19), "timer expires: flush all reassembly with this BUFID". One row per call,
// so RFC 1122 sec 3.3.2's "an ICMP Time Exceeded message sent to the source host (if fragment zero has
// been received)" can be built for each: the source and the fragment-zero mark are read out of the
// row before the flush clears it. BUSY once no row the clock has reached is left.
static void ip4_reass_expire(embed_u8 *work)
{
    Ip4ReassIo *io = IP4_REASS_IO(work);
    for (unsigned int i = 0u; i < IDEMIP_IP4_REASS_DATAGRAMS; i++)
    {
        Ip4ReassDatagram *row = IP4_REASS_DGRAM_AT(work, i);
        const embed_bool abandoned = (embed_bool)(row->state == (embed_u8)IDEMIP_IP4_REASS_ABANDONED);
        if (row->state != (embed_u8)IDEMIP_IP4_REASS_HOLDING && !abandoned)
        {
            continue;
        }
        if (!ip4_reass_reached(io->now_ms, row->deadline_ms))
        {
            continue;
        }
        // RFC 1122 sec 3.3.2 owes the Time Exceeded to a datagram the timer ran out on, which RFC 792
        // states as "If a host reassembling a fragmented datagram cannot complete the reassembly due
        // to missing fragments within its time limit it discards the datagram, and it may send a time
        // exceeded message". An abandoned row is not missing fragments - it was told
        // two different things about the same octets - so it is retired without an answer, which is
        // the disposition RFC 8200 sec 4.5 states for its IPv6 twin: "no ICMP error messages should
        // be sent". Its buffer identifier goes back here, and only here.
        io->src = abandoned ? 0u : row->src;
        io->frag_zero = (embed_bool)(!abandoned && row->first_frag != IP4_REASS_NONE);
        row->timed_out = (embed_bool)!abandoned;
        ip4_reass_flush(work, (embed_u8)i);
        io->state = (IdemIpIp4ReassState)row->state;
        io->index = (embed_u8)i;
        io->status = IDEMIP_OK;
        return;
    }
    io->status = IDEMIP_BUSY; // the sweep found nothing to time out
}

// --- the entries -----------------------------------------------------------

// The context and all three tables, zeroed, then the mark. The operand block is the caller's and is
// left as it stands.
void idemip_ip4_reass_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_IP4_REASS_OFF_CTX, .val = 0,
               .bytes = (embed_word)IDEMIP_IP4_REASS_BORROW - IDEMIP_IP4_REASS_OFF_CTX);
    IP4_REASS_CTX(work)->ready = IP4_REASS_READY;
    IP4_REASS_IO(work)->status = IDEMIP_OK;
}

void idemip_ip4_reass_hold(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4ReassIo *io = IP4_REASS_IO(work);
    io->status = IDEMIP_ERR;
    io->complete = EMBED_FALSE;
    io->total_len = 0;
    io->index = (embed_u8)IDEMIP_IP4_REASS_INDEX_NONE;
    io->state = IDEMIP_IP4_REASS_FREE;
    if (!ip4_reass_ready(work))
    {
        return;
    }
    ip4_reass_take(work);
}

void idemip_ip4_reass_reclaim(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4ReassIo *io = IP4_REASS_IO(work);
    io->status = IDEMIP_ERR;
    io->desc = 0;
    io->len = 0;
    io->timed_out = EMBED_FALSE;
    io->index = (embed_u8)IDEMIP_IP4_REASS_INDEX_NONE;
    if (!ip4_reass_ready(work))
    {
        return;
    }
    ip4_reass_unpin(work);
}

void idemip_ip4_reass_tick(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4ReassIo *io = IP4_REASS_IO(work);
    io->status = IDEMIP_ERR;
    io->index = (embed_u8)IDEMIP_IP4_REASS_INDEX_NONE;
    io->state = IDEMIP_IP4_REASS_FREE;
    io->src = 0u;
    io->frag_zero = EMBED_FALSE;
    if (!ip4_reass_ready(work))
    {
        return;
    }
    ip4_reass_expire(work);
}

void idemip_ip4_reass_wait(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4ReassIo *const io = IP4_REASS_IO(work);
    io->status = IDEMIP_ERR;
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (!ip4_reass_ready(work))
    {
        return;
    }
    for (unsigned int i = 0u; i < IDEMIP_IP4_REASS_DATAGRAMS; i++)
    {
        const Ip4ReassDatagram *const row = IP4_REASS_DGRAM_AT(work, i);
        if (row->state == (embed_u8)IDEMIP_IP4_REASS_RECLAIM)
        {
            io->until_ms = 0u;
        }
        else if (row->state != (embed_u8)IDEMIP_IP4_REASS_FREE)
        {
            io->until_ms = ms.sooner(io->until_ms, io->now_ms, row->deadline_ms);
        }
    }
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4
