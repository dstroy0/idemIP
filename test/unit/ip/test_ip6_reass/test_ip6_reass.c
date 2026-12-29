// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The storage suite for ip6_reass, modeled on test_phy. It tests the CONTRACT and nothing else:
//
//   1. the borrow is the caller's, so the suite declares it and passes it to every entry
//   2. every entry is called with a null borrow and must refuse
//   3. the borrow IS the instance, so two borrows share not one byte
//   4. a canary past IDEMIP_IP6_REASS_BORROW is intact after every case
//   5. the published offset map is ordered, aligned, and does not overlap
//   6. clear zeroes the regions, and a borrow no one cleared is refused
//
// No case here asserts what an entry reports once its RFC 8200 sec 4.5 logic exists, so none of them
// has to be inverted when it does.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/ip/ip6_reass.h"

#include "src/common_defines.h"
#include "src/ip/ipv6_defines.h"
#include "support/borrows.h"
#include "support/fill_bytes.h"
#include <unity.h>

// The borrow, the caller's. Two of them, because the borrow is the instance. A canary follows each
// so a write past the map is visible.
#define CANARY 0x5Au
#define WORK_A_BYTES ((embed_word)(IDEMIP_IP6_REASS_BORROW + 16))
static embed_u8 *work_a;
#define WORK_B_BYTES ((embed_word)(IDEMIP_IP6_REASS_BORROW + 16))
static embed_u8 *work_b;

// The span clear owns: the context and the three tables.
#define STATE_OFF ((embed_word)IDEMIP_IP6_REASS_OFF_CTX)
#define TABLE_OFF ((embed_word)IDEMIP_IP6_REASS_OFF_DATAGRAMS)
#define STATE_END ((embed_word)IDEMIP_IP6_REASS_OFF_END)

static void arm(embed_u8 *w, embed_word cap)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w, .val = 0, .bytes = cap);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w + IDEMIP_IP6_REASS_BORROW, .val = CANARY,
               .bytes = (embed_word)(cap - IDEMIP_IP6_REASS_BORROW));
}

static void check_canary(const embed_u8 *w, embed_word cap)
{
    for (embed_word i = IDEMIP_IP6_REASS_BORROW; i < cap; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, w[i], "a write landed past IDEMIP_IP6_REASS_BORROW");
    }
}

void setUp(void)
{
    idemip_test_borrow(&work_a, WORK_A_BYTES, idemip_owner_ip6_reass);
    idemip_test_borrow(&work_b, WORK_B_BYTES, idemip_owner_ip6_reass);
    arm(work_a, WORK_A_BYTES);
    arm(work_b, WORK_B_BYTES);
}

void tearDown(void)
{
    check_canary(work_a, WORK_A_BYTES);
    check_canary(work_b, WORK_B_BYTES);
}

// Every entry, in namespace order, so a new one added to Ip6ReassNs is added here too.
static void call_every_entry(embed_u8 *w)
{
    Ip6Reass.clear(w);
    Ip6Reass.input(w);
    Ip6Reass.reclaim(w);
    Ip6Reass.tick(w);
}

// --- the borrow --------------------------------------------------------------

// Nothing to report into, so nothing is written and nothing faults.
void test_every_entry_survives_a_null_borrow(void)
{
    call_every_entry(EMBED_NULL);
    TEST_PASS();
}

// The borrow IS the instance, and the operand block is in it, so two reassemblers share no byte at
// all. This is the property the whole storage model rests on.
void test_two_borrows_share_no_byte(void)
{
    Ip6Reass.clear(work_a);
    Ip6Reass.clear(work_b);

    IDEMIP_IP6_REASS_IO(work_a)->input_args.desc = 0x1111u;
    IDEMIP_IP6_REASS_IO(work_a)->input_args.now_ms = 1000u;
    IDEMIP_IP6_REASS_IO(work_b)->input_args.desc = 0x2222u;
    IDEMIP_IP6_REASS_IO(work_b)->input_args.now_ms = 2000u;

    TEST_ASSERT_EQUAL_HEX16(0x1111u, IDEMIP_IP6_REASS_IO(work_a)->input_args.desc);
    TEST_ASSERT_EQUAL_UINT32(1000u, IDEMIP_IP6_REASS_IO(work_a)->input_args.now_ms);
    TEST_ASSERT_EQUAL_HEX16(0x2222u, IDEMIP_IP6_REASS_IO(work_b)->input_args.desc);
    TEST_ASSERT_EQUAL_UINT32(2000u, IDEMIP_IP6_REASS_IO(work_b)->input_args.now_ms);
}

// A call on one borrow reaches no byte of another, clear included, which is the widest-reaching entry
// this module has.
void test_clear_on_one_borrow_leaves_the_other_untouched(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_b + STATE_OFF, .val = 0xC3, .bytes = STATE_END - STATE_OFF);
    IDEMIP_IP6_REASS_IO(work_b)->input_args.desc = 0x7777u;

    Ip6Reass.clear(work_a);

    for (embed_word i = STATE_OFF; i < STATE_END; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0xC3u, work_b[i], "clear on one borrow wrote into another");
    }
    TEST_ASSERT_EQUAL_HEX16(0x7777u, IDEMIP_IP6_REASS_IO(work_b)->input_args.desc);
}

// --- the published map -------------------------------------------------------

// The map is public so a reader can place every region without opening the .c. Each region starts
// where the one before it ends, so nothing overlaps and nothing is unreachable.
void test_the_published_offsets_are_ordered_and_do_not_overlap(void)
{
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_IP6_REASS_OFF_IO);
    TEST_ASSERT_TRUE_MESSAGE((embed_word)IDEMIP_IP6_REASS_OFF_CTX >= EMBED_SIZEOF(Ip6ReassIo),
                             "the context starts inside the operand block");
    TEST_ASSERT_TRUE_MESSAGE(TABLE_OFF >= (embed_word)IDEMIP_IP6_REASS_OFF_CTX,
                             "the datagram table starts before the context");
    TEST_ASSERT_EQUAL_UINT(TABLE_OFF +
                               ((embed_word)IDEMIP_IP6_REASS_DATAGRAMS << IDEMIP_IP6_REASS_DATAGRAM_ENTRY_SHIFT),
                           (embed_word)IDEMIP_IP6_REASS_OFF_FRAGS);
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_IP6_REASS_OFF_FRAGS +
                               ((embed_word)IDEMIP_IP6_REASS_FRAGS << IDEMIP_IP6_REASS_FRAG_ENTRY_SHIFT),
                           (embed_word)IDEMIP_IP6_REASS_OFF_HOLES);
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_IP6_REASS_OFF_HOLES +
                               ((embed_word)IDEMIP_IP6_REASS_HOLES << IDEMIP_IP6_REASS_HOLE_ENTRY_SHIFT),
                           STATE_END);
    TEST_ASSERT_TRUE_MESSAGE(STATE_END <= (embed_word)IDEMIP_IP6_REASS_BORROW,
                             "the map runs past IDEMIP_IP6_REASS_BORROW");
}

// Every table starts at the end of the region before it, so a misaligned offset would misalign the
// whole table behind it.
void test_every_published_offset_is_aligned(void)
{
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_IP6_REASS_OFF_CTX & (IDEMIP_ALIGN - 1u));
    TEST_ASSERT_EQUAL_UINT(0u, TABLE_OFF & (IDEMIP_ALIGN - 1u));
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_IP6_REASS_OFF_FRAGS & (IDEMIP_ALIGN - 1u));
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_IP6_REASS_OFF_HOLES & (IDEMIP_ALIGN - 1u));
}

// The operand block is reached at its published offset and nowhere else.
void test_the_io_macro_reaches_the_operand_block(void)
{
    TEST_ASSERT_EQUAL_PTR(work_a + IDEMIP_IP6_REASS_OFF_IO, (embed_u8 *)IDEMIP_IP6_REASS_IO(work_a));
    TEST_ASSERT_EQUAL_PTR(work_b + IDEMIP_IP6_REASS_OFF_IO, (embed_u8 *)IDEMIP_IP6_REASS_IO(work_b));
}

// --- clear -------------------------------------------------------------------

void test_clear_reports_ok(void)
{
    Ip6Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
}

// The three tables come out of clear zeroed whatever was in them, so no stale datagram, fragment or
// hole survives into the next use of the borrow.
void test_clear_zeroes_the_tables(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0xFF, .bytes = IDEMIP_IP6_REASS_BORROW);
    Ip6Reass.clear(work_a);
    for (embed_word i = TABLE_OFF; i < STATE_END; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0x00u, work_a[i], "clear left a table byte set");
    }
}

// The context comes out zeroed too, apart from the one octet ip6_reass.h says clear leaves as the
// mark that these bytes were cleared.
void test_clear_zeroes_the_context_apart_from_the_cleared_mark(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0xFF, .bytes = IDEMIP_IP6_REASS_BORROW);
    Ip6Reass.clear(work_a);
    embed_word set = 0;
    for (embed_word i = STATE_OFF; i < TABLE_OFF; i++)
    {
        if (work_a[i] != 0x00u)
        {
            set++;
        }
    }
    TEST_ASSERT_EQUAL_UINT_MESSAGE(EMBED_SIZEOF(embed_u32), set,
                                   "clear must zero the context apart from the cleared mark");
}

// The operand block is the caller's, so clear does not touch what the caller put there.
void test_clear_leaves_the_operand_block_alone(void)
{
    Ip6Reass.clear(work_a);
    IDEMIP_IP6_REASS_IO(work_a)->input_args.desc = 0x4242u;
    IDEMIP_IP6_REASS_IO(work_a)->tick_args.now_ms = 3u;
    Ip6Reass.clear(work_a);
    TEST_ASSERT_EQUAL_HEX16(0x4242u, IDEMIP_IP6_REASS_IO(work_a)->input_args.desc);
    TEST_ASSERT_EQUAL_UINT32(3u, IDEMIP_IP6_REASS_IO(work_a)->tick_args.now_ms);
}

// An entry is a function of its borrow alone, so clearing twice leaves the same bytes as clearing
// once.
void test_clear_is_idempotent(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0xFF, .bytes = IDEMIP_IP6_REASS_BORROW);
    Ip6Reass.clear(work_a);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = work_b, .src = work_a, .bytes = IDEMIP_IP6_REASS_BORROW);
    Ip6Reass.clear(work_a);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(work_b + STATE_OFF, work_a + STATE_OFF, STATE_END - STATE_OFF);
}

// A borrow no one cleared is not this module's, so every entry that reads the tables refuses it
// rather than reading whatever the caller's memory held.
void test_an_uncleared_borrow_is_refused(void)
{
    Ip6Reass.input(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_REASS_IO(work_a)->status);
    Ip6Reass.reclaim(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_REASS_IO(work_a)->status);
    Ip6Reass.tick(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_REASS_IO(work_a)->status);
}

// Clearing one borrow does not make another one cleared: the mark is in the borrow, not in the
// module.
void test_clearing_one_borrow_does_not_ready_the_other(void)
{
    Ip6Reass.clear(work_a);
    Ip6Reass.tick(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_REASS_IO(work_b)->status);
}

// --- the contract's own constants --------------------------------------------

// Every index a result member carries is one octet, so no table may be as wide as the value that
// means "none of them".
void test_none_is_outside_every_table(void)
{
    TEST_ASSERT_TRUE(IDEMIP_IP6_REASS_DATAGRAMS < IDEMIP_IP6_REASS_NONE);
    TEST_ASSERT_TRUE(IDEMIP_IP6_REASS_FRAGS < IDEMIP_IP6_REASS_NONE);
    TEST_ASSERT_TRUE(IDEMIP_IP6_REASS_HOLES < IDEMIP_IP6_REASS_NONE);
}

// RFC 8200 sec 4.5: "If insufficient fragments are received to complete reassembly of a packet within
// 60 seconds of the reception of the first-arriving fragment of that packet, reassembly of that packet
// must be abandoned". Held in milliseconds, so the tick needs no conversion.
void test_the_reassembly_bound_is_the_rfc_8200_sixty_seconds(void)
{
    TEST_ASSERT_EQUAL_UINT32(60000u, IDEMIP_IP6_REASS_MAXAGE_MS);
}

// =============================================================================
// The behavior suite: RFC 8200 sec 4.5
// =============================================================================
// Section 4.5 prints figures and one formula, and no numeric packet dumps, so there is no wire vector
// in it to copy. Every case below either drives the formula the section prints, or asserts a property
// the section's own text states, quoted at the case.

#define A_SRC 0x20u
#define A_DST 0x30u
#define B_SRC 0x21u

static embed_u8 addr_a_src[IDEMIP_IP6_ADDR_LEN];
static embed_u8 addr_a_dst[IDEMIP_IP6_ADDR_LEN];
static embed_u8 addr_b_src[IDEMIP_IP6_ADDR_LEN];

// One fragment packet, built where a test can hand its address to input. The reassembler reads a held fragment again
// when the last one arrives, so each build takes the next buffer of the ring. The cap spans the widest RFC 8200 sec 3
// Payload Length plus the fixed header, which the cases driving the 65,535 bound of sec 4.5 need in full.
#define PKT_CAP (IDEMIP_IPV6_HDR_LEN + 65536u)
#define PKT_SLOTS (IDEMIP_IP6_REASS_FRAGS + 2u)
static embed_u8 g_pkts[PKT_SLOTS][PKT_CAP];
static embed_word g_slot;
static embed_u8 *pkt = g_pkts[0];

// Where the whole packet goes, with a canary after the longest one, and the room that the reassembler is told of.
#define WHOLE_CANARY 2048u
#define WHOLE_MARK 0x5Au
static embed_u8 g_whole[PKT_CAP + WHOLE_CANARY];
#define ROOM_ALL ((embed_word)((EMBED_WORD_BITS > 16) ? PKT_CAP : 0xFFFFu)) // the room that a word can count
static embed_word g_room = ROOM_ALL;

// The octet at one place in the Fragmentable Part, so a fragment at the wrong place does not compare equal.
static embed_u8 octet_at(embed_word place)
{
    // Explicit cast narrows the value to one octet, which is the pattern.
    return (embed_u8)(0xA0u + (place ^ (place >> 8)));
}

static void fill_addr(embed_u8 *a, embed_u8 tag)
{
    mmgr_buf_zero(a, IDEMIP_IP6_ADDR_LEN);
    a[0] = 0xFEu;
    a[1] = 0x80u;
    a[IDEMIP_IP6_ADDR_LEN - 1] = tag;
}

// An IPv6 header, ext octets of per-fragment Destination Options, a sec 4.5 Fragment header, and data
// octets of fragment data. Returns the octets written; the Fragment header sits at 40 + ext.
typedef struct
{
    const embed_u8 *src;
    const embed_u8 *dst;
    embed_u32 ident;
    embed_u16 off;
    int more;
    embed_u8 nh;
    embed_word ext;
    embed_word data;
} BuildFragArgs;

static embed_word build_frag_ctx(const BuildFragArgs *args)
{
    g_slot = (embed_word)((g_slot + 1u) % PKT_SLOTS);
    pkt = g_pkts[g_slot];
    fill_long(pkt, 0u, PKT_CAP);
    IdemIpIp6BuildArgs a;
    a.src = args->src;
    a.dst = args->dst;
    a.flow_label = 0u;
    a.traffic_class = 0u;
    a.hop_limit = 64u;
    a.payload_len = (embed_u16)(args->ext + IDEMIP_IP6_FRAG_HDR_LEN + args->data);
    a.next_hdr = (args->ext != 0u) ? IDEMIP_IP6_NH_DSTOPTS : IDEMIP_IP6_NH_FRAGMENT;
    idemip_ip6_build(pkt, &a);
    if (args->ext != 0u)
    {
        pkt[IDEMIP_IPV6_HDR_LEN + IDEMIP_IP6_EXT_OFF_NEXT_HDR] = IDEMIP_IP6_NH_FRAGMENT;
        pkt[IDEMIP_IPV6_HDR_LEN + IDEMIP_IP6_EXT_OFF_LEN] = (embed_u8)((args->ext >> 3) - 1u);
    }
    idemip_ip6_frag_build(pkt + IDEMIP_IPV6_HDR_LEN + args->ext, args->nh, args->off,
                          args->more ? EMBED_TRUE : EMBED_FALSE, args->ident);
    for (embed_word i = 0; i < args->data; i++)
    {
        pkt[IDEMIP_IPV6_HDR_LEN + args->ext + IDEMIP_IP6_FRAG_HDR_LEN + i] = octet_at((embed_word)args->off + i);
    }
    return (embed_word)(IDEMIP_IPV6_HDR_LEN + args->ext + IDEMIP_IP6_FRAG_HDR_LEN + args->data);
}

#define build_frag(...) EMBED_CALL(build_frag_ctx, BuildFragArgs, __VA_ARGS__)

static void feed(embed_u8 *w, embed_word len, embed_word frag_hdr, embed_u32 now, embed_u16 desc)
{
    IDEMIP_IP6_REASS_IO(w)->input_args.pkt = pkt;
    IDEMIP_IP6_REASS_IO(w)->input_args.len = len;
    IDEMIP_IP6_REASS_IO(w)->input_args.frag_hdr = frag_hdr;
    IDEMIP_IP6_REASS_IO(w)->input_args.now_ms = now;
    IDEMIP_IP6_REASS_IO(w)->input_args.desc = desc;
    fill_long(g_whole, WHOLE_MARK, EMBED_SIZEOF(g_whole));
    IDEMIP_IP6_REASS_IO(w)->input_args.whole = g_whole;
    IDEMIP_IP6_REASS_IO(w)->input_args.whole_cap = g_room;
    Ip6Reass.input(w);
}

// The packet at g_whole: @p ext octets of Per-Fragment headers, @p next_hdr after them, @p part octets of Fragmentable
// Part, and no octet after that.
static void check_whole(embed_word ext, embed_u8 next_hdr, embed_word part)
{
    const embed_word start = IDEMIP_IPV6_HDR_LEN + ext;
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_VERSION, idemip_ip6_version(g_whole));
    TEST_ASSERT_EQUAL_UINT(ext + part, idemip_ip6_payload_len(g_whole));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(addr_a_src, idemip_ip6_src(g_whole), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(addr_a_dst, idemip_ip6_dst(g_whole), IDEMIP_IP6_ADDR_LEN);
    const embed_u8 last =
        (ext != 0u) ? g_whole[IDEMIP_IPV6_HDR_LEN + IDEMIP_IP6_EXT_OFF_NEXT_HDR] : idemip_ip6_next_hdr(g_whole);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(next_hdr, last, "the last Per-Fragment header still names the Fragment header");
    for (embed_word i = 0u; i < part; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(octet_at(i), g_whole[start + i], "an octet is not at its place");
    }
    const embed_u32 end = (embed_u32)start + (embed_u32)part;
    for (embed_u32 i = end; i < EMBED_SIZEOF(g_whole) && i < end + 64u; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(WHOLE_MARK, g_whole[i], "a write went past the packet");
    }
}

// A fragment with no per-fragment extension headers, which is where the Fragment header then sits.
typedef struct
{
    embed_u8 *w;
    embed_u32 ident;
    embed_u16 off;
    int more;
    embed_u8 nh;
    embed_word data;
    embed_u32 now;
    embed_u16 desc;
} FeedPlainArgs;

static void feed_plain_ctx(const FeedPlainArgs *args)
{
    embed_word len = build_frag(addr_a_src, addr_a_dst, args->ident, args->off, args->more, args->nh, 0u, args->data);
    feed(args->w, len, IDEMIP_IPV6_HDR_LEN, args->now, args->desc);
}

#define feed_plain(...) EMBED_CALL(feed_plain_ctx, FeedPlainArgs, __VA_ARGS__)

static void ready(void)
{
    g_room = ROOM_ALL;
    fill_addr(addr_a_src, A_SRC);
    fill_addr(addr_a_dst, A_DST);
    fill_addr(addr_b_src, B_SRC);
    Ip6Reass.clear(work_a);
}

static void tick_at(embed_u8 *w, embed_u32 now)
{
    IDEMIP_IP6_REASS_IO(w)->tick_args.now_ms = now;
    Ip6Reass.tick(w);
}

// The next pinned descriptor of a packet that is done.
static IdemIpStatus reclaim_one(embed_u8 *w)
{
    Ip6Reass.reclaim(w);
    return IDEMIP_IP6_REASS_IO(w)->status;
}

// --- the whole datagram ------------------------------------------------------

// RFC 8200 sec 4.5: "If the fragment is a whole datagram (that is, both the Fragment Offset field and
// the M flag are zero), then it does not need any further reassembly".
void test_a_whole_datagram_completes_on_arrival(void)
{
    ready();
    feed_plain(work_a, 0x11223344u, 0u, 0, IDEMIP_IP6_NH_UDP, 16u, 1000u, 7u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_NONE, IDEMIP_IP6_REASS_IO(work_a)->err);
    TEST_ASSERT_TRUE(IDEMIP_IP6_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_IP6_REASS_IO(work_a)->frag_count);
    TEST_ASSERT_EQUAL_UINT16(16u, IDEMIP_IP6_REASS_IO(work_a)->total_len);
    check_whole(0u, IDEMIP_IP6_NH_UDP, 16u);
}

// sec 4.5: "The Next Header field of the last header of the Per-Fragment headers is obtained from the
// Next Header field of the first fragment's Fragment header."
void test_the_next_header_is_the_offset_zero_fragments(void)
{
    ready();
    feed_plain(work_a, 1u, 0u, 0, IDEMIP_IP6_NH_TCP, 8u, 1000u, 1u);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_NH_TCP, IDEMIP_IP6_REASS_IO(work_a)->next_hdr);
}

// sec 4.5: "The Next Header values in the Fragment headers of different fragments of the same original
// packet may differ. Only the value from the Offset zero fragment packet is used for reassembly."
void test_a_later_fragments_next_header_is_ignored(void)
{
    ready();
    feed_plain(work_a, 2u, 8u, 0, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    feed_plain(work_a, 2u, 0u, 1, IDEMIP_IP6_NH_TCP, 8u, 1001u, 2u);
    TEST_ASSERT_TRUE(IDEMIP_IP6_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_NH_TCP, IDEMIP_IP6_REASS_IO(work_a)->next_hdr);
    check_whole(0u, IDEMIP_IP6_NH_TCP, 16u);
}

// --- the hole list, RFC 815 sec 3 --------------------------------------------

void test_two_fragments_in_order_reassemble(void)
{
    ready();
    feed_plain(work_a, 3u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_FALSE(IDEMIP_IP6_REASS_IO(work_a)->complete);
    feed_plain(work_a, 3u, 8u, 0, IDEMIP_IP6_NH_UDP, 8u, 1001u, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_TRUE(IDEMIP_IP6_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_UINT8(2u, IDEMIP_IP6_REASS_IO(work_a)->frag_count);
    TEST_ASSERT_EQUAL_UINT16(16u, IDEMIP_IP6_REASS_IO(work_a)->total_len);
}

// RFC 815 sec 3 steps two and three skip a hole the arriving fragment does not reach: "if
// fragment.first is greater than hole.last, go to step one" and "if fragment.last is less than
// hole.first, go to step one". Both are read here, and so is what step four does to a hole that is
// not at the head of the list: the fragments below leave three holes at one point, and the one that
// goes is the middle.
void test_a_hole_is_taken_out_of_the_middle_of_the_list(void)
{
    if (IDEMIP_IP6_REASS_FRAGS < 8u)
    {
        TEST_IGNORE_MESSAGE("the build holds fewer fragments than the case needs");
    }
    ready();

    // 8..15, which breaks the opening hole into 0..7 and 16..infinity.
    feed_plain(work_a, 3u, 8u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_FALSE(IDEMIP_IP6_REASS_IO(work_a)->complete);

    // 48..55, which steps over 0..7 - step two - and splits 16..infinity into 16..47 and 56..infinity.
    feed_plain(work_a, 3u, 48u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_FALSE(IDEMIP_IP6_REASS_IO(work_a)->complete);

    // 16..47, which steps over 0..7, covers 16..47 whole and stops before 56..infinity - step three.
    // The hole it covers is the middle of the three.
    feed_plain(work_a, 3u, 16u, 1, IDEMIP_IP6_NH_UDP, 32u, 1000u, 3u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IP6_REASS_IO(work_a)->complete, "the datagram completed with 0..7 missing");

    // The last fragment at 56..63, which covers the trailing hole whole and fixes the length at 64.
    feed_plain(work_a, 3u, 56u, 0, IDEMIP_IP6_NH_UDP, 8u, 1000u, 4u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_FALSE(IDEMIP_IP6_REASS_IO(work_a)->complete);

    // 0..7 is all that is left, and it completes the datagram at the length the last fragment fixed.
    feed_plain(work_a, 3u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 5u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IP6_REASS_IO(work_a)->complete, "the hole list did not empty");
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(64u, IDEMIP_IP6_REASS_IO(work_a)->total_len,
                                     "the reassembled length is the one the last fragment fixed");
    check_whole(0u, IDEMIP_IP6_NH_UDP, 64u);
}

// RFC 815 sec 3 reassembles "from any number of fragments arriving in any order", so the last fragment
// first leaves the head of the datagram as the one hole.
void test_two_fragments_out_of_order_reassemble(void)
{
    ready();
    feed_plain(work_a, 4u, 8u, 0, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_FALSE(IDEMIP_IP6_REASS_IO(work_a)->complete);
    feed_plain(work_a, 4u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1001u, 2u);
    TEST_ASSERT_TRUE(IDEMIP_IP6_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_UINT16(16u, IDEMIP_IP6_REASS_IO(work_a)->total_len);
}

// RFC 815 sec 3 steps five and six together: the arriving fragment "can lie in the middle of an
// existing hole, breaking the hole in half and leaving a smaller hole at each end". The middle
// fragment then closes both.
void test_a_fragment_splits_a_hole_in_two(void)
{
    if (IDEMIP_IP6_REASS_FRAGS < 8u)
    {
        TEST_IGNORE_MESSAGE("the build holds fewer fragments than the case needs");
    }
    ready();
    feed_plain(work_a, 5u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
    feed_plain(work_a, 5u, 32u, 0, IDEMIP_IP6_NH_UDP, 8u, 1001u, 2u);
    TEST_ASSERT_FALSE(IDEMIP_IP6_REASS_IO(work_a)->complete);
    // one hole, [8, 31]. This fragment lands in the middle of it and leaves [8, 15] and [24, 31].
    feed_plain(work_a, 5u, 16u, 1, IDEMIP_IP6_NH_UDP, 8u, 1002u, 3u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_FALSE(IDEMIP_IP6_REASS_IO(work_a)->complete);
    feed_plain(work_a, 5u, 8u, 1, IDEMIP_IP6_NH_UDP, 8u, 1003u, 4u);
    TEST_ASSERT_FALSE(IDEMIP_IP6_REASS_IO(work_a)->complete);
    feed_plain(work_a, 5u, 24u, 1, IDEMIP_IP6_NH_UDP, 8u, 1004u, 5u);
    TEST_ASSERT_TRUE(IDEMIP_IP6_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_UINT8(5u, IDEMIP_IP6_REASS_IO(work_a)->frag_count);
    TEST_ASSERT_EQUAL_UINT16(40u, IDEMIP_IP6_REASS_IO(work_a)->total_len);
}

// RFC 815 sec 3 step eight: the datagram is complete only when "the hole descriptor list is now
// empty", so a gap in the middle keeps it open however many fragments have landed.
void test_a_gap_keeps_the_datagram_open(void)
{
    ready();
    feed_plain(work_a, 6u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
    feed_plain(work_a, 6u, 16u, 0, IDEMIP_IP6_NH_UDP, 8u, 1001u, 2u);
    TEST_ASSERT_FALSE(IDEMIP_IP6_REASS_IO(work_a)->complete);
    tick_at(work_a, 1002u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_IP6_REASS_IO(work_a)->status);
}

// RFC 815 sec 3 step six's reason for testing more fragments: the hole "which reaches from the last
// octet of the buffer to infinity can be discarded". A last fragment carrying no data still fixes
// that end.
void test_a_zero_length_last_fragment_closes_the_datagram(void)
{
    ready();
    feed_plain(work_a, 7u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
    TEST_ASSERT_FALSE(IDEMIP_IP6_REASS_IO(work_a)->complete);
    feed_plain(work_a, 7u, 8u, 0, IDEMIP_IP6_NH_UDP, 0u, 1001u, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_TRUE(IDEMIP_IP6_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_UINT16(8u, IDEMIP_IP6_REASS_IO(work_a)->total_len);
    check_whole(0u, IDEMIP_IP6_NH_UDP, 8u);
}

// --- the sec 4.5 Payload Length formula --------------------------------------

// sec 4.5: "PL.orig = PL.first - FL.first - 8 + (8 * FO.last) + FL.last". The per-fragment headers of
// the offset-zero fragment are the whole of PL.first - FL.first - 8, and sec 4.5 allows the later
// fragments to carry different ones, so the formula is driven with eight octets of Destination Options
// in front of the first fragment's Fragment header and none in front of the last.
void test_the_reassembled_payload_length_is_the_sec_4_5_formula(void)
{
    ready();
    embed_word len = build_frag(addr_a_src, addr_a_dst, 8u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 8u);
    embed_u16 pl_first = idemip_ip6_payload_len(pkt);
    embed_u16 fl_first = 8u;
    feed(work_a, len, IDEMIP_IPV6_HDR_LEN + 8u, 1000u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);

    embed_u16 fo_last = 1u; // the Fragment Offset field, in 8-octet units
    embed_u16 fl_last = 16u;
    feed_plain(work_a, 8u, (embed_u16)(fo_last * 8u), 0, IDEMIP_IP6_NH_UDP, fl_last, 1001u, 2u);
    TEST_ASSERT_TRUE(IDEMIP_IP6_REASS_IO(work_a)->complete);

    embed_u16 pl_orig = (embed_u16)(pl_first - fl_first - 8u + (8u * fo_last) + fl_last);
    TEST_ASSERT_EQUAL_UINT16(pl_orig, IDEMIP_IP6_REASS_IO(work_a)->total_len);
    TEST_ASSERT_EQUAL_UINT16(32u, IDEMIP_IP6_REASS_IO(work_a)->total_len);
    check_whole(8u, IDEMIP_IP6_NH_UDP, 24u);
}

// The same formula with no per-fragment extension headers, where PL.first - FL.first - 8 is zero and
// the reassembled Payload Length is the Fragmentable Part alone.
void test_the_payload_length_of_a_headerless_reassembly_is_the_fragmentable_part(void)
{
    ready();
    feed_plain(work_a, 9u, 0u, 1, IDEMIP_IP6_NH_UDP, 24u, 1000u, 1u);
    feed_plain(work_a, 9u, 24u, 0, IDEMIP_IP6_NH_UDP, 8u, 1001u, 2u);
    TEST_ASSERT_TRUE(IDEMIP_IP6_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_UINT16(32u, IDEMIP_IP6_REASS_IO(work_a)->total_len);
}

// --- sec 4.5's error conditions ----------------------------------------------

// sec 4.5: "If the length of a fragment ... is not a multiple of 8 octets and the M flag of that
// fragment is 1, then that fragment must be discarded and an ICMP Parameter Problem, Code 0, message
// should be sent to the source of the fragment, pointing to the Payload Length field".
void test_a_short_fragment_with_more_set_is_a_payload_length_problem(void)
{
    ready();
    feed_plain(work_a, 10u, 0u, 1, IDEMIP_IP6_NH_UDP, 12u, 1000u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_PAYLOAD_LEN, IDEMIP_IP6_REASS_IO(work_a)->err);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_REASS_NONE, IDEMIP_IP6_REASS_IO(work_a)->datagram);
}

// sec 4.5: "Each complete fragment, except possibly the last ('rightmost') one, is an integer multiple
// of 8 octets long", and the error condition above names only the M flag of 1. A last fragment of
// twelve octets is therefore taken.
void test_a_short_last_fragment_is_taken(void)
{
    ready();
    feed_plain(work_a, 11u, 0u, 0, IDEMIP_IP6_NH_UDP, 12u, 1000u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_NONE, IDEMIP_IP6_REASS_IO(work_a)->err);
    TEST_ASSERT_TRUE(IDEMIP_IP6_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_UINT16(12u, IDEMIP_IP6_REASS_IO(work_a)->total_len);
}

// sec 4.5: "If the length and offset of a fragment are such that the Payload Length of the packet
// reassembled from that fragment would exceed 65,535 octets, then that fragment must be discarded and
// an ICMP Parameter Problem, Code 0, message should be sent ... pointing to the Fragment Offset field".
// The widest Fragment Offset the 13-bit field carries is 8191, which is 65528 octets, so eight octets
// of data behind it already pass 65535.
void test_an_offset_and_length_past_the_payload_field_is_a_fragment_offset_problem(void)
{
    ready();
    feed_plain(work_a, 12u, 65528u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_FRAG_OFFSET, IDEMIP_IP6_REASS_IO(work_a)->err);
}

// The same bullet, where the offset-zero fragment's per-fragment headers are what pushes the
// reassembled Payload Length past 65,535: the formula adds PL.first - FL.first - 8 to the offset and
// length of every later fragment. 16 octets of Destination Options plus 65520 of offset and 8 of data
// is 65544, past the field, while the offset and length alone are 65528 and inside it.
void test_the_per_fragment_headers_count_toward_the_sixty_five_thousand_bound(void)
{
    ready();
    embed_word len = build_frag(addr_a_src, addr_a_dst, 13u, 0u, 1, IDEMIP_IP6_NH_UDP, 16u, 8u);
    feed(work_a, len, IDEMIP_IPV6_HDR_LEN + 16u, 1000u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    feed_plain(work_a, 13u, 65520u, 0, IDEMIP_IP6_NH_UDP, 8u, 1001u, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_FRAG_OFFSET, IDEMIP_IP6_REASS_IO(work_a)->err);
}

// The same offset and length behind an offset-zero fragment carrying no per-fragment headers reaches
// exactly 65528 and is taken, so the refusal above is the headers and not the offset.
void test_the_same_offset_without_per_fragment_headers_is_taken(void)
{
#if EMBED_WORD_BITS > 16
    ready();
    feed_plain(work_a, 33u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    feed_plain(work_a, 33u, 65520u, 0, IDEMIP_IP6_NH_UDP, 8u, 1001u, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_NONE, IDEMIP_IP6_REASS_IO(work_a)->err);
#else
    TEST_IGNORE_MESSAGE("no room of a word of 16 bits has the length of this packet");
#endif
}

// The same bullet once more, on the offset-zero fragment. A fragment at a high offset that arrives before it is
// measured against nothing but the field. 24 octets of Destination Options and a Fragmentable Part that ends at 65512
// are 65536, so it is the offset-zero fragment that is discarded. sec 4.5 discards "that fragment" and not the packet.
void test_a_first_fragment_that_takes_the_packet_past_the_payload_field_is_discarded(void)
{
#if EMBED_WORD_BITS > 16
    ready();
    feed_plain(work_a, 34u, 65504u, 0, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);

    embed_word len = build_frag(addr_a_src, addr_a_dst, 34u, 0u, 1, IDEMIP_IP6_NH_UDP, 24u, 65496u);
    feed(work_a, len, IDEMIP_IPV6_HDR_LEN + 24u, 1001u, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_FRAG_OFFSET, IDEMIP_IP6_REASS_IO(work_a)->err);
    TEST_ASSERT_FALSE(IDEMIP_IP6_REASS_IO(work_a)->complete);

    // The packet stands, so a first fragment that fits completes it.
    len = build_frag(addr_a_src, addr_a_dst, 34u, 0u, 1, IDEMIP_IP6_NH_UDP, 16u, 65496u);
    feed(work_a, len, IDEMIP_IPV6_HDR_LEN + 16u, 1002u, 3u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    feed_plain(work_a, 34u, 65496u, 1, IDEMIP_IP6_NH_UDP, 8u, 1003u, 4u);
    TEST_ASSERT_TRUE(IDEMIP_IP6_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_UINT8(3u, IDEMIP_IP6_REASS_IO(work_a)->frag_count);
    check_whole(16u, IDEMIP_IP6_NH_UDP, 65512u);
#else
    TEST_IGNORE_MESSAGE("no room of a word of 16 bits has the length of this packet");
#endif
}

// RFC 8200 sec 5 lets a node limit the packet that it puts together, at 1500 octets or more. One at the limit
// completes. One octet more is abandoned in each order of arrival, with no message, and no octet of it is written.
void test_a_packet_longer_than_the_room_is_abandoned(void)
{
    // This fragment ends at 65552 octets of the packet, and the low 16 bits of that length are less than the room.
    ready();
    g_room = 1500u;
    feed_plain(work_a, 36u, 65504u, 0, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_REASS_IO(work_a)->status);
    for (int turn = 0; turn < 2; turn++)
    {
        for (embed_word over = 0u; over < 2u; over++)
        {
            ready();
            g_room = 1500u;
            for (int step = 0; step < 2; step++)
            {
                const embed_bool first = (embed_bool)(step == turn);
                const embed_word len =
                    first ? build_frag(addr_a_src, addr_a_dst, 36u, 0u, 1, IDEMIP_IP6_NH_UDP, 16u, 1400u)
                          : build_frag(addr_a_src, addr_a_dst, 36u, 1400u, 0, IDEMIP_IP6_NH_UDP, 0u, 44u + over);
                feed(work_a, len, IDEMIP_IPV6_HDR_LEN + (first ? 16u : 0u), 1000u, (embed_u16)step);
                TEST_ASSERT_EQUAL_INT((over != 0u && step == 1) ? IDEMIP_ERR : IDEMIP_OK,
                                      IDEMIP_IP6_REASS_IO(work_a)->status);
            }
            TEST_ASSERT_EQUAL(over == 0u, IDEMIP_IP6_REASS_IO(work_a)->complete);
            TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_NONE, IDEMIP_IP6_REASS_IO(work_a)->err);
            if (over == 0u)
            {
                check_whole(16u, IDEMIP_IP6_NH_UDP, 1444u);
                continue;
            }
            TEST_ASSERT_EQUAL_HEX8_MESSAGE(WHOLE_MARK, g_whole[0], "a packet with no room was written");
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
            TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, reclaim_one(work_a));
        }
    }
}

// A first fragment that has no data, and a second one with longer Per-Fragment headers. The headers of the whole are
// those of the second, so its length is the one that the room must have.
void test_the_room_is_measured_with_the_headers_that_are_written(void)
{
    ready();
    g_room = 1500u;
    feed_plain(work_a, 37u, 0u, 1, IDEMIP_IP6_NH_NONE, 0u, 1000u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    feed_plain(work_a, 37u, 8u, 0, IDEMIP_IP6_NH_NONE, 1392u, 1000u, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    const embed_word len = build_frag(addr_a_src, addr_a_dst, 37u, 0u, 1, IDEMIP_IP6_NH_NONE, 1024u, 8u);
    feed(work_a, len, IDEMIP_IPV6_HDR_LEN + 1024u, 1000u, 3u);
    for (embed_u32 i = (embed_u32)g_room; i < EMBED_SIZEOF(g_whole); i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(WHOLE_MARK, g_whole[i], "a write went past the room of the caller");
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_FALSE(IDEMIP_IP6_REASS_IO(work_a)->complete);
}

// A caller with no buffer has room for no packet.
void test_an_input_with_no_buffer_is_refused(void)
{
    ready();
    const embed_word len = build_frag(addr_a_src, addr_a_dst, 38u, 0u, 1, IDEMIP_IP6_NH_UDP, 0u, 8u);
    IDEMIP_IP6_REASS_IO(work_a)->input_args = (Ip6ReassInputArgs){
        .pkt = pkt, .len = len, .frag_hdr = IDEMIP_IPV6_HDR_LEN, .whole = EMBED_NULL, .whole_cap = 1500u};
    Ip6Reass.input(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, reclaim_one(work_a), "a refused fragment stayed pinned");
}

// The same three fragments with eight octets of Destination Options instead of twenty-four reach
// exactly 65520 and reassemble, so the refusal above is the total and not the shape.
void test_a_completed_packet_at_the_payload_field_is_taken(void)
{
#if EMBED_WORD_BITS > 16
    ready();
    feed_plain(work_a, 35u, 65504u, 0, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
    embed_word len = build_frag(addr_a_src, addr_a_dst, 35u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 65496u);
    feed(work_a, len, IDEMIP_IPV6_HDR_LEN + 8u, 1001u, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    feed_plain(work_a, 35u, 65496u, 1, IDEMIP_IP6_NH_UDP, 8u, 1002u, 3u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_TRUE(IDEMIP_IP6_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_UINT16(65520u, IDEMIP_IP6_REASS_IO(work_a)->total_len);
    check_whole(8u, IDEMIP_IP6_NH_UDP, 65512u);
#else
    TEST_IGNORE_MESSAGE("no room of a word of 16 bits has the length of this packet");
#endif
}

// sec 4.5: "If the first fragment does not include all headers through an Upper-Layer header, then
// that fragment should be discarded and an ICMP Parameter Problem, Code 3, message should be sent to
// the source of the fragment, with the Pointer field set to zero." Here the Fragment header names TCP
// and carries not one octet of it.
//
// RFC 8504 sec 5.2: "if the first fragment does not include all headers through an upper-layer header, then that
// fragment SHOULD be discarded and an ICMP Parameter Problem, Code 3, message SHOULD be sent to the source of the
// fragment, with the Pointer field set to zero."
//
// RFC 7112 sec 5: "SHOULD discard the packet and SHOULD send an ICMPv6 error message to the source address of the
// offending packet"
void test_a_first_fragment_without_its_upper_layer_header_is_a_header_chain_problem(void)
{
    ready();
    feed_plain(work_a, 14u, 0u, 1, IDEMIP_IP6_NH_TCP, 0u, 1000u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_HEADER_CHAIN, IDEMIP_IP6_REASS_IO(work_a)->err);
}

// The same bullet where the chain does not end inside the fragment: the Destination Options header
// behind the Fragment header claims 32 octets and only 8 are there.
void test_a_first_fragment_whose_chain_runs_off_the_end_is_a_header_chain_problem(void)
{
    ready();
    embed_word len = build_frag(addr_a_src, addr_a_dst, 15u, 0u, 1, IDEMIP_IP6_NH_DSTOPTS, 0u, 8u);
    pkt[IDEMIP_IPV6_HDR_LEN + IDEMIP_IP6_FRAG_HDR_LEN + IDEMIP_IP6_EXT_OFF_NEXT_HDR] = IDEMIP_IP6_NH_TCP;
    pkt[IDEMIP_IPV6_HDR_LEN + IDEMIP_IP6_FRAG_HDR_LEN + IDEMIP_IP6_EXT_OFF_LEN] = 3u; // 32 octets
    feed(work_a, len, IDEMIP_IPV6_HDR_LEN, 1000u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_HEADER_CHAIN, IDEMIP_IP6_REASS_IO(work_a)->err);
}

// sec 4.7 makes a chain that ends in No Next Header legal, so an offset-zero fragment with no
// upper-layer header at all is not the error above.
void test_a_first_fragment_ending_in_no_next_header_is_taken(void)
{
    ready();
    feed_plain(work_a, 16u, 0u, 1, IDEMIP_IP6_NH_NONE, 8u, 1000u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_NONE, IDEMIP_IP6_REASS_IO(work_a)->err);
}

// The offset-zero fragment is the only one sec 4.5 requires the headers of, so a fragment at a
// nonzero offset whose data begins with nothing recognizable is taken.
void test_a_later_fragment_needs_no_upper_layer_header(void)
{
    ready();
    feed_plain(work_a, 17u, 8u, 1, IDEMIP_IP6_NH_TCP, 0u, 1000u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_NONE, IDEMIP_IP6_REASS_IO(work_a)->err);
}

// The places of this unit have 16 bits. A caller can have a longer buffer, and a header past them is no fragment.
void test_a_fragment_header_past_the_places_of_the_unit_is_refused(void)
{
#if EMBED_WORD_BITS > 16
    ready();
    feed(work_a, 70000u, 0xFFF8u, 0u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_REASS_IO(work_a)->status);
#else
    TEST_IGNORE_MESSAGE("a word of 16 bits has no such length");
#endif
}

// sec 4.5: "If any of the fragments being reassembled overlap with any other fragments being
// reassembled for the same packet, reassembly of that packet must be abandoned and all the fragments
// that have been received for that packet must be discarded, and no ICMP error messages should be
// sent."
//
// RFC 8504 sec 5.1: "if one or more of its constituent fragments is determined to be an overlapping fragment, the
// entire datagram (and any constituent fragments) MUST be silently discarded."
// RFC 8504 sec 5.7.1: "The rules in [RFC8200] and [RFC5722] MUST be followed for packet fragmentation and reassembly."
// RFC 8200 sec B: "the entire datagram (and any constituent fragments) must be silently discarded."
void test_overlapping_fragments_abandon_the_packet(void)
{
    ready();
    feed_plain(work_a, 18u, 0u, 1, IDEMIP_IP6_NH_UDP, 16u, 1000u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    embed_u8 d = IDEMIP_IP6_REASS_IO(work_a)->datagram;
    feed_plain(work_a, 18u, 8u, 0, IDEMIP_IP6_NH_UDP, 16u, 1001u, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_OVERLAP, IDEMIP_IP6_REASS_IO(work_a)->err);
    TEST_ASSERT_EQUAL_UINT8(d, IDEMIP_IP6_REASS_IO(work_a)->datagram);
    // the fragment already received gives its descriptor back at once
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_IP6_REASS_IO(work_a)->frag_count);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_HEX16(1u, IDEMIP_IP6_REASS_IO(work_a)->desc);
    TEST_ASSERT_FALSE(IDEMIP_IP6_REASS_IO(work_a)->timed_out);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, reclaim_one(work_a));
}

// RFC 815 sec 3 step six creates the hole behind a fragment only if "fragment.more fragments is
// true", which discards "that hole descriptor which reaches from the last octet of the buffer to
// infinity". A hole whose last is finite was cut by a fragment lying beyond it, so a last fragment
// landing inside one leaves octets still missing.
//
// RFC 8200 sec 4.5 computes the Payload Length from "the length and offset of the last fragment", so
// a fragment held past the end this one fixes cannot belong to the same packet: the reassembly is
// abandoned rather than declared complete. Without this the datagram completes with the octets
// between them never received, and the stack delivers a packet containing bytes it never got.
void test_a_last_fragment_does_not_complete_a_packet_with_data_beyond_it(void)
{
    ready();
    // 1000..1096, so the hole list becomes [0, 999] and [1096, infinity).
    feed_plain(work_a, 40u, 1000u, 1, IDEMIP_IP6_NH_UDP, 96u, 1000u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    embed_u8 d = IDEMIP_IP6_REASS_IO(work_a)->datagram;

    // 0..8, so the first hole becomes [8, 999] - finite, because 1000..1096 cut it.
    feed_plain(work_a, 40u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1001u, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_FALSE(IDEMIP_IP6_REASS_IO(work_a)->complete);

    // 8..16 with the M flag clear. It starts where the hole starts and ends inside it, so RFC 815
    // step six with the M test alone puts nothing back and the hole [8, 999] is dropped whole.
    feed_plain(work_a, 40u, 8u, 0, IDEMIP_IP6_NH_UDP, 8u, 1002u, 3u);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IP6_REASS_IO(work_a)->complete,
                              "octets 16 through 999 were never received, and the packet was completed");
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_OVERLAP, IDEMIP_IP6_REASS_IO(work_a)->err);
    TEST_ASSERT_EQUAL_UINT8(d, IDEMIP_IP6_REASS_IO(work_a)->datagram);
    // every fragment already received gives its descriptor back
    TEST_ASSERT_EQUAL_UINT8(2u, IDEMIP_IP6_REASS_IO(work_a)->frag_count);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, reclaim_one(work_a));
}

// The same rule the other way round: the end is fixed, so a fragment arriving past it is the same
// contradiction.
void test_a_fragment_past_the_end_a_last_fragment_fixed_abandons_the_packet(void)
{
    ready();
    feed_plain(work_a, 41u, 8u, 0, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_FALSE(IDEMIP_IP6_REASS_IO(work_a)->complete);

    feed_plain(work_a, 41u, 64u, 1, IDEMIP_IP6_NH_UDP, 8u, 1001u, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_OVERLAP, IDEMIP_IP6_REASS_IO(work_a)->err);
}

// Two last fragments naming different ends cannot both be the sec 4.5 "last fragment packet".
void test_two_last_fragments_naming_different_ends_abandon_the_packet(void)
{
    ready();
    feed_plain(work_a, 42u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
    feed_plain(work_a, 42u, 8u, 0, IDEMIP_IP6_NH_UDP, 8u, 1001u, 2u);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IP6_REASS_IO(work_a)->complete, "0 through 16 arrived whole");

    ready();
    feed_plain(work_a, 43u, 8u, 0, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    feed_plain(work_a, 43u, 24u, 0, IDEMIP_IP6_NH_UDP, 8u, 1001u, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_OVERLAP, IDEMIP_IP6_REASS_IO(work_a)->err);
}

// RFC 8200 sec 4.5: "If the fragment is a whole datagram (that is, both the Fragment Offset field and
// the M flag are zero), then it does not need any further reassembly and should be processed as a
// fully reassembled packet ... Any other fragments that match this packet (i.e., the same IPv6 Source
// Address, IPv6 Destination Address, and Fragment Identification) should be processed independently."
//
// RFC 6946 is why this matters: an attacker who guesses a reassembly's {Source, Destination,
// Identification} sends one atomic fragment, and if it were filed into that reassembly it would either
// overlap the offset-zero fragment already held and abandon the whole packet, or displace it.
//
// RFC 6946 sec 4: "MUST process that packet in isolation from any other packets/fragments, even if such
// packets/fragments contain the same set {IPv6 Source Address, IPv6 Destination Address, Fragment Identification}." RFC
// 6946 sec 4: "such fragments MUST NOT be discarded upon receipt of the 'colliding' IPv6 atomic fragment, since IPv6
// atomic fragments MUST NOT interfere with 'normal' fragmented traffic."
void test_an_atomic_fragment_is_processed_independently_of_a_reassembly_it_matches(void)
{
    ready();
    feed_plain(work_a, 44u, 0u, 1, IDEMIP_IP6_NH_UDP, 1000u, 1000u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_FALSE(IDEMIP_IP6_REASS_IO(work_a)->complete);
    embed_u8 held = IDEMIP_IP6_REASS_IO(work_a)->datagram;

    // The same {src, dst, ident}, offset zero, M zero: a whole datagram of its own.
    feed_plain(work_a, 44u, 0u, 0, IDEMIP_IP6_NH_UDP, 8u, 1001u, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IP6_REASS_IO(work_a)->complete, "a whole datagram needs no further reassembly");
    TEST_ASSERT_NOT_EQUAL_UINT8_MESSAGE(held, IDEMIP_IP6_REASS_IO(work_a)->datagram,
                                        "the atomic fragment was filed into the reassembly it matched");

    // The reassembly it shares a key with is untouched: the one descriptor that comes back is that of the atomic
    // fragment, and the rest of the other packet still completes it.
    check_whole(0u, IDEMIP_IP6_NH_UDP, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_HEX16(2u, IDEMIP_IP6_REASS_IO(work_a)->desc);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, reclaim_one(work_a));
    feed_plain(work_a, 44u, 1000u, 0, IDEMIP_IP6_NH_UDP, 8u, 1002u, 3u);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IP6_REASS_IO(work_a)->complete,
                             "the atomic fragment disturbed the reassembly it matched");
    TEST_ASSERT_EQUAL_UINT8(held, IDEMIP_IP6_REASS_IO(work_a)->datagram);
    check_whole(0u, IDEMIP_IP6_NH_UDP, 1008u);
}

// RFC 5722 sec 4: the overlap discards "the entire datagram (and any constituent fragments,
// including those not yet received)", so a later fragment bearing the poisoned key is discarded and
// must not open a fresh reassembly for the same datagram.
//
// RFC 8200 sec B: "the entire datagram (and any constituent fragments) must be silently discarded."
void test_an_abandoned_packet_takes_no_more_fragments(void)
{
    ready();
    feed_plain(work_a, 19u, 0u, 1, IDEMIP_IP6_NH_UDP, 16u, 1000u, 1u);
    feed_plain(work_a, 19u, 8u, 1, IDEMIP_IP6_NH_UDP, 16u, 1001u, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_OVERLAP, IDEMIP_IP6_REASS_IO(work_a)->err);

    // A fragment that would have completed a replacement datagram is dropped instead.
    feed_plain(work_a, 19u, 32u, 1, IDEMIP_IP6_NH_UDP, 8u, 1002u, 3u);
    TEST_ASSERT_NOT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status,
                                      "a fragment of a poisoned key opened a fresh reassembly");
    TEST_ASSERT_FALSE(IDEMIP_IP6_REASS_IO(work_a)->complete);

    // And the offset-zero fragment of a replacement cannot restart it either.
    feed_plain(work_a, 19u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1003u, 4u);
    TEST_ASSERT_NOT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_FALSE(IDEMIP_IP6_REASS_IO(work_a)->complete);

    // The descriptor goes back at once, and the key stays until the deadline.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, reclaim_one(work_a));
    feed_plain(work_a, 19u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1004u, 5u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_REASS_IO(work_a)->status);
    tick_at(work_a, 1000u + IDEMIP_IP6_REASS_MAXAGE_MS);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_NONE, IDEMIP_IP6_REASS_IO(work_a)->err);
    feed_plain(work_a, 19u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 70000u, 6u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status, "the key stayed past the deadline");
}

// RFC 815 sec 3 has one hole for a packet and at most one more for each fragment that it holds, which is the count that
// the hole table has. A packet that is given up has no hole, so the fragments of the next ones find each hole they
// need.
void test_a_packet_that_is_given_up_keeps_no_hole(void)
{
    ready();
    for (embed_u32 round = 0u; round < IDEMIP_IP6_REASS_DATAGRAMS - 1u; round++)
    {
        for (embed_u32 i = 0u; i < IDEMIP_IP6_REASS_FRAGS; i++)
        {
            feed_plain(work_a, 500u + round, (embed_u16)(8u + i * 16u), 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, (embed_u16)i);
            TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status, "a fragment found no hole");
        }
        // Octets 8 to 23, of which the row holds the first half.
        feed_plain(work_a, 500u + round, 8u, 1, IDEMIP_IP6_NH_UDP, 16u, 1000u, 90u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_OVERLAP, IDEMIP_IP6_REASS_IO(work_a)->err);
        for (embed_u32 i = 0u; i < IDEMIP_IP6_REASS_FRAGS; i++)
        {
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
        }
        TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, reclaim_one(work_a));
    }
    for (embed_u32 i = 0u; i < IDEMIP_IP6_REASS_FRAGS; i++)
    {
        feed_plain(work_a, 600u, (embed_u16)(8u + i * 16u), 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, (embed_u16)i);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status, "a fragment found no hole");
    }
}

// sec 4.5's overlap bullet says "no ICMP error messages should be sent", so the sweep that finds an
// abandoned packet owes nothing, unlike the one that finds a timed-out packet.
void test_an_abandoned_packet_owes_no_icmp(void)
{
    ready();
    feed_plain(work_a, 20u, 0u, 1, IDEMIP_IP6_NH_UDP, 16u, 1000u, 1u);
    feed_plain(work_a, 20u, 8u, 1, IDEMIP_IP6_NH_UDP, 16u, 1001u, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_OVERLAP, IDEMIP_IP6_REASS_IO(work_a)->err);
    tick_at(work_a, 1002u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_IP6_REASS_IO(work_a)->status);
    tick_at(work_a, 1000u + IDEMIP_IP6_REASS_MAXAGE_MS);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_NONE, IDEMIP_IP6_REASS_IO(work_a)->err);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IP6_REASS_IO(work_a)->timed_out, "an overlapped packet owes a Time Exceeded");
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, reclaim_one(work_a));
}

// sec 4.5: "Instead of treating these exact duplicate fragments as overlapping fragments, an
// implementation may choose to detect this case and drop exact duplicate fragments while keeping the
// other fragments belonging to the same packet." A network that duplicates a packet delivers the
// same fragment twice, so taking that exception is what keeps reassembly working under duplication.
void test_an_exact_duplicate_is_dropped_and_the_packet_kept(void)
{
    ready();
    feed_plain(work_a, 21u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
    embed_u8 d = IDEMIP_IP6_REASS_IO(work_a)->datagram;
    feed_plain(work_a, 21u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1001u, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_NONE, IDEMIP_IP6_REASS_IO(work_a)->err);
    // the packet is untouched, so the fragment that follows completes it
    feed_plain(work_a, 21u, 8u, 0, IDEMIP_IP6_NH_UDP, 8u, 1002u, 3u);
    TEST_ASSERT_TRUE(IDEMIP_IP6_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_UINT8(d, IDEMIP_IP6_REASS_IO(work_a)->datagram);
    TEST_ASSERT_EQUAL_UINT8(2u, IDEMIP_IP6_REASS_IO(work_a)->frag_count);
}

// A fragment at a held fragment's offset with a different length is not an exact duplicate, so sec
// 4.5's overlap rule takes it rather than the duplicate exception.
void test_the_same_offset_with_a_different_length_overlaps(void)
{
    ready();
    feed_plain(work_a, 22u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
    feed_plain(work_a, 22u, 0u, 1, IDEMIP_IP6_NH_UDP, 16u, 1001u, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_OVERLAP, IDEMIP_IP6_REASS_IO(work_a)->err);
}

// --- the sec 4.5 key --------------------------------------------------------

// sec 4.5: "An original packet is reassembled only from fragment packets that have the same Source
// Address, Destination Address, and Fragment Identification."
void test_a_different_identification_is_a_different_packet(void)
{
    ready();
    feed_plain(work_a, 23u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
    embed_u8 d = IDEMIP_IP6_REASS_IO(work_a)->datagram;
    feed_plain(work_a, 24u, 8u, 0, IDEMIP_IP6_NH_UDP, 8u, 1001u, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_NOT_EQUAL_UINT8(d, IDEMIP_IP6_REASS_IO(work_a)->datagram);
    TEST_ASSERT_FALSE(IDEMIP_IP6_REASS_IO(work_a)->complete);
}

void test_a_different_source_address_is_a_different_packet(void)
{
    ready();
    feed_plain(work_a, 25u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
    embed_u8 d = IDEMIP_IP6_REASS_IO(work_a)->datagram;
    embed_word len = build_frag(addr_b_src, addr_a_dst, 25u, 8u, 0, IDEMIP_IP6_NH_UDP, 0u, 8u);
    feed(work_a, len, IDEMIP_IPV6_HDR_LEN, 1001u, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_NOT_EQUAL_UINT8(d, IDEMIP_IP6_REASS_IO(work_a)->datagram);
    TEST_ASSERT_FALSE(IDEMIP_IP6_REASS_IO(work_a)->complete);
}

void test_a_different_destination_address_is_a_different_packet(void)
{
    ready();
    feed_plain(work_a, 26u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
    embed_u8 d = IDEMIP_IP6_REASS_IO(work_a)->datagram;
    embed_word len = build_frag(addr_a_src, addr_b_src, 26u, 8u, 0, IDEMIP_IP6_NH_UDP, 0u, 8u);
    feed(work_a, len, IDEMIP_IPV6_HDR_LEN, 1001u, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_NOT_EQUAL_UINT8(d, IDEMIP_IP6_REASS_IO(work_a)->datagram);
    TEST_ASSERT_FALSE(IDEMIP_IP6_REASS_IO(work_a)->complete);
}

// sec 4.5, on a whole datagram: "Any other fragments that match this packet (i.e., the same IPv6
// Source Address, IPv6 Destination Address, and Fragment Identification) should be processed
// independently."
void test_a_completed_packet_takes_no_more_fragments(void)
{
    ready();
    feed_plain(work_a, 27u, 0u, 0, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
    TEST_ASSERT_TRUE(IDEMIP_IP6_REASS_IO(work_a)->complete);
    embed_u8 d = IDEMIP_IP6_REASS_IO(work_a)->datagram;
    feed_plain(work_a, 27u, 8u, 1, IDEMIP_IP6_NH_UDP, 8u, 1001u, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_NOT_EQUAL_UINT8(d, IDEMIP_IP6_REASS_IO(work_a)->datagram);
}

// --- the descriptors come back ------------------------------------------------

// Each fragment's "relative position in Fragmentable Part is computed from its Fragment Offset value" (sec 4.5), so the
// packet and the descriptors are in that order whatever the order of arrival was.
void test_the_whole_packet_and_its_descriptors_are_in_offset_order(void)
{
    ready();
    feed_plain(work_a, 28u, 16u, 0, IDEMIP_IP6_NH_UDP, 5u, 1000u, 0x33u);
    feed_plain(work_a, 28u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1001u, 0x11u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, reclaim_one(work_a), "an open packet gave a descriptor back");
    feed_plain(work_a, 28u, 8u, 1, IDEMIP_IP6_NH_UDP, 8u, 1002u, 0x22u);
    TEST_ASSERT_TRUE(IDEMIP_IP6_REASS_IO(work_a)->complete);
    check_whole(0u, IDEMIP_IP6_NH_UDP, 21u);
    const embed_u8 d = IDEMIP_IP6_REASS_IO(work_a)->datagram;

    static const embed_u16 descs[3] = {0x11u, 0x22u, 0x33u};
    static const embed_u16 lens[3] = {8u, 8u, 5u};
    for (embed_word i = 0u; i < 3u; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
        TEST_ASSERT_EQUAL_HEX16(descs[i], IDEMIP_IP6_REASS_IO(work_a)->desc);
        TEST_ASSERT_EQUAL_UINT16(lens[i], IDEMIP_IP6_REASS_IO(work_a)->len);
        TEST_ASSERT_EQUAL_UINT8(d, IDEMIP_IP6_REASS_IO(work_a)->datagram);
        TEST_ASSERT_FALSE(IDEMIP_IP6_REASS_IO(work_a)->timed_out);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_REASS_NONE, IDEMIP_IP6_REASS_IO(work_a)->datagram);
}

// "Only those headers in the Offset zero fragment packet are retained" (sec 4.5). Two headers of eight octets are ahead
// of the first Fragment header, and the last one of them gets its Next Header. The other fragment has none.
void test_the_whole_packet_has_the_headers_of_the_first_fragment(void)
{
    ready();
    feed_plain(work_a, 30u, 8u, 0, IDEMIP_IP6_NH_TCP, 8u, 1000u, 1u);
    const embed_word len = build_frag(addr_a_src, addr_a_dst, 30u, 0u, 1, IDEMIP_IP6_NH_UDP, 16u, 8u);
    pkt[IDEMIP_IP6_OFF_NEXT_HDR] = IDEMIP_IP6_NH_HOPOPT;
    pkt[IDEMIP_IPV6_HDR_LEN + IDEMIP_IP6_EXT_OFF_NEXT_HDR] = IDEMIP_IP6_NH_DSTOPTS;
    pkt[IDEMIP_IPV6_HDR_LEN + IDEMIP_IP6_EXT_OFF_LEN] = 0u;
    pkt[IDEMIP_IPV6_HDR_LEN + 8u + IDEMIP_IP6_EXT_OFF_NEXT_HDR] = IDEMIP_IP6_NH_FRAGMENT;
    pkt[IDEMIP_IPV6_HDR_LEN + 8u + IDEMIP_IP6_EXT_OFF_LEN] = 0u;
    feed(work_a, len, IDEMIP_IPV6_HDR_LEN + 16u, 1001u, 2u);
    TEST_ASSERT_TRUE(IDEMIP_IP6_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_NH_HOPOPT, idemip_ip6_next_hdr(g_whole));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_NH_UDP, g_whole[IDEMIP_IPV6_HDR_LEN + 8u + IDEMIP_IP6_EXT_OFF_NEXT_HDR]);
    check_whole(16u, IDEMIP_IP6_NH_DSTOPTS, 16u);
}

// A packet that is done gives its fragment entries and its hole descriptors back, so the tables come
// round again however many packets have passed through them.
void test_completed_packets_give_their_entries_back(void)
{
    ready();
    for (embed_u32 round = 0; round < 4u; round++)
    {
        feed_plain(work_a, 40u + round, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
        feed_plain(work_a, 40u + round, 16u, 0, IDEMIP_IP6_NH_UDP, 8u, 1001u, 2u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
        feed_plain(work_a, 40u + round, 8u, 1, IDEMIP_IP6_NH_UDP, 8u, 1002u, 3u);
        TEST_ASSERT_TRUE(IDEMIP_IP6_REASS_IO(work_a)->complete);
        for (embed_u32 i = 0u; i < 3u; i++)
        {
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
        }
        TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, reclaim_one(work_a));
    }
}

// --- the sec 4.5 sixty-second bound ------------------------------------------

// sec 4.5: "If insufficient fragments are received to complete reassembly of a packet within 60
// seconds of the reception of the first-arriving fragment of that packet, reassembly of that packet
// must be abandoned ... If the first fragment (i.e., the one with a Fragment Offset of zero) has been
// received, an ICMP Time Exceeded -- Fragment Reassembly Time Exceeded message should be sent".
void test_a_timed_out_packet_with_its_first_fragment_is_answered_with_time_exceeded(void)
{
    ready();
    feed_plain(work_a, 50u, 16u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 8u);
    feed_plain(work_a, 50u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 9u);
    embed_u8 d = IDEMIP_IP6_REASS_IO(work_a)->datagram;
    tick_at(work_a, 1000u + IDEMIP_IP6_REASS_MAXAGE_MS);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(d, IDEMIP_IP6_REASS_IO(work_a)->datagram);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_TIMEOUT, IDEMIP_IP6_REASS_IO(work_a)->err);
    TEST_ASSERT_EQUAL_UINT8(2u, IDEMIP_IP6_REASS_IO(work_a)->frag_count);
    // the first fragment comes back first and marked, and the other one after it is not
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_HEX16(9u, IDEMIP_IP6_REASS_IO(work_a)->desc);
    TEST_ASSERT_TRUE(IDEMIP_IP6_REASS_IO(work_a)->timed_out);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_HEX16(8u, IDEMIP_IP6_REASS_IO(work_a)->desc);
    TEST_ASSERT_FALSE(IDEMIP_IP6_REASS_IO(work_a)->timed_out);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, reclaim_one(work_a));
}

// One millisecond inside the bound is not past it.
void test_a_sweep_inside_the_bound_expires_nothing(void)
{
    ready();
    feed_plain(work_a, 51u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
    tick_at(work_a, 1000u + IDEMIP_IP6_REASS_MAXAGE_MS - 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_REASS_NONE, IDEMIP_IP6_REASS_IO(work_a)->datagram);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_NONE, IDEMIP_IP6_REASS_IO(work_a)->err);
}

// The bound runs from "the reception of the first-arriving fragment of that packet", so a later
// fragment does not push it out.
void test_the_bound_runs_from_the_first_arriving_fragment(void)
{
    ready();
    feed_plain(work_a, 52u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
    feed_plain(work_a, 52u, 16u, 0, IDEMIP_IP6_NH_UDP, 8u, 30000u, 2u);
    tick_at(work_a, 1000u + IDEMIP_IP6_REASS_MAXAGE_MS - 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_IP6_REASS_IO(work_a)->status);
    tick_at(work_a, 1000u + IDEMIP_IP6_REASS_MAXAGE_MS);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_TIMEOUT, IDEMIP_IP6_REASS_IO(work_a)->err);
}

// sec 4.5 owes the Time Exceeded only "If the first fragment (i.e., the one with a Fragment Offset of
// zero) has been received", so a packet that never got one is dropped silently.
void test_a_timed_out_packet_without_its_first_fragment_owes_no_icmp(void)
{
    ready();
    feed_plain(work_a, 53u, 8u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
    embed_u8 d = IDEMIP_IP6_REASS_IO(work_a)->datagram;
    tick_at(work_a, 1000u + IDEMIP_IP6_REASS_MAXAGE_MS);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(d, IDEMIP_IP6_REASS_IO(work_a)->datagram);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_NONE, IDEMIP_IP6_REASS_IO(work_a)->err);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_FALSE(IDEMIP_IP6_REASS_IO(work_a)->timed_out);
}

// RFC 8200 sec 4.5 owes the Time Exceeded "If insufficient fragments are received to complete reassembly", and a packet
// that reassembled is not that. It has no timer, and its descriptors carry no mark.
void test_a_reassembled_packet_does_not_time_out(void)
{
    ready();
    feed_plain(work_a, 55u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
    feed_plain(work_a, 55u, 8u, 0, IDEMIP_IP6_NH_UDP, 8u, 1000u, 2u);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IP6_REASS_IO(work_a)->complete, "the two fragments did not complete it");

    tick_at(work_a, 1000u + IDEMIP_IP6_REASS_MAXAGE_MS);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_NONE, IDEMIP_IP6_REASS_IO(work_a)->err);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_FALSE(IDEMIP_IP6_REASS_IO(work_a)->timed_out);
}

// sec 4.5's Fragment header sits behind the per-fragment headers, and the Payload Length counts both.
// A Payload Length that does not reach the end of the header the caller pointed at describes a packet
// that cannot hold the one it names, whatever the buffer behind it holds.
void test_a_payload_length_short_of_the_fragment_header_is_refused(void)
{
    ready();
    // Eight octets of per-fragment Destination Options ahead of the Fragment header.
    embed_word len = build_frag(addr_a_src, addr_a_dst, 56u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 8u);
    // The Payload Length is 8 + 8 + 8; eight is short of the options and the header together.
    idemip_ip6_set_payload_len(pkt, 8u);
    feed(work_a, len, IDEMIP_IPV6_HDR_LEN + 8u, 1000u, 1u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IP6_REASS_IO(work_a)->status,
                                  "a Payload Length short of the Fragment header was read");
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_NONE, IDEMIP_IP6_REASS_IO(work_a)->err);
}

// A timed-out packet takes no more fragments: its reassembly is abandoned, so a matching fragment
// starts a new one.
void test_a_timed_out_packet_takes_no_more_fragments(void)
{
    ready();
    feed_plain(work_a, 54u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
    embed_u8 d = IDEMIP_IP6_REASS_IO(work_a)->datagram;
    tick_at(work_a, 1000u + IDEMIP_IP6_REASS_MAXAGE_MS);
    feed_plain(work_a, 54u, 8u, 0, IDEMIP_IP6_NH_UDP, 8u, 61001u, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_NOT_EQUAL_UINT8(d, IDEMIP_IP6_REASS_IO(work_a)->datagram);
    TEST_ASSERT_FALSE(IDEMIP_IP6_REASS_IO(work_a)->complete);
}

// The sweep ends one packet for each call, so a caller that repeats it until BUSY reaches every one.
void test_a_sweep_names_each_expired_packet_in_turn(void)
{
    ready();
    feed_plain(work_a, 61u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
    feed_plain(work_a, 62u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 2u);
    feed_plain(work_a, 63u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 3u);
    for (embed_u8 i = 0u; i < 3u; i++)
    {
        tick_at(work_a, 1000u + IDEMIP_IP6_REASS_MAXAGE_MS);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
        TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_TIMEOUT, IDEMIP_IP6_REASS_IO(work_a)->err);
        TEST_ASSERT_EQUAL_UINT8(i, IDEMIP_IP6_REASS_IO(work_a)->datagram);
    }
    tick_at(work_a, 1000u + IDEMIP_IP6_REASS_MAXAGE_MS);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_IP6_REASS_IO(work_a)->status);
    for (embed_u8 i = 0u; i < 3u; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
        TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IP6_REASS_IO(work_a)->timed_out, "each packet owes a Time Exceeded of its own");
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, reclaim_one(work_a));
}

// The millisecond clock wraps at 2^32, so a deadline stamped just before the wrap lands just after
// it. The sec 4.5 bound is still 60 seconds across the seam.
void test_the_bound_holds_across_a_clock_wrap(void)
{
    ready();
    embed_u32 first = 0xFFFFFFFFu - 1000u; // the deadline lands 59000 ms past the wrap
    feed_plain(work_a, 55u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, first, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    tick_at(work_a, first + IDEMIP_IP6_REASS_MAXAGE_MS - 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_IP6_REASS_IO(work_a)->status);
    tick_at(work_a, first + IDEMIP_IP6_REASS_MAXAGE_MS);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_TIMEOUT, IDEMIP_IP6_REASS_IO(work_a)->err);
}

// A sweep that has nothing to age reports so.
void test_a_sweep_of_an_empty_table_is_busy(void)
{
    ready();
    tick_at(work_a, 12345u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_REASS_NONE, IDEMIP_IP6_REASS_IO(work_a)->datagram);
}

// --- the tables are full -----------------------------------------------------

// A table with no free entry is BUSY, not ERR: an entry frees when a packet is done, so the same
// fragment lands on a later tick.
void test_a_full_datagram_table_reports_busy(void)
{
    if (IDEMIP_IP6_REASS_FRAGS < 8u)
    {
        TEST_IGNORE_MESSAGE("the build holds fewer fragments than the case needs");
    }
    ready();
    for (embed_u32 i = 0; i < IDEMIP_IP6_REASS_DATAGRAMS; i++)
    {
        feed_plain(work_a, 100u + i, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, (embed_u16)i);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    }
    feed_plain(work_a, 200u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 99u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_REASS_NONE, IDEMIP_IP6_REASS_IO(work_a)->datagram);
}

// The same fragment lands once a packet is done, which is what BUSY promised.
void test_a_busy_fragment_lands_after_a_reclaim(void)
{
    ready();
    for (embed_u32 i = 0; i < IDEMIP_IP6_REASS_DATAGRAMS; i++)
    {
        feed_plain(work_a, 100u + i, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, (embed_u16)i);
    }
    feed_plain(work_a, 200u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 99u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_IP6_REASS_IO(work_a)->status);
    tick_at(work_a, 1000u + IDEMIP_IP6_REASS_MAXAGE_MS);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    feed_plain(work_a, 200u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 99u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_IP6_REASS_IO(work_a)->datagram);
}

// A fragment table with no free entry is BUSY too, and the fragments it already holds are untouched.
void test_a_full_fragment_table_reports_busy(void)
{
    ready();
    for (embed_u32 i = 0; i < IDEMIP_IP6_REASS_FRAGS; i++)
    {
        feed_plain(work_a, 300u, (embed_u16)(i * 8u), 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, (embed_u16)i);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    }
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_REASS_FRAGS, IDEMIP_IP6_REASS_IO(work_a)->frag_count);
    feed_plain(work_a, 300u, (embed_u16)(IDEMIP_IP6_REASS_FRAGS * 8u), 0, IDEMIP_IP6_NH_UDP, 8u, 1000u, 77u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_IP6_REASS_IO(work_a)->status);
}

// A refused fragment takes no entry with it. Every one of the four refusals below is a full datagram
// table, so if one leaked a fragment entry the three free ones would be gone and the four fragments
// added after the reclaim could not all land.
void test_a_busy_input_leaks_no_fragment_entry(void)
{
    if (IDEMIP_IP6_REASS_FRAGS < 8u)
    {
        TEST_IGNORE_MESSAGE("the build holds fewer fragments than the case needs");
    }
    ready();
    for (embed_u32 i = 0; i < IDEMIP_IP6_REASS_DATAGRAMS; i++)
    {
        feed_plain(work_a, 100u + i, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, (embed_u16)i);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    }
    for (embed_u32 i = 0; i < 4u; i++)
    {
        feed_plain(work_a, 400u + i, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 88u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_IP6_REASS_IO(work_a)->status);
    }
    tick_at(work_a, 1000u + IDEMIP_IP6_REASS_MAXAGE_MS);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    for (embed_u32 i = 1u; i <= 4u; i++)
    {
        feed_plain(work_a, 101u, (embed_u16)(i * 8u), 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, (embed_u16)i);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    }
    TEST_ASSERT_EQUAL_UINT8(5u, IDEMIP_IP6_REASS_IO(work_a)->frag_count);
}

// --- what input refuses outright ---------------------------------------------

// The Fragment header the caller names must lie behind the fixed header of sec 3 and wholly inside the
// packet, or there is nothing to read the sec 4.5 fields from.
void test_a_fragment_header_outside_the_packet_is_refused(void)
{
    ready();
    embed_word len = build_frag(addr_a_src, addr_a_dst, 60u, 0u, 1, IDEMIP_IP6_NH_UDP, 0u, 8u);
    feed(work_a, len, (embed_word)(len - 4u), 1000u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_NONE, IDEMIP_IP6_REASS_IO(work_a)->err);
    feed(work_a, len, IDEMIP_IPV6_HDR_LEN - 8u, 1000u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_REASS_IO(work_a)->status);
}

// sec 3's Payload Length is "the rest of the packet following this IPv6 header", so a field naming
// more octets than the buffer holds is refused rather than read past.
void test_a_payload_length_past_the_buffer_is_refused(void)
{
    ready();
    embed_word len = build_frag(addr_a_src, addr_a_dst, 61u, 0u, 1, IDEMIP_IP6_NH_UDP, 0u, 8u);
    idemip_ip6_set_payload_len(pkt, (embed_u16)(len - IDEMIP_IPV6_HDR_LEN + 8u));
    feed(work_a, len, IDEMIP_IPV6_HDR_LEN, 1000u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_NONE, IDEMIP_IP6_REASS_IO(work_a)->err);
}

// A packet shorter than the forty octets of sec 3 carries no addresses to key on.
void test_a_packet_shorter_than_the_fixed_header_is_refused(void)
{
    ready();
    embed_word len = build_frag(addr_a_src, addr_a_dst, 62u, 0u, 1, IDEMIP_IP6_NH_UDP, 0u, 8u);
    (void)len;
    feed(work_a, IDEMIP_IPV6_HDR_LEN - 1u, IDEMIP_IPV6_HDR_LEN, 1000u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_REASS_IO(work_a)->status);
}

// A null packet has no header at all.
void test_a_null_packet_is_refused(void)
{
    ready();
    IDEMIP_IP6_REASS_IO(work_a)->input_args.pkt = EMBED_NULL;
    IDEMIP_IP6_REASS_IO(work_a)->input_args.len = 64u;
    IDEMIP_IP6_REASS_IO(work_a)->input_args.frag_hdr = IDEMIP_IPV6_HDR_LEN;
    Ip6Reass.input(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_REASS_IO(work_a)->status);
}

// --- two borrows -------------------------------------------------------------

// The borrow IS the reassembler, so the same fragments filed into two of them reach two independent
// sets of tables.
void test_two_borrows_reassemble_independently(void)
{
    ready();
    Ip6Reass.clear(work_b);
    feed_plain(work_a, 70u, 0u, 1, IDEMIP_IP6_NH_UDP, 8u, 1000u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_FALSE(IDEMIP_IP6_REASS_IO(work_a)->complete);

    embed_word len = build_frag(addr_a_src, addr_a_dst, 70u, 8u, 0, IDEMIP_IP6_NH_UDP, 0u, 8u);
    feed(work_b, len, IDEMIP_IPV6_HDR_LEN, 1000u, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_b)->status);
    TEST_ASSERT_FALSE(IDEMIP_IP6_REASS_IO(work_b)->complete);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_IP6_REASS_IO(work_b)->frag_count);

    // borrow a still holds only its own fragment, and its sweep ages only its own datagram
    tick_at(work_a, 1000u + IDEMIP_IP6_REASS_MAXAGE_MS);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    tick_at(work_b, 1000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_IP6_REASS_IO(work_b)->status);
}

// --- the ECN field, RFC 3168 sec 5.3 -------------------------------------------

// Eight octets at @p off, whose Traffic Class has a DSCP and this ECN codepoint.
static void feed_ecn(embed_u16 off, int more, embed_u8 ecn, embed_u16 desc)
{
    const embed_u8 octet = (embed_u8)(0xB8u | ecn);
    const embed_word len = build_frag(addr_a_src, addr_a_dst, 90u, off, more, IDEMIP_IP6_NH_UDP, 0u, 8u);
    pkt[0] = (embed_u8)(0x60u | (octet >> 4));
    pkt[1] = (embed_u8)(octet << 4);
    feed(work_a, len, IDEMIP_IPV6_HDR_LEN, 1000u, desc);
}

// RFC 3168 sec 5.3, over each pair of codepoints in the two orders. "The IPv4 TOS octet corresponds to the Traffic
// Class octet in IPv6" (sec 5), so the rule is that of IPv4: CE on one fragment gives CE, and CE with Not-ECT is
// dropped.
//
// RFC 3168 sec 5.3: "Reassembly of a fragmented packet MUST NOT lose indications of congestion."
// RFC 3168 sec 5.3: "if any fragment of an IP packet to be reassembled has the CE codepoint set, then one of two
// actions MUST be taken:"
// RFC 3168 sec 5.3: "this MUST NOT occur if any of the other fragments contributing to this reassembly carries the
// Not-ECT codepoint."
// RFC 3168 sec 5.3: "Reassembly of a fragmented packet MUST NOT change the ECN codepoint when all of the fragments
// carry the same codepoint."
void test_rfc3168_the_ecn_field_of_two_fragments(void)
{
    const Ip6ReassIo *const io = IDEMIP_IP6_REASS_IO(work_a);
    for (embed_u8 both = 0u; both < 32u; both++)
    {
        const embed_u8 first = both & IDEMIP_ECN_MASK;
        const embed_u8 last = (embed_u8)(both >> 2) & IDEMIP_ECN_MASK;
        const embed_bool swapped = (embed_bool)(both >= 16u);
        const embed_bool ce = (embed_bool)(first == IDEMIP_ECN_CE || last == IDEMIP_ECN_CE);
        const embed_bool plain = (embed_bool)(first == IDEMIP_ECN_NOT_ECT || last == IDEMIP_ECN_NOT_ECT);
        ready();
        feed_ecn(swapped ? 8u : 0u, swapped ? 0 : 1, swapped ? last : first, 1u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
        feed_ecn(swapped ? 0u : 8u, swapped ? 1 : 0, swapped ? first : last, 2u);
        if (ce && plain)
        {
            TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "CE and Not-ECT made one packet");
            TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_ECN, io->err);
            TEST_ASSERT_FALSE(io->complete);
            TEST_ASSERT_EQUAL_UINT8(1u, io->frag_count);
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
            continue;
        }
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
        TEST_ASSERT_TRUE(io->complete);
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0xB8u | (ce ? IDEMIP_ECN_CE : first), idemip_ip6_traffic_class(g_whole),
                                       "the DSCP and the ECN codepoint of the packet");
        TEST_ASSERT_EQUAL_HEX32_MESSAGE(0u, idemip_ip6_flow_label(g_whole), "the codepoint reached the Flow Label");
        check_whole(0u, IDEMIP_IP6_NH_UDP, 16u);
    }
}

// A duplicate is dropped, so its codepoint does not count. An entry that is free again has none of the codepoints of
// the packet before. RFC 8200 sec 4.5 lets one fragment be a whole packet, and it keeps its own codepoint.
void test_rfc3168_only_a_held_fragment_counts(void)
{
    const Ip6ReassIo *const io = IDEMIP_IP6_REASS_IO(work_a);
    ready();
    feed_ecn(0u, 1, IDEMIP_ECN_ECT0, 1u);
    feed_ecn(0u, 1, IDEMIP_ECN_NOT_ECT, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_REASS_ERR_NONE, io->err);
    feed_ecn(8u, 0, IDEMIP_ECN_CE, 3u);
    TEST_ASSERT_TRUE(io->complete);
    TEST_ASSERT_EQUAL_HEX8(0xB8u | IDEMIP_ECN_CE, idemip_ip6_traffic_class(g_whole));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    feed_ecn(0u, 1, IDEMIP_ECN_NOT_ECT, 1u);
    feed_ecn(8u, 0, IDEMIP_ECN_NOT_ECT, 2u);
    TEST_ASSERT_TRUE(io->complete);
    TEST_ASSERT_EQUAL_HEX8(0xB8u | IDEMIP_ECN_NOT_ECT, idemip_ip6_traffic_class(g_whole));
    feed_ecn(0u, 0, IDEMIP_ECN_CE, 3u);
    TEST_ASSERT_TRUE(io->complete);
    TEST_ASSERT_EQUAL_HEX8(0xB8u | IDEMIP_ECN_CE, idemip_ip6_traffic_class(g_whole));
}

static embed_u32 wait_at(embed_u32 now_ms)
{
    IDEMIP_IP6_REASS_IO(work_a)->tick_args.now_ms = now_ms;
    Ip6Reass.wait(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    return IDEMIP_IP6_REASS_IO(work_a)->until_ms;
}

// RFC 8200 sec 4.5 ends a packet "within 60 seconds of the reception of the first-arriving fragment", and the wait
// names that millisecond. The descriptors of an ended packet are due back at once.
void test_the_wait_reaches_the_end_of_a_packet(void)
{
    Ip6Reass.wait(EMBED_NULL);
    Ip6Reass.wait(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IP6_REASS_IO(work_a)->status, "no clear ran");
    ready();
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, wait_at(0u));
    feed_ecn(0u, 1, IDEMIP_ECN_ECT0, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    const embed_u32 start = IDEMIP_IP6_REASS_IO(work_a)->input_args.now_ms;
    TEST_ASSERT_EQUAL_UINT32(60000u, wait_at(start));
    tick_at(work_a, start + 59999u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_IP6_REASS_IO(work_a)->status);
    tick_at(work_a, start + 60000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, wait_at(start + 60000u), "a descriptor is due back");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, wait_at(start + 60000u));
}
