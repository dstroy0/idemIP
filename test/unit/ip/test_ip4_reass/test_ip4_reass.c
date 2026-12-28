// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The storage suite for ip4_reass. It tests the CONTRACT, not the RFC 791 sec 3.2 or RFC 815
// behavior:
//
//   1. the borrow is the caller's, so the suite declares it and passes it to every entry
//   2. every entry is called with a null borrow and must refuse
//   3. the borrow IS the instance, so two borrows share not one byte
//   4. a canary past IDEMIP_IP4_REASS_BORROW is intact after every case
//   5. the published offsets are ordered, sized and non-overlapping across all three tables
//   6. clear leaves the tables zeroed, and a borrow clear has not run on is refused
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/ip/ip4_reass.h"

#include "src/common_defines.h"
#include "src/ip/ipv4_defines.h"
#include "support/borrows.h"
#include "support/fill_bytes.h"
#include <unity.h>

#define CANARY 0x5Au
#define DIRT 0xCCu
#define WORK_A_BYTES ((embed_word)(IDEMIP_IP4_REASS_BORROW + 16))
static embed_u8 *work_a;
#define WORK_B_BYTES ((embed_word)(IDEMIP_IP4_REASS_BORROW + 16))
static embed_u8 *work_b;

// A fragment header for the operands to point at. The suite never asks the unit to read it.
static embed_u8 g_hdr[IDEMIP_IP4_HDR_MAX];

static void arm(embed_u8 *w, embed_word cap)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w, .val = 0, .bytes = cap);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w + IDEMIP_IP4_REASS_BORROW, .val = CANARY,
               .bytes = (embed_word)(cap - IDEMIP_IP4_REASS_BORROW));
}

static void check_canary(const embed_u8 *w, embed_word cap)
{
    for (embed_word i = IDEMIP_IP4_REASS_BORROW; i < cap; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, w[i], "a write landed past IDEMIP_IP4_REASS_BORROW");
    }
}

// Every byte the three tables span, so a case can dirty them and see clear take them back.
static void dirty_tables(embed_u8 *w)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w + IDEMIP_IP4_REASS_OFF_DGRAM, .val = DIRT,
               .bytes = (embed_word)IDEMIP_IP4_REASS_BORROW - (embed_word)IDEMIP_IP4_REASS_OFF_DGRAM);
}

static void assert_tables_zero(const embed_u8 *w)
{
    for (embed_word i = IDEMIP_IP4_REASS_OFF_DGRAM; i < (embed_word)IDEMIP_IP4_REASS_BORROW; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0u, w[i], "clear left a byte of the tables set");
    }
}

void setUp(void)
{
    idemip_test_borrow(&work_a, WORK_A_BYTES, idemip_owner_ip4_reass);
    idemip_test_borrow(&work_b, WORK_B_BYTES, idemip_owner_ip4_reass);
    arm(work_a, WORK_A_BYTES);
    arm(work_b, WORK_B_BYTES);
    mmgr_buf_zero(g_hdr, EMBED_SIZEOF(g_hdr));
}

void tearDown(void)
{
    check_canary(work_a, WORK_A_BYTES);
    check_canary(work_b, WORK_B_BYTES);
}

// --- the borrow --------------------------------------------------------------

// Nothing to report into, so nothing is written and nothing faults.
void test_every_entry_survives_a_null_borrow(void)
{
    Ip4Reass.clear(EMBED_NULL);
    Ip4Reass.hold(EMBED_NULL);
    Ip4Reass.reclaim(EMBED_NULL);
    Ip4Reass.tick(EMBED_NULL);
    TEST_PASS();
}

// The borrow IS the reassembler, and the operand block is in it, so two of them share no byte.
void test_two_borrows_share_no_byte(void)
{
    Ip4Reass.clear(work_a);
    Ip4Reass.clear(work_b);

    IDEMIP_IP4_REASS_IO(work_a)->hold_args.hdr = g_hdr;
    IDEMIP_IP4_REASS_IO(work_a)->hold_args.desc = 3u;
    IDEMIP_IP4_REASS_IO(work_a)->hold_args.len = 100u;
    IDEMIP_IP4_REASS_IO(work_a)->now_ms = 1000u;

    IDEMIP_IP4_REASS_IO(work_b)->hold_args.hdr = EMBED_NULL;
    IDEMIP_IP4_REASS_IO(work_b)->hold_args.desc = 9u;
    IDEMIP_IP4_REASS_IO(work_b)->hold_args.len = 200u;
    IDEMIP_IP4_REASS_IO(work_b)->now_ms = 2000u;

    TEST_ASSERT_EQUAL_PTR(g_hdr, IDEMIP_IP4_REASS_IO(work_a)->hold_args.hdr);
    TEST_ASSERT_EQUAL_UINT16(3u, IDEMIP_IP4_REASS_IO(work_a)->hold_args.desc);
    TEST_ASSERT_EQUAL_UINT16(100u, IDEMIP_IP4_REASS_IO(work_a)->hold_args.len);
    TEST_ASSERT_EQUAL_UINT32(1000u, IDEMIP_IP4_REASS_IO(work_a)->now_ms);

    // A call on b leaves a's operands as they were.
    Ip4Reass.hold(work_b);
    TEST_ASSERT_EQUAL_PTR(g_hdr, IDEMIP_IP4_REASS_IO(work_a)->hold_args.hdr);
    TEST_ASSERT_EQUAL_UINT16(3u, IDEMIP_IP4_REASS_IO(work_a)->hold_args.desc);
    TEST_ASSERT_EQUAL_UINT32(1000u, IDEMIP_IP4_REASS_IO(work_a)->now_ms);
}

// clear writes every byte of one borrow's context and tables, and still reaches no byte of the other.
void test_clear_on_one_borrow_leaves_the_other_alone(void)
{
    dirty_tables(work_b);
    Ip4Reass.clear(work_a);

    for (embed_word i = IDEMIP_IP4_REASS_OFF_DGRAM; i < (embed_word)IDEMIP_IP4_REASS_BORROW; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(DIRT, work_b[i], "clear on one borrow reached into the other");
    }
    assert_tables_zero(work_a);
}

// --- clear -------------------------------------------------------------------

void test_clear_reports_ok(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP4_REASS_IO(work_a)->status);
}

// Every datagram row, every held fragment and every hole descriptor is the zero state.
void test_clear_zeroes_the_tables(void)
{
    dirty_tables(work_a);
    Ip4Reass.clear(work_a);
    assert_tables_zero(work_a);
}

void test_clear_leaves_the_operand_block_alone(void)
{
    IDEMIP_IP4_REASS_IO(work_a)->hold_args.hdr = g_hdr;
    IDEMIP_IP4_REASS_IO(work_a)->hold_args.desc = 7u;
    IDEMIP_IP4_REASS_IO(work_a)->now_ms = 4242u;
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_PTR(g_hdr, IDEMIP_IP4_REASS_IO(work_a)->hold_args.hdr);
    TEST_ASSERT_EQUAL_UINT16(7u, IDEMIP_IP4_REASS_IO(work_a)->hold_args.desc);
    TEST_ASSERT_EQUAL_UINT32(4242u, IDEMIP_IP4_REASS_IO(work_a)->now_ms);
}

// A zeroed borrow is not an empty reassembler: every list link in it reads as row zero rather than as
// IDEMIP_IP4_REASS_INDEX_NONE, so an entry that has not seen clear must refuse rather than walk it.
void test_an_uncleared_borrow_is_refused(void)
{
    IDEMIP_IP4_REASS_IO(work_a)->hold_args.hdr = g_hdr;
    IDEMIP_IP4_REASS_IO(work_a)->hold_args.len = 100u;

    Ip4Reass.hold(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP4_REASS_IO(work_a)->status);
    Ip4Reass.reclaim(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP4_REASS_IO(work_a)->status);
    Ip4Reass.tick(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP4_REASS_IO(work_a)->status);
}

// (test_a_refused_hold_reports_no_row lives past the fragment builders, which it needs.)

// --- the published map -------------------------------------------------------

void test_the_published_offsets_are_ordered_and_do_not_overlap(void)
{
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_IP4_REASS_OFF_IO);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(Ip4ReassIo), (embed_word)IDEMIP_IP4_REASS_OFF_CTX);
    TEST_ASSERT_TRUE_MESSAGE((embed_word)IDEMIP_IP4_REASS_OFF_CTX < (embed_word)IDEMIP_IP4_REASS_OFF_DGRAM,
                             "the context must sit between the operand block and the datagram rows");
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_IP4_REASS_OFF_DGRAM +
                               (IDEMIP_IP4_REASS_DATAGRAMS << IDEMIP_IP4_REASS_DATAGRAM_ENTRY_SHIFT),
                           (embed_word)IDEMIP_IP4_REASS_OFF_FRAG);
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_IP4_REASS_OFF_FRAG +
                               (IDEMIP_IP4_REASS_FRAGS << IDEMIP_IP4_REASS_FRAG_ENTRY_SHIFT),
                           (embed_word)IDEMIP_IP4_REASS_OFF_HOLE);
}

void test_the_borrow_covers_the_published_map(void)
{
    embed_word end =
        (embed_word)IDEMIP_IP4_REASS_OFF_HOLE + (IDEMIP_IP4_REASS_HOLES << IDEMIP_IP4_REASS_HOLE_ENTRY_SHIFT);
    TEST_ASSERT_TRUE_MESSAGE(end <= (embed_word)IDEMIP_IP4_REASS_BORROW, "IDEMIP_IP4_REASS_BORROW is short of the map");
}

void test_a_row_index_fits_the_published_terminator(void)
{
    TEST_ASSERT_TRUE(IDEMIP_IP4_REASS_DATAGRAMS < IDEMIP_IP4_REASS_INDEX_NONE);
    TEST_ASSERT_TRUE(IDEMIP_IP4_REASS_FRAGS < IDEMIP_IP4_REASS_INDEX_NONE);
    TEST_ASSERT_TRUE(IDEMIP_IP4_REASS_HOLES < IDEMIP_IP4_REASS_INDEX_NONE);
}

void test_every_region_starts_aligned(void)
{
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_IP4_REASS_OFF_DGRAM & (IDEMIP_ALIGN - 1u));
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_IP4_REASS_OFF_FRAG & (IDEMIP_ALIGN - 1u));
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_IP4_REASS_OFF_HOLE & (IDEMIP_ALIGN - 1u));
}

// RFC 815 sec 3 opens a datagram with one hole reaching to infinity, and RFC 815 sec 4 sizes a hole
// descriptor at eight octets.
void test_the_hole_table_matches_rfc_815(void)
{
    TEST_ASSERT_TRUE(IDEMIP_IP4_REASS_HOLES >= IDEMIP_IP4_REASS_DATAGRAMS + IDEMIP_IP4_REASS_FRAGS);
    TEST_ASSERT_TRUE((1u << IDEMIP_IP4_REASS_HOLE_ENTRY_SHIFT) >= 8u);
    TEST_ASSERT_TRUE(IDEMIP_IP4_REASS_INFINITY >= IDEMIP_IP4_TOTAL_LEN_MAX - 1u);
}

// =============================================================================
// Behavior: RFC 791 sec 3.2 and RFC 815
// =============================================================================
// Neither RFC prints a reassembly byte vector. RFC 791 sec 3.2 prints the example procedure's
// nineteen numbered steps and RFC 815 sec 3 prints the eight steps, both as pseudocode over named
// header fields, so every fragment below is built with idemip_ip4_build from the RFC 791 sec 3.1
// field values and the assertions are the properties those two texts state.

// The reassembler reads a held fragment again when the last one arrives, so each fragment has a buffer of its own. One
// has room for the widest header and half of the 65,535 octets of a datagram.
#define FRAG_BUF 33024
#define FRAG_SLOTS 16
static embed_u8 g_frags[FRAG_SLOTS][FRAG_BUF];

// Where the whole datagram goes, with a canary after the longest one.
#define WHOLE_CANARY 16u
#define WHOLE_MARK 0x5Au
static embed_u8 g_whole[IDEMIP_IP4_TOTAL_LEN_MAX + WHOLE_CANARY];

// The RFC 791 sec 3.2 buffer identifier this suite reuses, "the concatenation of the source,
// destination, protocol, and identification fields".
#define SRC 0x0A000001u
#define DST 0x0A000002u
#define PROTO IDEMIP_IP4_PROTO_UDP
#define ID 0x1234u

// A Time to Live under IDEMIP_IP_REASS_MAXAGE_S, so RFC 791 sec 3.2 step (17)'s MAX(TIMER,TTL) leaves
// the deadline at step (7)'s lower bound unless a case raises it on purpose.
#define TTL_LOW 8u

// One fragment header. ihl is in 32-bit words, so 5 is the option-free header of RFC 791 sec 3.1 and
// 6 carries one word of options, which RFC 815 sec 6 says only the first fragment need carry.
typedef struct
{
    int slot;
    embed_u32 src;
    embed_u32 dst;
    embed_u8 proto;
    embed_u16 id;
    embed_u16 off_units;
    embed_u16 data_len;
    int mf;
    embed_u8 ttl;
    embed_u8 ihl;
} FragFullArgs;

// The octet at one place in the data of a datagram, so a fragment at the wrong place does not compare equal.
static embed_u8 octet_at(embed_word place)
{
    // Explicit cast narrows the value to one octet, which is the pattern.
    return (embed_u8)(place ^ (place >> 8));
}

static embed_u8 *frag_full_ctx(const FragFullArgs *args)
{
    embed_u8 *h = g_frags[args->slot];
    IdemIpIp4Fields f;
    mmgr_buf_zero(h, FRAG_BUF);
    f = (IdemIpIp4Fields){0};
    f.tos = 0u;
    f.total_len = (embed_u16)((embed_u16)(args->ihl * 4u) + args->data_len);
    f.id = args->id;
    f.flags_frag = (embed_u16)((args->mf ? IDEMIP_IP4_FLAG_MF : 0u) | args->off_units);
    f.ttl = args->ttl;
    f.proto = args->proto;
    f.src = args->src;
    f.dst = args->dst;
    idemip_ip4_build(h, &f);
    if (args->ihl != IDEMIP_IP4_IHL_MIN)
    {
        idemip_ip4_set_ver_ihl(h, args->ihl);
        idemip_ip4_recksum(h);
    }
    const embed_word hdr_len = (embed_word)args->ihl * 4u;
    for (embed_word i = 0u; i < args->data_len && hdr_len + i < FRAG_BUF; i++)
    {
        h[hdr_len + i] = octet_at((embed_word)((embed_word)args->off_units * IDEMIP_IP4_FRAG_UNIT + i));
    }
    return h;
}

#define frag_full(...) EMBED_CALL(frag_full_ctx, FragFullArgs, __VA_ARGS__)

// A fragment of the suite's buffer identifier, offset in RFC 791 sec 3.1's eight-octet units.
static embed_u8 *fr(int slot, embed_u16 off_units, embed_u16 data_len, int mf)
{
    return frag_full(slot, SRC, DST, PROTO, ID, off_units, data_len, mf, TTL_LOW, (embed_u8)IDEMIP_IP4_IHL_MIN);
}

static embed_u8 *fr_id(int slot, embed_u16 id, embed_u16 off_units, embed_u16 data_len, int mf)
{
    return frag_full(slot, SRC, DST, PROTO, id, off_units, data_len, mf, TTL_LOW, (embed_u8)IDEMIP_IP4_IHL_MIN);
}

// The first eight octets of a datagram named by all four fields of RFC 791 sec 3.2's buffer
// identifier, so a case can vary one of them and leave the rest as the suite's.
static embed_u8 *fr_key(int slot, embed_u32 src, embed_u32 dst, embed_u8 proto, embed_u16 id)
{
    return frag_full(slot, src, dst, proto, id, 0u, 8u, 1, TTL_LOW, (embed_u8)IDEMIP_IP4_IHL_MIN);
}

static IdemIpStatus hold_room(embed_u8 *w, const embed_u8 *h, embed_u16 desc, embed_u16 room)
{
    fill_long(g_whole, WHOLE_MARK, EMBED_SIZEOF(g_whole));
    IDEMIP_IP4_REASS_IO(w)->hold_args.whole = g_whole;
    IDEMIP_IP4_REASS_IO(w)->hold_args.whole_cap = room;
    IDEMIP_IP4_REASS_IO(w)->hold_args.hdr = h;
    IDEMIP_IP4_REASS_IO(w)->hold_args.desc = desc;
    IDEMIP_IP4_REASS_IO(w)->hold_args.len = idemip_ip4_total_len(h);
    Ip4Reass.hold(w);
    return IDEMIP_IP4_REASS_IO(w)->status;
}

// The datagram at g_whole: a header that is correct, the length and the data of the whole, and no octet after it.
static void check_whole(embed_word hdr_len, embed_word data_len)
{
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, idemip_ip4_verify(g_whole, 0xFFFFu), "the header of the whole");
    TEST_ASSERT_EQUAL_UINT(hdr_len, idemip_ip4_hdr_len(g_whole));
    TEST_ASSERT_EQUAL_UINT(hdr_len + data_len, idemip_ip4_total_len(g_whole));
    TEST_ASSERT_FALSE_MESSAGE(idemip_ip4_mf(g_whole), "a whole datagram has More Fragments");
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(0u, idemip_ip4_frag_offset_bytes(g_whole), "a whole datagram has an offset");
    for (embed_word i = 0u; i < data_len; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(octet_at(i), g_whole[hdr_len + i], "an octet of the data is not at its place");
    }
    const embed_u32 end = (embed_u32)hdr_len + (embed_u32)data_len;
    for (embed_u32 i = end; i < end + WHOLE_CANARY; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(WHOLE_MARK, g_whole[i], "a write went past the datagram");
    }
}

static IdemIpStatus hold_at(embed_u8 *w, const embed_u8 *h, embed_u16 desc, embed_u32 now_ms)
{
    IDEMIP_IP4_REASS_IO(w)->now_ms = now_ms;
    return hold_room(w, h, desc, (embed_u16)IDEMIP_IP4_TOTAL_LEN_MAX);
}

#define T0 1000u

// RFC 791 sec 3.2 step (14) as RFC 791 erratum 6356 corrects it: the first fragment has a header of 60 octets and the
// last one of 20, and it is the first that counts. A TDL of 65475 fits, and one of 65476 does not, in either order.
void test_the_total_length_counts_the_header_of_the_first_fragment(void)
{
    for (int order = 0; order < 2; order++)
    {
        for (embed_u16 over = 0u; over < 2u; over++)
        {
            Ip4Reass.clear(work_a);
            const embed_u8 *first = frag_full(0, SRC, DST, PROTO, ID, 0u, 32768u, 1, TTL_LOW, 15u);
            const embed_u8 *last = frag_full(1, SRC, DST, PROTO, ID, 4096u, (embed_u16)(32707u + over), 0, TTL_LOW,
                                             (embed_u8)IDEMIP_IP4_IHL_MIN);
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_at(work_a, (order == 0) ? first : last, 0u, 1000u));
            const IdemIpStatus status = hold_at(work_a, (order == 0) ? last : first, 1u, 1000u);
            TEST_ASSERT_EQUAL_INT((over == 0u) ? IDEMIP_OK : IDEMIP_ERR, status);
            TEST_ASSERT_EQUAL_INT((over == 0u) ? IDEMIP_IP4_REASS_RECLAIM : IDEMIP_IP4_REASS_ABANDONED,
                                  IDEMIP_IP4_REASS_IO(work_a)->state);
            if (over == 0u)
            {
                check_whole(60u, 65475u);
            }
        }
    }
}

static IdemIpStatus hold_frag(embed_u8 *w, const embed_u8 *h, embed_u16 desc)
{
    return hold_at(w, h, desc, T0);
}

static IdemIpStatus tick_at(embed_u8 *w, embed_u32 now_ms)
{
    IDEMIP_IP4_REASS_IO(w)->now_ms = now_ms;
    Ip4Reass.tick(w);
    return IDEMIP_IP4_REASS_IO(w)->status;
}

static IdemIpStatus reclaim_one(embed_u8 *w)
{
    Ip4Reass.reclaim(w);
    return IDEMIP_IP4_REASS_IO(w)->status;
}

// A hold that took nothing in says so with the published terminator, and claims no completion. The
// borrow is cleared first and the fragment is a real one, so the refusal comes from the hold logic
// and not from the ready gate: RFC 791 sec 3.2 counts fragments "in units of 8 octets", so a
// non-final fragment of nine octets fills no whole unit and cannot be placed.
void test_a_refused_hold_reports_no_row(void)
{
    Ip4Reass.clear(work_a);
    // The positive control: the same shape with a legal length is taken.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 0u, 8u, 1), 61u));

    Ip4Reass.clear(work_a);
    TEST_ASSERT_NOT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 0u, 9u, 1), 62u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP4_REASS_INDEX_NONE, IDEMIP_IP4_REASS_IO(work_a)->index);
    TEST_ASSERT_FALSE(IDEMIP_IP4_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_IP4_REASS_IO(work_a)->total_len);
}

// RFC 1122 sec 3.3.2: "EMTU_R MUST be greater than or equal to 576". RFC 791 sec 3.2 puts the
// smallest link an internet module must forward at 68 octets, so those 556 data octets can arrive as
// twelve fragments of 48, and every one of them must be held. RFC 791 sec 3.1: "All hosts must be prepared to accept
// datagrams of up to 576 octets (whether they arrive whole or in fragments)."
//
// RFC 791 sec 3.2: "Every internet destination must be able to receive a datagram of 576 octets either in one piece
// or in fragments to be reassembled."
void test_a_576_octet_datagram_reassembles_from_its_smallest_fragments(void)
{
    Ip4Reass.clear(work_a);
    const embed_u16 chunk = 48u; // 68-octet link less a twenty-octet header
    embed_u16 off = 0u;
    unsigned int slot = 0u;
    while (off < 556u)
    {
        const embed_u16 left = (embed_u16)(556u - off);
        const embed_u16 len = (left > chunk) ? chunk : left;
        const int mf = ((embed_u16)(off + len) < 556u) ? 1 : 0;
        TEST_ASSERT_EQUAL_INT_MESSAGE(
            IDEMIP_OK, hold_frag(work_a, fr((int)slot, (embed_u16)(off >> 3), len, mf), (embed_u16)(300u + slot)),
            "a legal 576-octet datagram was refused");
        off = (embed_u16)(off + len);
        slot++;
    }
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IP4_REASS_IO(work_a)->complete, "the datagram never completed");
    TEST_ASSERT_EQUAL_UINT16(556u, IDEMIP_IP4_REASS_IO(work_a)->total_len);
    check_whole(20u, 556u);
}

// The deadline RFC 791 sec 3.2 step (7) sets, "TIMER <- TLB", with the lower bound the section puts at
// 15 seconds and idemip_config.h names IDEMIP_IP_REASS_MAXAGE_S.
#define MAXAGE_MS (T0 + (IDEMIP_IP_REASS_MAXAGE_S * 1000u))

// --- RFC 815 sec 3: the eight steps ------------------------------------------

// The two-fragment case, in order. The list opens at one hole from zero to infinity, the first
// fragment leaves a hole reaching to infinity because More Fragments is set, and the last fragment
// empties the list, which is step 8: "the datagram is now complete".
void test_two_fragments_in_order_complete_the_datagram(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 0u, 8u, 1), 11u));
    TEST_ASSERT_FALSE(IDEMIP_IP4_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_REASS_HOLDING, IDEMIP_IP4_REASS_IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_IP4_REASS_IO(work_a)->total_len);
    const embed_u8 row = IDEMIP_IP4_REASS_IO(work_a)->index;
    TEST_ASSERT_NOT_EQUAL_UINT8(IDEMIP_IP4_REASS_INDEX_NONE, row);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(1, 1u, 8u, 0), 12u));
    TEST_ASSERT_TRUE(IDEMIP_IP4_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_UINT8(row, IDEMIP_IP4_REASS_IO(work_a)->index);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_REASS_RECLAIM, IDEMIP_IP4_REASS_IO(work_a)->state);
    check_whole(20u, 16u);
    TEST_ASSERT_EQUAL_UINT16(16u, IDEMIP_IP4_REASS_IO(work_a)->total_len);
}

// RFC 815 sec 1: the algorithm "can reassemble a datagram from any number of fragments arriving in
// any order". The last fragment first, then the first.
//
// RFC 815 sec 1: "The IP layer at the receiving host must accumulate these fragments until enough have arrived to
// completely reconstitute the original datagram." RFC 815 sec 4: "One must execute the eight step algorithm above
// before copying the data from the fragment into the reassembly buffer." RFC 815 sec 5: "This in turn implies that
// there must be a pointer to the head of the list."
void test_fragments_out_of_order_complete_the_datagram(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 1u, 8u, 0), 21u));
    TEST_ASSERT_FALSE(IDEMIP_IP4_REASS_IO(work_a)->complete);
    // RFC 791 sec 3.2 step (10) fixes TDL on the last fragment whatever its arrival order.
    TEST_ASSERT_EQUAL_UINT16(16u, IDEMIP_IP4_REASS_IO(work_a)->total_len);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(1, 0u, 8u, 1), 22u));
    TEST_ASSERT_TRUE(IDEMIP_IP4_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_UINT16(16u, IDEMIP_IP4_REASS_IO(work_a)->total_len);
}

// RFC 815 sec 3 step 5 makes a hole for "the first part of the original hole [that] is not filled by
// this fragment", so a last fragment at a nonzero offset leaves the list non-empty.
void test_the_last_fragment_alone_leaves_the_leading_hole(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 2u, 8u, 0), 31u));
    TEST_ASSERT_FALSE(IDEMIP_IP4_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_UINT16(24u, IDEMIP_IP4_REASS_IO(work_a)->total_len);

    // Fills octets 0 through 7, leaving 8 through 15.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(1, 0u, 8u, 1), 32u));
    TEST_ASSERT_FALSE(IDEMIP_IP4_REASS_IO(work_a)->complete);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(2, 1u, 8u, 1), 33u));
    TEST_ASSERT_TRUE(IDEMIP_IP4_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_UINT16(24u, IDEMIP_IP4_REASS_IO(work_a)->total_len);
}

// RFC 815 sec 3: a fragment "can lie in the middle of an existing hole, breaking the hole in half and
// leaving a smaller hole at each end". Steps 5 and 6 both fire on the one hole, and neither of the two
// pieces alone completes the datagram.
void test_a_fragment_in_the_middle_of_a_hole_leaves_a_hole_at_each_end(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 1u, 8u, 1), 41u));
    TEST_ASSERT_FALSE(IDEMIP_IP4_REASS_IO(work_a)->complete);

    // The leading piece, 0 through 7. The trailing hole 16 to infinity is still there.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(1, 0u, 8u, 1), 42u));
    TEST_ASSERT_FALSE(IDEMIP_IP4_REASS_IO(work_a)->complete);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(2, 2u, 8u, 0), 43u));
    TEST_ASSERT_TRUE(IDEMIP_IP4_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_UINT16(24u, IDEMIP_IP4_REASS_IO(work_a)->total_len);
}

// RFC 815 sec 3 step 6 tests More Fragments so that the hole "from the end of the datagram to
// infinity" is never created. Without that test the list never empties, so this is the case that
// separates a datagram that completes from one that hangs.
void test_step_six_makes_no_hole_past_the_last_fragment(void)
{
    Ip4Reass.clear(work_a);
    // A last fragment reaching to octet 7, well short of IDEMIP_IP4_REASS_INFINITY.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 1u, 8u, 0), 51u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(1, 0u, 8u, 1), 52u));
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IP4_REASS_IO(work_a)->complete,
                             "RFC 815 step 6 must not thread a hole from the last octet to infinity");
}

// RFC 815 sec 3 steps 2 and 3: a fragment that "does not overlap with the hole in any way" leaves the
// list alone. A fragment overlapping no hole at all is octets the row already holds, so it pins
// nothing and cannot be made to fit by a retry.
void test_a_duplicate_fragment_is_refused_and_pins_nothing(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 0u, 8u, 1), 61u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, hold_frag(work_a, fr(1, 0u, 8u, 1), 62u));
    TEST_ASSERT_FALSE(IDEMIP_IP4_REASS_IO(work_a)->complete);

    // The row is untouched, so the real last fragment still completes it.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(2, 1u, 8u, 0), 63u));
    TEST_ASSERT_TRUE(IDEMIP_IP4_REASS_IO(work_a)->complete);

    // Exactly two descriptors were pinned: the duplicate took no fragment slot.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, reclaim_one(work_a));
}

// A fragment that fills some of a hole and rewrites octets the row already holds is RFC 1858 sec 3.2's
// overlapping fragment. A sender that fragmented one datagram produces disjoint pieces, so two pieces
// that disagree about an octet did not come from one datagram, and there is no reading of the pair
// that IS the datagram - the fragments are copied in ascending offset, so the one that arrived
// last would decide the octets both name, up to and including the transport header at offset zero.
// The row is abandoned instead. RFC 8200 sec 4.5 reaches the same disposition for the IPv6 twin.
void test_a_partially_overlapping_fragment_abandons_the_datagram(void)
{
    Ip4Reass.clear(work_a);
    // The last fragment first: octets 8 through 15, so TDL is 16 and hole 0 through 7 remains.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 1u, 8u, 0), 71u));

    // Octets 0 through 15: eight of them fill the hole and eight rewrite what is held.
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, hold_frag(work_a, fr(1, 0u, 16u, 1), 72u),
                                  "an overlapping fragment must not be held");
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_REASS_ABANDONED, IDEMIP_IP4_REASS_IO(work_a)->state);
    TEST_ASSERT_FALSE(IDEMIP_IP4_REASS_IO(work_a)->complete);

    // Nothing of it is reassembled, however the missing octets arrive afterwards.
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, hold_frag(work_a, fr(2, 0u, 8u, 1), 73u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_IP4_REASS_ABANDONED, IDEMIP_IP4_REASS_IO(work_a)->state,
                                  "the abandoned row must keep its buffer identifier");
    TEST_ASSERT_FALSE(IDEMIP_IP4_REASS_IO(work_a)->complete);

    // The one descriptor it did pin comes back at once, and only that one: neither overlapping fragment took
    // a slot. The key stays until the deadline, so the datagram does not start again.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_UINT16(71u, IDEMIP_IP4_REASS_IO(work_a)->desc);
    TEST_ASSERT_FALSE(IDEMIP_IP4_REASS_IO(work_a)->timed_out);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, hold_frag(work_a, fr(3, 0u, 8u, 1), 79u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_REASS_ABANDONED, IDEMIP_IP4_REASS_IO(work_a)->state);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tick_at(work_a, MAXAGE_MS));
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_REASS_FREE, IDEMIP_IP4_REASS_IO(work_a)->state);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_at(work_a, fr(3, 0u, 8u, 1), 79u, MAXAGE_MS));
}

// The other order, which is the one an attacker has: the row is gathering, and the fragment that
// arrives reaches back over octets already held. Same answer.
void test_an_overlap_reaching_back_over_held_octets_abandons_the_datagram(void)
{
    Ip4Reass.clear(work_a);
    // Octets 8 through 15, more to come, so the holes are 0 through 7 and 16 to infinity.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 1u, 8u, 1), 74u));
    // Octets 8 through 23: half of it is held already and half is new.
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, hold_frag(work_a, fr(1, 1u, 16u, 1), 75u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_REASS_ABANDONED, IDEMIP_IP4_REASS_IO(work_a)->state);
}

// The abandoned row is retired by its own deadline, and RFC 1122 sec 3.3.2's Time Exceeded is not
// owed for it: the message is owed to reassembly that failed, in RFC 792's words, "due to missing
// fragments",
// and this datagram was not missing any - it was told two different things about the same octets.
void test_an_abandoned_row_times_out_without_an_icmp_answer(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 1u, 8u, 1), 76u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, hold_frag(work_a, fr(1, 1u, 16u, 1), 77u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, tick_at(work_a, MAXAGE_MS - 1u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tick_at(work_a, MAXAGE_MS));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, IDEMIP_IP4_REASS_IO(work_a)->src,
                                     "an abandoned row owes no Time Exceeded, so it names no source");
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IP4_REASS_IO(work_a)->frag_zero,
                              "an abandoned row owes no Time Exceeded, so fragment zero is not reported");

    // Its descriptor still comes back, and the key it held is free again.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_at(work_a, fr(2, 0u, 8u, 1), 78u, MAXAGE_MS));
}

// A fragment that repeats octets already held exactly, filling no hole, is neither an overlap nor an
// error: RFC 815 sec 3 steps 2 and 3 pass over every hole and nothing is pinned for it.
void test_an_exactly_repeated_fragment_is_not_an_overlap(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 0u, 8u, 1), 81u));
    TEST_ASSERT_NOT_EQUAL_INT(IDEMIP_BUSY, hold_frag(work_a, fr(1, 0u, 8u, 1), 82u));
    // The row still stands, and the datagram completes when the missing octets arrive.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(2, 1u, 8u, 0), 83u));
    TEST_ASSERT_TRUE(IDEMIP_IP4_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_UINT16(16u, IDEMIP_IP4_REASS_IO(work_a)->total_len);
}

// --- RFC 791 sec 3.2: the buffer identifier ----------------------------------

// "For each datagram the buffer identifier is computed as the concatenation of the source,
// destination, protocol, and identification fields", so a fragment differing in any one of the four
// belongs to a different datagram and opens its own row.
void test_each_field_of_the_buffer_identifier_selects_the_row(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 0u, 8u, 1), 81u));
    const embed_u8 row = IDEMIP_IP4_REASS_IO(work_a)->index;

    // Same offsets, one field of the identifier changed each time. None may complete row zero, and
    // each must land on a row of its own.
    TEST_ASSERT_EQUAL_INT(
        IDEMIP_OK,
        hold_frag(work_a, frag_full(1, SRC + 1u, DST, PROTO, ID, 1u, 8u, 0, TTL_LOW, (embed_u8)IDEMIP_IP4_IHL_MIN),
                  82u));
    TEST_ASSERT_FALSE(IDEMIP_IP4_REASS_IO(work_a)->complete);
    TEST_ASSERT_NOT_EQUAL_UINT8(row, IDEMIP_IP4_REASS_IO(work_a)->index);

    TEST_ASSERT_EQUAL_INT(
        IDEMIP_OK,
        hold_frag(work_a, frag_full(2, SRC, DST + 1u, PROTO, ID, 1u, 8u, 0, TTL_LOW, (embed_u8)IDEMIP_IP4_IHL_MIN),
                  83u));
    TEST_ASSERT_FALSE(IDEMIP_IP4_REASS_IO(work_a)->complete);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a,
                                               frag_full(3, SRC, DST, IDEMIP_IP4_PROTO_TCP, ID, 1u, 8u, 0, TTL_LOW,
                                                         (embed_u8)IDEMIP_IP4_IHL_MIN),
                                               84u));
    TEST_ASSERT_FALSE(IDEMIP_IP4_REASS_IO(work_a)->complete);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr_id(4, ID + 1u, 1u, 8u, 0), 85u));
    TEST_ASSERT_FALSE(IDEMIP_IP4_REASS_IO(work_a)->complete);

    // And the matching last fragment does complete it.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(5, 1u, 8u, 0), 86u));
    TEST_ASSERT_TRUE(IDEMIP_IP4_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_UINT8(row, IDEMIP_IP4_REASS_IO(work_a)->index);
}

// RFC 791 sec 3.2 steps (2) through (5): "IF FO = 0 AND MF = 0 THEN IF buffer with BUFID is allocated
// THEN flush all reassembly for this BUFID". The whole datagram itself is the caller's to submit, so
// nothing of it is held and the pinned fragments of the flushed row go to reclaim.
void test_a_whole_datagram_flushes_its_buffer_identifier(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 0u, 8u, 1), 91u));
    const embed_u8 row = IDEMIP_IP4_REASS_IO(work_a)->index;

    // Fragment Offset zero and More Fragments clear: RFC 791 sec 3.2's "whole datagram".
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, hold_frag(work_a, fr(1, 0u, 64u, 0), 92u));
    TEST_ASSERT_EQUAL_UINT8(row, IDEMIP_IP4_REASS_IO(work_a)->index);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_REASS_RECLAIM, IDEMIP_IP4_REASS_IO(work_a)->state);

    // The flushed row's one descriptor comes back, and the whole datagram's own does not, because it
    // was never pinned.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_UINT16(91u, IDEMIP_IP4_REASS_IO(work_a)->desc);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, reclaim_one(work_a));
}

// The same whole datagram against a table holding no such identifier flushes nothing and names no row.
void test_a_whole_datagram_with_no_row_names_none(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, hold_frag(work_a, fr(0, 0u, 64u, 0), 101u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP4_REASS_INDEX_NONE, IDEMIP_IP4_REASS_IO(work_a)->index);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, reclaim_one(work_a));
}

// A row that is complete has given its datagram, so it holds the buffer identifier no more. A further fragment of the
// same datagram, which the network delivered late, opens a row of its own. A whole datagram flushes that one and not
// the row whose descriptors are on their way back.
void test_a_completed_row_holds_no_buffer_identifier(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 0u, 8u, 1), 121u));
    const embed_u8 first = IDEMIP_IP4_REASS_IO(work_a)->index;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(1, 1u, 8u, 0), 122u));
    TEST_ASSERT_TRUE(IDEMIP_IP4_REASS_IO(work_a)->complete);

    // The same datagram's first fragment again, after the row completed.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(2, 0u, 8u, 1), 123u));
    const embed_u8 second = IDEMIP_IP4_REASS_IO(work_a)->index;
    TEST_ASSERT_NOT_EQUAL_UINT8_MESSAGE(first, second, "a completed row took a fragment it had finished with");

    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, hold_frag(work_a, fr(3, 0u, 64u, 0), 124u));
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(second, IDEMIP_IP4_REASS_IO(work_a)->index, "the row flushed is the one named");

    // Both rows wait on reclaim now, and a row on its way back is not reassembly to flush.
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, hold_frag(work_a, fr(4, 0u, 64u, 0), 125u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP4_REASS_INDEX_NONE, IDEMIP_IP4_REASS_IO(work_a)->index);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, reclaim_one(work_a), "the second row's descriptor stayed pinned");
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, reclaim_one(work_a));
}

// The identifier is "the concatenation of the source, destination, protocol, and identification
// fields", so a row differing in any one of the four is a different datagram and the flush passes
// over it. Four rows sit in the table differing in exactly one field each, and the fifth matches.
void test_a_flush_passes_over_a_row_differing_in_any_one_field_of_the_identifier(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr_key(0, SRC + 1u, DST, PROTO, ID), 131u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr_key(1, SRC, DST + 1u, PROTO, ID), 132u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr_key(2, SRC, DST, IDEMIP_IP4_PROTO_TCP, ID), 133u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr_key(3, SRC, DST, PROTO, ID + 1u), 134u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(4, 0u, 8u, 1), 135u));
    const embed_u8 mine = IDEMIP_IP4_REASS_IO(work_a)->index;

    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, hold_frag(work_a, fr(5, 0u, 64u, 0), 136u));
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(mine, IDEMIP_IP4_REASS_IO(work_a)->index, "the flush named a row it does not own");

    // Exactly one descriptor comes back: the other four rows were not this datagram's.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_UINT16(135u, IDEMIP_IP4_REASS_IO(work_a)->desc);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, reclaim_one(work_a), "a row of another identifier was flushed too");
}

// RFC 815 sec 3 steps 2 and 3 skip a hole the fragment does not reach: "if fragment.first is greater
// than hole.last, go to step one" and "if fragment.last is less than hole.first, go to step one". A
// fragment landing in the middle leaves a hole on each side, and the next fragment has to step over
// the earlier of the two to reach the one it fills.
void test_a_fragment_filling_the_later_of_two_holes_steps_over_the_earlier(void)
{
    Ip4Reass.clear(work_a);
    // Octets 8 through 15, which breaks the opening hole in half: 0 through 7 and 16 to infinity.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 1u, 8u, 1), 141u));
    TEST_ASSERT_FALSE(IDEMIP_IP4_REASS_IO(work_a)->complete);

    // Octets 16 through 23, past the first hole entirely: step 2 goes back to step one for it.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(1, 2u, 8u, 0), 142u));
    TEST_ASSERT_FALSE(IDEMIP_IP4_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_UINT16(24u, IDEMIP_IP4_REASS_IO(work_a)->total_len);

    // And the leading hole, which is all that is left.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(2, 0u, 8u, 1), 143u));
    TEST_ASSERT_TRUE(IDEMIP_IP4_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_UINT16(24u, IDEMIP_IP4_REASS_IO(work_a)->total_len);
}

// A last fragment arriving twice names the same total data length both times, so it contradicts
// nothing: step (10)'s TDL is the value already held. The second copy fills no hole - steps 2 and 3
// pass over every one - so it is the duplicate RFC 8200 sec 4.5 permits a receiver to "drop", and the
// row stands where it was rather than being abandoned.
void test_a_last_fragment_arriving_twice_is_a_duplicate_and_not_a_contradiction(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 1u, 8u, 0), 151u));
    const embed_u8 row = IDEMIP_IP4_REASS_IO(work_a)->index;
    TEST_ASSERT_EQUAL_UINT16(16u, IDEMIP_IP4_REASS_IO(work_a)->total_len);

    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, hold_frag(work_a, fr(1, 1u, 8u, 0), 152u));
    TEST_ASSERT_EQUAL_UINT8(row, IDEMIP_IP4_REASS_IO(work_a)->index);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_IP4_REASS_HOLDING, IDEMIP_IP4_REASS_IO(work_a)->state,
                                  "a repeated last fragment abandoned the row it agrees with");

    // The row still completes, and only the first copy's descriptor was ever pinned.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(2, 0u, 8u, 1), 153u));
    TEST_ASSERT_TRUE(IDEMIP_IP4_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, reclaim_one(work_a), "the duplicate pinned a descriptor of its own");
}

// RFC 791 sec 3.2 step (10): "IF MF = 0 THEN TDL <- TL-(IHL*4)+(FO*8)". Fragment Offset 2 units is 16
// octets and the last fragment carries 24, so the total data length is 40.
void test_total_len_is_the_rfc_791_total_data_length(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 2u, 24u, 0), 111u));
    TEST_ASSERT_EQUAL_UINT16(40u, IDEMIP_IP4_REASS_IO(work_a)->total_len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(1, 0u, 16u, 1), 112u));
    TEST_ASSERT_TRUE(IDEMIP_IP4_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_UINT16(40u, IDEMIP_IP4_REASS_IO(work_a)->total_len);
}

// --- RFC 791 sec 3.2 step (15): the datagram goes on ------------------------

// Step (8) has the data "at octet FO*8", so the order of arrival does not change the datagram.
void test_the_whole_datagram_is_written_in_offset_order(void)
{
    static const embed_u8 order[6][3] = {{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}};
    for (embed_word turn = 0u; turn < 6u; turn++)
    {
        const embed_u8 *const parts[3] = {fr(0, 0u, 16u, 1), fr(1, 2u, 24u, 1), fr(2, 5u, 3u, 0)};
        Ip4Reass.clear(work_a);
        for (embed_u16 step = 0u; step < 3u; step++)
        {
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, parts[order[turn][step]], step));
            TEST_ASSERT_EQUAL(step == 2u, IDEMIP_IP4_REASS_IO(work_a)->complete);
        }
        check_whole(20u, 43u);
    }
}

// RFC 815 sec 6 has the options that need not be copied "in the first fragment only", so the header of the whole is
// the one of that fragment. The header of another fragment can have another length, and its data goes to its own place.
void test_the_whole_datagram_has_the_header_of_the_first_fragment(void)
{
    for (int turn = 0; turn < 2; turn++)
    {
        const embed_u8 *const first = frag_full(0, SRC, DST, PROTO, ID, 0u, 8u, 1, TTL_LOW, 7u);
        const embed_u8 *const last = frag_full(1, SRC, DST, PROTO, ID, 1u, 8u, 0, TTL_LOW + 1u, 6u);
        Ip4Reass.clear(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, (turn == 0) ? first : last, 131u));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, (turn == 0) ? last : first, 132u));
        TEST_ASSERT_TRUE(IDEMIP_IP4_REASS_IO(work_a)->complete);
        check_whole(28u, 16u);
        TEST_ASSERT_EQUAL_UINT8(TTL_LOW, idemip_ip4_ttl(g_whole));
        TEST_ASSERT_EQUAL_UINT32(SRC, idemip_ip4_src(g_whole));
        TEST_ASSERT_EQUAL_UINT32(DST, idemip_ip4_dst(g_whole));
        TEST_ASSERT_EQUAL_UINT8(PROTO, idemip_ip4_proto(g_whole));
        TEST_ASSERT_EQUAL_UINT16(ID, idemip_ip4_id(g_whole));
    }
}

// RFC 1122 sec 3.3.2 has a limit on the datagram that a host can put together, EMTU_R. One at the limit completes. One
// octet more is abandoned in each order of arrival, and no octet goes past the room.
//
// RFC 1122 sec 3.3.2: "SHOULD be either configurable or indefinite, and SHOULD be greater than or equal to the MTU of
// the connected network(s)."
// RFC 1122 sec 3.3.2: "There MUST be a mechanism by which the transport layer can learn MMS_R"
void test_a_datagram_longer_than_the_room_is_abandoned(void)
{
    for (int turn = 0; turn < 2; turn++)
    {
        for (embed_u16 over = 0u; over < 2u; over++)
        {
            const embed_u8 *const first = frag_full(0, SRC, DST, PROTO, ID, 0u, 48u, 1, TTL_LOW, 6u);
            const embed_u8 *const last = fr(1, 6u, (embed_u16)(28u + over), 0);
            Ip4Reass.clear(work_a);
            IDEMIP_IP4_REASS_IO(work_a)->now_ms = T0;
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_room(work_a, (turn == 0) ? first : last, 1u, 100u));
            const IdemIpStatus status = hold_room(work_a, (turn == 0) ? last : first, 2u, 100u);
            if (over == 0u)
            {
                TEST_ASSERT_EQUAL_INT(IDEMIP_OK, status);
                check_whole(24u, 76u);
                continue;
            }
            TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, status);
            TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_REASS_ABANDONED, IDEMIP_IP4_REASS_IO(work_a)->state);
            TEST_ASSERT_FALSE(IDEMIP_IP4_REASS_IO(work_a)->complete);
            TEST_ASSERT_EQUAL_HEX8_MESSAGE(WHOLE_MARK, g_whole[0], "a datagram with no room was written");
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
            TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, reclaim_one(work_a));
        }
    }
}

// A caller with no buffer has room for no datagram.
void test_a_hold_with_no_buffer_is_refused(void)
{
    Ip4Reass.clear(work_a);
    const embed_u8 *const first = fr(0, 0u, 8u, 1);
    IDEMIP_IP4_REASS_IO(work_a)->now_ms = T0;
    IDEMIP_IP4_REASS_IO(work_a)->hold_args = (Ip4ReassHoldArgs){
        .hdr = first, .whole = EMBED_NULL, .whole_cap = 1500u, .desc = 3u, .len = idemip_ip4_total_len(first)};
    Ip4Reass.hold(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP4_REASS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, reclaim_one(work_a), "a refused fragment stayed pinned");
}

// --- RFC 791 sec 3.2 step (16): the pins come back ---------------------------

// "free all reassembly resources for this BUFID". The row ends with the datagram, and its descriptors come back one
// call at a time, after which the row is free again.
void test_a_completed_row_hands_every_descriptor_back(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 0u, 8u, 1), 151u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(1, 1u, 8u, 0), 152u));
    const embed_u8 row = IDEMIP_IP4_REASS_IO(work_a)->index;
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_REASS_RECLAIM, IDEMIP_IP4_REASS_IO(work_a)->state);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_UINT16(151u, IDEMIP_IP4_REASS_IO(work_a)->desc);
    TEST_ASSERT_EQUAL_UINT16(8u, IDEMIP_IP4_REASS_IO(work_a)->len);
    TEST_ASSERT_EQUAL_UINT8(row, IDEMIP_IP4_REASS_IO(work_a)->index);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IP4_REASS_IO(work_a)->timed_out, "a complete datagram reported a timeout");

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_UINT16(152u, IDEMIP_IP4_REASS_IO(work_a)->desc);

    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, reclaim_one(work_a));

    // The row is free, so the whole datagram can be reassembled again on it.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(2, 0u, 8u, 1), 153u));
    TEST_ASSERT_EQUAL_UINT8(row, IDEMIP_IP4_REASS_IO(work_a)->index);
}

// RFC 1122 sec 3.3.2 has the Time Exceeded carry the header of the first fragment, so the first descriptor of a row
// that timed out says so, and the ones after it do not.
void test_the_first_descriptor_of_a_timed_out_row_is_marked(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 1u, 8u, 1), 172u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(1, 0u, 8u, 1), 171u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tick_at(work_a, MAXAGE_MS));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_UINT16(171u, IDEMIP_IP4_REASS_IO(work_a)->desc);
    TEST_ASSERT_TRUE(IDEMIP_IP4_REASS_IO(work_a)->timed_out);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_UINT16(172u, IDEMIP_IP4_REASS_IO(work_a)->desc);
    TEST_ASSERT_FALSE(IDEMIP_IP4_REASS_IO(work_a)->timed_out);
}

// Nothing waiting to be handed back is BUSY: a completed or timed-out row will produce one, so the
// caller comes back on a later tick.
void test_reclaim_with_nothing_waiting_is_busy(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP4_REASS_INDEX_NONE, IDEMIP_IP4_REASS_IO(work_a)->index);
}

// --- RFC 791 sec 3.2 steps (7), (17) and (19): the timer ---------------------

// RFC 791 sec 3.2 step (19): "timer expires: flush all reassembly with this BUFID", with step (7)'s "TIMER <- TLB"
// putting the lower bound at IDEMIP_IP_REASS_MAXAGE_S. One millisecond short of it, nothing goes.
//
// RFC 1122 sec 3.3.2: "There MUST be a reassembly timeout."
void test_a_partial_datagram_times_out_at_the_lower_bound(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 0u, 8u, 1), 181u));
    const embed_u8 row = IDEMIP_IP4_REASS_IO(work_a)->index;

    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, tick_at(work_a, MAXAGE_MS - 1u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP4_REASS_INDEX_NONE, IDEMIP_IP4_REASS_IO(work_a)->index);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tick_at(work_a, MAXAGE_MS));
    TEST_ASSERT_EQUAL_UINT8(row, IDEMIP_IP4_REASS_IO(work_a)->index);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_REASS_RECLAIM, IDEMIP_IP4_REASS_IO(work_a)->state);

    // And the pin comes back, which is what PLAN sec 3.5 requires of a timeout.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_UINT16(181u, IDEMIP_IP4_REASS_IO(work_a)->desc);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, tick_at(work_a, MAXAGE_MS + 1u));
}

// RFC 1122 sec 3.3.2: "The reassembly timeout value SHOULD be a fixed value, not set from the
// remaining TTL." Two fragments whose Time to Live differs by 195 seconds expire at the same instant.
void test_the_deadline_does_not_come_from_the_time_to_live(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(
        IDEMIP_OK,
        hold_frag(work_a, frag_full(0, SRC, DST, PROTO, ID, 0u, 8u, 1, 60u, (embed_u8)IDEMIP_IP4_IHL_MIN), 191u));
    Ip4Reass.clear(work_b);
    TEST_ASSERT_EQUAL_INT(
        IDEMIP_OK,
        hold_frag(work_b, frag_full(0, SRC, DST, PROTO, ID, 0u, 8u, 1, 255u, (embed_u8)IDEMIP_IP4_IHL_MIN), 192u));
    // One millisecond short of the fixed timeout neither has gone, and at it both have.
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, tick_at(work_a, MAXAGE_MS - 1u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, tick_at(work_b, MAXAGE_MS - 1u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tick_at(work_a, MAXAGE_MS));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tick_at(work_b, MAXAGE_MS));
}

// The same rule from the other side: a later fragment does not move a fixed deadline, in either
// direction, whatever Time to Live it carries.
void test_a_later_fragment_does_not_move_the_deadline(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(
        IDEMIP_OK,
        hold_frag(work_a, frag_full(0, SRC, DST, PROTO, ID, 0u, 8u, 1, 60u, (embed_u8)IDEMIP_IP4_IHL_MIN), 201u));
    TEST_ASSERT_EQUAL_INT(
        IDEMIP_OK,
        hold_frag(work_a, frag_full(1, SRC, DST, PROTO, ID, 1u, 8u, 1, 1u, (embed_u8)IDEMIP_IP4_IHL_MIN), 202u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, tick_at(work_a, MAXAGE_MS - 1u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tick_at(work_a, MAXAGE_MS));
}

// RFC 1122 sec 3.3.2: "the partially-reassembled datagram MUST be discarded and an ICMP Time Exceeded
// message sent to the source host (if fragment zero has been received)". A timeout reports both the
// source it is owed to and whether fragment zero was among the fragments held.
void test_a_timeout_reports_the_source_and_whether_fragment_zero_arrived(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(
        IDEMIP_OK,
        hold_frag(work_a, frag_full(0, SRC, DST, PROTO, ID, 0u, 8u, 1, 60u, (embed_u8)IDEMIP_IP4_IHL_MIN), 251u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tick_at(work_a, MAXAGE_MS));
    TEST_ASSERT_EQUAL_UINT32(SRC, IDEMIP_IP4_REASS_IO(work_a)->src);
    TEST_ASSERT_TRUE(IDEMIP_IP4_REASS_IO(work_a)->frag_zero);

    // A datagram whose fragment zero never arrived is discarded with no ICMP owed.
    Ip4Reass.clear(work_b);
    TEST_ASSERT_EQUAL_INT(
        IDEMIP_OK,
        hold_frag(work_b, frag_full(0, SRC, DST, PROTO, ID, 1u, 8u, 1, 60u, (embed_u8)IDEMIP_IP4_IHL_MIN), 252u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tick_at(work_b, MAXAGE_MS));
    TEST_ASSERT_EQUAL_UINT32(SRC, IDEMIP_IP4_REASS_IO(work_b)->src);
    TEST_ASSERT_FALSE(IDEMIP_IP4_REASS_IO(work_b)->frag_zero);
}

// A row that is complete has no timer. Its descriptors wait on reclaim, and none of them reports a timeout.
void test_a_completed_row_does_not_time_out(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 0u, 8u, 1), 211u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(1, 1u, 8u, 0), 212u));
    TEST_ASSERT_TRUE(IDEMIP_IP4_REASS_IO(work_a)->complete);

    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, tick_at(work_a, MAXAGE_MS));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_FALSE(IDEMIP_IP4_REASS_IO(work_a)->timed_out);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, reclaim_one(work_a));
}

// One timed-out row per call, each named, so RFC 1122 sec 3.3.2's ICMP Time Exceeded can be built for
// every one of them. The sweep is done when a call reports BUSY.
void test_the_sweep_names_every_reached_row_one_at_a_time(void)
{
    Ip4Reass.clear(work_a);
    for (unsigned int i = 0u; i < IDEMIP_IP4_REASS_DATAGRAMS; i++)
    {
        TEST_ASSERT_EQUAL_INT(
            IDEMIP_OK, hold_frag(work_a, fr_id((int)i, (embed_u16)(0x300u + i), 0u, 8u, 1), (embed_u16)(220u + i)));
    }
    int seen[IDEMIP_IP4_REASS_DATAGRAMS] = {0};
    for (unsigned int i = 0u; i < IDEMIP_IP4_REASS_DATAGRAMS; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tick_at(work_a, MAXAGE_MS));
        embed_u8 row = IDEMIP_IP4_REASS_IO(work_a)->index;
        TEST_ASSERT_TRUE(row < IDEMIP_IP4_REASS_DATAGRAMS);
        TEST_ASSERT_EQUAL_INT_MESSAGE(0, seen[row], "the same row was timed out twice");
        seen[row] = 1;
        TEST_ASSERT_TRUE(IDEMIP_IP4_REASS_IO(work_a)->frag_zero);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, tick_at(work_a, MAXAGE_MS));
    for (unsigned int i = 0u; i < IDEMIP_IP4_REASS_DATAGRAMS; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, reclaim_one(work_a));
}

// The deadline lives on a clock that wraps, so a comparison taken in the clock's own width still
// reaches a deadline the clock has passed.
void test_the_deadline_survives_the_clock_wrapping(void)
{
    Ip4Reass.clear(work_a);
    const embed_u32 late = 0xFFFFF000u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_at(work_a, fr(0, 0u, 8u, 1), 231u, late));
    // The deadline is IDEMIP_IP_REASS_MAXAGE_S past `late`, which is past the wrap.
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, tick_at(work_a, 0x00000100u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tick_at(work_a, late + (IDEMIP_IP_REASS_MAXAGE_S * 1000u)));
}

// --- capacity: BUSY where a retry can succeed --------------------------------

// The row table full is BUSY, not ERR, because the timeout sweep frees a row and the same fragment
// then lands.
void test_a_full_datagram_table_is_busy_and_the_retry_succeeds(void)
{
    Ip4Reass.clear(work_a);
    for (unsigned int i = 0u; i < IDEMIP_IP4_REASS_DATAGRAMS; i++)
    {
        TEST_ASSERT_EQUAL_INT(
            IDEMIP_OK, hold_frag(work_a, fr_id((int)i, (embed_u16)(0x400u + i), 0u, 8u, 1), (embed_u16)(240u + i)));
    }
    const embed_u8 *extra = fr_id(FRAG_SLOTS - 1, 0x4FFu, 0u, 8u, 1);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, hold_frag(work_a, extra, 249u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP4_REASS_INDEX_NONE, IDEMIP_IP4_REASS_IO(work_a)->index);

    for (unsigned int i = 0u; i < IDEMIP_IP4_REASS_DATAGRAMS; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tick_at(work_a, MAXAGE_MS));
    }
    for (unsigned int i = 0u; i < IDEMIP_IP4_REASS_DATAGRAMS; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, extra, 249u));
}

// The fragment table full is BUSY for the same reason: it is IDEMIP_MAX_PINNED_FRAMES' share of the
// receive ring, and reclaim gives one back.
void test_a_full_fragment_table_is_busy_and_the_retry_succeeds(void)
{
    Ip4Reass.clear(work_a);
    for (unsigned int i = 0u; i < IDEMIP_IP4_REASS_FRAGS; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr((int)i, (embed_u16)i, 8u, 1), (embed_u16)(250u + i)));
    }
    const embed_u8 *extra = fr(FRAG_SLOTS - 1, (embed_u16)IDEMIP_IP4_REASS_FRAGS, 8u, 1);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, hold_frag(work_a, extra, 259u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tick_at(work_a, MAXAGE_MS));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, extra, 259u));
}

// --- malformed fragments: ERR where a retry can never succeed ----------------

// RFC 791 sec 3.2: "the minimum fragment is 8 octets", so a fragment carrying no data at all fills
// no hole and never will.
void test_a_fragment_with_no_data_is_refused(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, hold_frag(work_a, fr(0, 1u, 0u, 1), 261u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, hold_frag(work_a, fr(1, 1u, 0u, 0), 262u));
}

// RFC 791 sec 3.2: "If an internet datagram is fragmented, its data portion must be broken on 8 octet
// boundaries", which binds every fragment but the last.
void test_a_non_final_fragment_off_the_eight_octet_boundary_is_refused(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, hold_frag(work_a, fr(0, 0u, 9u, 1), 271u));
    // The last fragment carries whatever is left, so any length is in order there.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(1, 1u, 9u, 0), 272u));
    TEST_ASSERT_EQUAL_UINT16(17u, IDEMIP_IP4_REASS_IO(work_a)->total_len);
}

// RFC 791 sec 3.2 step (14), "TL <- TDL+(IHL*4)": the reassembled Total Length is a 16-bit field, so a
// fragment whose last octet would carry it past 65,535 cannot belong to any datagram.
void test_a_fragment_past_the_total_length_field_is_refused(void)
{
    Ip4Reass.clear(work_a);
    // Fragment Offset at the top of its 13 bits is octet 65,528.
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, hold_frag(work_a, fr(0, (embed_u16)IDEMIP_IP4_FRAG_OFF_MASK, 8u, 0), 281u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP4_REASS_INDEX_NONE, IDEMIP_IP4_REASS_IO(work_a)->index);
}

// Once step (10) has fixed TDL, no octet of the datagram lies at or past it, so a fragment reaching
// beyond it is not part of this datagram.
void test_a_fragment_past_the_total_data_length_is_refused(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 1u, 8u, 0), 291u));
    TEST_ASSERT_EQUAL_UINT16(16u, IDEMIP_IP4_REASS_IO(work_a)->total_len);
    // Octets 8 through 23, past the total data length of 16.
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, hold_frag(work_a, fr(1, 1u, 16u, 1), 292u));
}

// Two last fragments naming different total data lengths cannot both be right, and neither becomes
// right on a retry.
void test_a_second_last_fragment_of_a_different_length_is_refused(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 1u, 8u, 0), 301u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, hold_frag(work_a, fr(1, 2u, 8u, 0), 302u));
    // The row is untouched: its total data length is still the first one's.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(2, 0u, 8u, 1), 303u));
    TEST_ASSERT_TRUE(IDEMIP_IP4_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_UINT16(16u, IDEMIP_IP4_REASS_IO(work_a)->total_len);
}

// A last fragment cannot name a total data length below octets the row already holds.
void test_a_last_fragment_below_what_is_held_is_refused(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 2u, 8u, 1), 311u));
    // Claims the datagram ends at octet 16, under the fragment already held out to 24.
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, hold_frag(work_a, fr(1, 1u, 8u, 0), 312u));
}

// The same where a last fragment is there, and the second one ends below it.
void test_a_second_last_fragment_below_the_first_is_refused(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 2u, 8u, 0), 321u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, hold_frag(work_a, fr(1, 1u, 8u, 0), 322u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(2, 0u, 16u, 1), 323u));
    TEST_ASSERT_TRUE(IDEMIP_IP4_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_UINT16(24u, IDEMIP_IP4_REASS_IO(work_a)->total_len);
}

// The header carries the fields the row is keyed and indexed on, so it goes through the RFC 1122
// sec 3.2.1 checks first. A header the caller says is shorter than its own Total Length, and one
// whose checksum does not hold, are both refused.
void test_a_malformed_header_is_refused(void)
{
    Ip4Reass.clear(work_a);
    embed_u8 *h = fr(0, 0u, 8u, 1);
    IDEMIP_IP4_REASS_IO(work_a)->now_ms = T0;
    IDEMIP_IP4_REASS_IO(work_a)->hold_args.hdr = h;
    IDEMIP_IP4_REASS_IO(work_a)->hold_args.desc = 321u;
    IDEMIP_IP4_REASS_IO(work_a)->hold_args.len = (embed_u16)(idemip_ip4_total_len(h) - 1u);
    Ip4Reass.hold(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP4_REASS_IO(work_a)->status);

    IDEMIP_IP4_REASS_IO(work_a)->hold_args.len = idemip_ip4_total_len(h);
    idemip_ip4_set_cksum(h, (embed_u16)(idemip_ip4_cksum(h) ^ 0x0100u));
    Ip4Reass.hold(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP4_REASS_IO(work_a)->status);

    IDEMIP_IP4_REASS_IO(work_a)->hold_args.hdr = EMBED_NULL;
    Ip4Reass.hold(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP4_REASS_IO(work_a)->status);
}

// A refused fragment takes no row, no fragment slot and no hole, so the whole table is still there
// afterwards.
void test_a_refused_fragment_consumes_nothing(void)
{
    Ip4Reass.clear(work_a);
    for (unsigned int i = 0u; i < 32u; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, hold_frag(work_a, fr(0, 0u, 9u, 1), 331u));
    }
    for (unsigned int i = 0u; i < IDEMIP_IP4_REASS_FRAGS; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr((int)i, (embed_u16)i, 8u, 1), (embed_u16)(340u + i)));
    }
}

// --- the borrow is the instance ----------------------------------------------

// Two reassemblers over the same buffer identifier: the fragment that completes one leaves the other
// exactly where it was.
void test_two_borrows_reassemble_independently(void)
{
    Ip4Reass.clear(work_a);
    Ip4Reass.clear(work_b);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 0u, 8u, 1), 351u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_b, fr(1, 0u, 8u, 1), 352u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(2, 1u, 8u, 0), 353u));
    TEST_ASSERT_TRUE(IDEMIP_IP4_REASS_IO(work_a)->complete);
    TEST_ASSERT_FALSE(IDEMIP_IP4_REASS_IO(work_b)->complete);

    // b still holds one fragment and no completed datagram.
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, reclaim_one(work_b));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_UINT16(351u, IDEMIP_IP4_REASS_IO(work_a)->desc);
}

// An entry is a function of its borrow alone, so a call interleaved on another borrow cannot change
// what this one reports. This is the determinism the design is named for.
void test_a_hold_is_a_function_of_its_borrow_alone(void)
{
    Ip4Reass.clear(work_a);
    Ip4Reass.clear(work_b);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 0u, 8u, 1), 361u));
    const embed_u8 row_a = IDEMIP_IP4_REASS_IO(work_a)->index;

    // b takes the same identifier and the same offsets, and finishes its datagram.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_b, fr(1, 0u, 8u, 1), 362u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_b, fr(2, 1u, 8u, 0), 363u));
    TEST_ASSERT_TRUE(IDEMIP_IP4_REASS_IO(work_b)->complete);

    // a's own last fragment reports exactly what it would have without b's calls.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(3, 1u, 8u, 0), 364u));
    TEST_ASSERT_TRUE(IDEMIP_IP4_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_UINT8(row_a, IDEMIP_IP4_REASS_IO(work_a)->index);
    TEST_ASSERT_EQUAL_UINT16(16u, IDEMIP_IP4_REASS_IO(work_a)->total_len);
}

// clear takes a borrow mid-reassembly back to empty, so nothing of the old datagram survives.
void test_clear_drops_a_reassembly_in_progress(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 0u, 8u, 1), 371u));
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, tick_at(work_a, MAXAGE_MS));
}

// --- the ECN field, RFC 3168 sec 5.3 ------------------------------------------------

// A fragment of eight octets whose TOS octet has a DSCP and this ECN codepoint.
static embed_u8 *fr_ecn(int slot, embed_u16 off_units, int mf, embed_u8 ecn)
{
    embed_u8 *const h = fr(slot, off_units, 8u, mf);
    h[1] = (embed_u8)(0xB8u | ecn);
    idemip_ip4_recksum(h);
    return h;
}

// RFC 3168 sec 5.3: "Reassembly of a fragmented packet MUST NOT lose indications of congestion." With CE on one
// fragment the datagram has CE, but not "if any of the other fragments contributing to this reassembly carries the
// Not-ECT codepoint": that one is dropped. With one codepoint on each fragment, the datagram has it. The section "does
// not place requirements" on a mixture with no CE, so there the first fragment gives it, as it gives the header.
//
// RFC 3168 sec 5.3: "if any fragment of an IP packet to be reassembled has the CE codepoint set, then one of two
// actions MUST be taken:"
// RFC 3168 sec 5.3: "Reassembly of a fragmented packet MUST NOT change the ECN codepoint when all of the fragments
// carry the same codepoint."
void test_rfc3168_the_ecn_field_of_two_fragments(void)
{
    for (embed_u8 both = 0u; both < 32u; both++)
    {
        const embed_u8 first = both & IDEMIP_ECN_MASK;
        const embed_u8 last = (embed_u8)(both >> 2) & IDEMIP_ECN_MASK;
        const embed_bool swapped = (embed_bool)(both >= 16u);
        const embed_bool ce = (embed_bool)(first == IDEMIP_ECN_CE || last == IDEMIP_ECN_CE);
        const embed_bool plain = (embed_bool)(first == IDEMIP_ECN_NOT_ECT || last == IDEMIP_ECN_NOT_ECT);
        Ip4Reass.clear(work_a);
        const embed_u8 *const a = fr_ecn(0, 0u, 1, first);
        const embed_u8 *const b = fr_ecn(1, 1u, 0, last);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, swapped ? b : a, 1u));
        const IdemIpStatus status = hold_frag(work_a, swapped ? a : b, 2u);
        const Ip4ReassIo *const io = IDEMIP_IP4_REASS_IO(work_a);
        if (ce && plain)
        {
            TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, status, "CE and Not-ECT made one datagram");
            TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_REASS_ABANDONED, io->state);
            TEST_ASSERT_FALSE(io->complete);
            continue;
        }
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, status);
        TEST_ASSERT_TRUE(io->complete);
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0xB8u | (ce ? IDEMIP_ECN_CE : first), idemip_ip4_tos(g_whole),
                                       "the DSCP and the ECN codepoint of the datagram");
        check_whole(20u, 16u);
    }
}

// "Contributing to this reassembly": a duplicate is dropped, so its codepoint does not count. A row that is free again
// has none of the codepoints of the datagram before.
void test_rfc3168_only_a_held_fragment_counts(void)
{
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr_ecn(0, 0u, 1, IDEMIP_ECN_ECT0), 1u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, hold_frag(work_a, fr_ecn(1, 0u, 1, IDEMIP_ECN_NOT_ECT), 2u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_REASS_HOLDING, IDEMIP_IP4_REASS_IO(work_a)->state);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr_ecn(1, 1u, 0, IDEMIP_ECN_CE), 3u));
    TEST_ASSERT_TRUE(IDEMIP_IP4_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_HEX8(0xB8u | IDEMIP_ECN_CE, idemip_ip4_tos(g_whole));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr_ecn(0, 0u, 1, IDEMIP_ECN_NOT_ECT), 1u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr_ecn(1, 1u, 0, IDEMIP_ECN_NOT_ECT), 2u));
    TEST_ASSERT_TRUE(IDEMIP_IP4_REASS_IO(work_a)->complete);
    TEST_ASSERT_EQUAL_HEX8(0xB8u | IDEMIP_ECN_NOT_ECT, idemip_ip4_tos(g_whole));
}

static embed_u32 wait_at(embed_u32 now_ms)
{
    IDEMIP_IP4_REASS_IO(work_a)->now_ms = now_ms;
    Ip4Reass.wait(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP4_REASS_IO(work_a)->status);
    return IDEMIP_IP4_REASS_IO(work_a)->until_ms;
}

// The wait names the millisecond that the timer of a datagram ends at. The descriptors of an ended row are due back at
// once, and after them the unit has no work.
void test_the_wait_reaches_the_end_of_a_datagram(void)
{
    Ip4Reass.wait(EMBED_NULL);
    Ip4Reass.wait(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IP4_REASS_IO(work_a)->status, "no clear ran");
    Ip4Reass.clear(work_a);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, wait_at(T0));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold_frag(work_a, fr(0, 0u, 8u, 1), 1u));
    const embed_u32 until = wait_at(T0);
    TEST_ASSERT_NOT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, until);
    TEST_ASSERT_GREATER_THAN_UINT32(1u, until);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, tick_at(work_a, T0 + until - 1u));
    TEST_ASSERT_EQUAL_UINT32(1u, wait_at(T0 + until - 1u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tick_at(work_a, T0 + until));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, wait_at(T0 + until), "a descriptor is due back");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reclaim_one(work_a));
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, wait_at(T0 + until));
}
