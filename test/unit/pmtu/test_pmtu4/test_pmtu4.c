// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// RFC 1191 Path MTU Discovery, checked the way test_phy checks a golden module:
//
//   1. the borrow is the caller's, so the suite declares it and passes it to every entry
//   2. every entry is called with a null borrow and must refuse
//   3. the borrow IS the instance, so two borrows share not one byte
//   4. an entry is a function of its borrow alone, so the same call on the same bytes repeats
//   5. BUSY and ERR are separated by whether retrying can ever succeed
//
// RFC 1191 prints no example message and no hex vector. What it does print is Table 7-1, the
// plateau column verbatim, and a set of stated properties: the sec 4 field layout, the sec 3
// bounds, the sec 5 search and its Note, and sec 6.3's aging. Those are what is asserted here.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/pmtu/pmtu4.h"

#include "support/borrows.h"
#include <unity.h>

// The borrow, the caller's. Two of them, because the borrow is the instance. A canary follows each
// so a write past the map is visible.
#define CANARY 0x5Au
#define WORK_A_BYTES ((embed_word)(IDEMIP_PMTU4_BORROW + 16))
static embed_u8 *work_a;
#define WORK_B_BYTES ((embed_word)(IDEMIP_PMTU4_BORROW + 16))
static embed_u8 *work_b;

// RFC 1191 Table 7-1, the Plateau column as printed, largest first. The suite carries its own copy
// so a change to the module's table has to be made twice to go unnoticed.
static const embed_u16 table_7_1[] = {65535u, 32000u, 17914u, 8166u, 4352u, 2002u, 1492u, 1006u, 508u, 296u, 68u};
#define TABLE_ROWS (EMBED_SIZEOF(table_7_1) / EMBED_SIZEOF(table_7_1[0]))

// A Datagram Too Big: RFC 792 Type 3 Code 4, the sec 4 unused word carrying the Next-Hop MTU in its
// low half, then the internet header of the datagram that was too big.
static embed_u8 g_msg[64];

static void put16(embed_u8 *p, embed_u16 v)
{
    p[0] = (embed_u8)(v >> 8);
    p[1] = (embed_u8)(v & 0xFFu);
}

// type, code, the whole unused word, then a quoted header of ihl words carrying dst, tos and total.
static embed_word build(embed_u8 type, embed_u8 code, embed_u32 unused, embed_u8 ihl, embed_u8 tos, embed_u16 total,
                        embed_u32 dst)
{
    mmgr_buf_zero(g_msg, EMBED_SIZEOF(g_msg));
    g_msg[0] = type;
    g_msg[1] = code;
    put16(g_msg + 2, 0u); // checksum, not this module's
    put16(g_msg + 4, (embed_u16)(unused >> 16));
    put16(g_msg + 6, (embed_u16)(unused & 0xFFFFu));
    embed_u8 *q = g_msg + 8;
    q[0] = (embed_u8)(0x40u | (ihl & 0x0Fu));
    q[1] = tos;
    put16(q + 2, total);
    q[9] = 1u; // protocol ICMP, unread here
    q[16] = (embed_u8)(dst >> 24);
    q[17] = (embed_u8)(dst >> 16);
    q[18] = (embed_u8)(dst >> 8);
    q[19] = (embed_u8)(dst & 0xFFu);
    return (embed_word)((embed_word)8u + ((embed_word)ihl * 4u));
}

// The common case: a modified router (sec 4) reporting its next-hop MTU for a 20-octet-header
// datagram of `total` octets bound for 10.0.0.1.
static embed_word datagram_too_big(embed_u16 next_hop_mtu, embed_u16 total)
{
    return build(3u, 4u, (embed_u32)next_hop_mtu, 5u, 0u, total, 0x0A000001u);
}

static void arm(embed_u8 *w, embed_word cap)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w, .val = 0, .bytes = cap);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w + IDEMIP_PMTU4_BORROW, .val = CANARY,
               .bytes = (embed_word)(cap - IDEMIP_PMTU4_BORROW));
}

static void check_canary(const embed_u8 *w, embed_word cap)
{
    for (embed_word i = IDEMIP_PMTU4_BORROW; i < cap; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, w[i], "a write landed past IDEMIP_PMTU4_BORROW");
    }
}

void setUp(void)
{
    idemip_test_borrow(&work_a, WORK_A_BYTES, idemip_owner_pmtu4);
    idemip_test_borrow(&work_b, WORK_B_BYTES, idemip_owner_pmtu4);
    arm(work_a, WORK_A_BYTES);
    arm(work_b, WORK_B_BYTES);
    mmgr_buf_zero(g_msg, EMBED_SIZEOF(g_msg));
}

void tearDown(void)
{
    check_canary(work_a, WORK_A_BYTES);
    check_canary(work_b, WORK_B_BYTES);
}

static void ready(embed_u8 *w)
{
    Pmtu4.clear(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(w)->status);
}

static embed_u16 below(embed_u8 *w, embed_u16 size)
{
    IDEMIP_PMTU4_IO(w)->plateau_args.size = size;
    Pmtu4.plateau_below(w);
    return IDEMIP_PMTU4_IO(w)->mtu;
}

// --- the borrow --------------------------------------------------------------

// Nothing to report into, so nothing is written and nothing faults.
void test_every_entry_survives_a_null_borrow(void)
{
    Pmtu4.clear(EMBED_NULL);
    Pmtu4.too_big(EMBED_NULL);
    Pmtu4.plateau_below(EMBED_NULL);
    Pmtu4.plateau_above(EMBED_NULL);
    Pmtu4.age(EMBED_NULL);
    TEST_PASS();
}

// Every entry but clear refuses a borrow that was never cleared.
void test_an_uncleared_borrow_is_refused(void)
{
    IDEMIP_PMTU4_IO(work_a)->plateau_args.size = 1500u;
    Pmtu4.plateau_below(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_PMTU4_IO(work_a)->status);
    Pmtu4.plateau_above(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_PMTU4_IO(work_a)->status);
    Pmtu4.age(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_PMTU4_IO(work_a)->status);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.msg = g_msg;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.len = datagram_too_big(1006u, 1500u);
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_PMTU4_IO(work_a)->status);
}

// The borrow IS the instance, and the operand block is in it, so two of them share no byte at all.
void test_two_borrows_share_no_byte(void)
{
    ready(work_a);
    ready(work_b);
    IDEMIP_PMTU4_IO(work_a)->plateau_args.size = 4352u;
    IDEMIP_PMTU4_IO(work_b)->plateau_args.size = 1500u;
    TEST_ASSERT_EQUAL_UINT16(4352u, IDEMIP_PMTU4_IO(work_a)->plateau_args.size);

    Pmtu4.plateau_below(work_a);
    TEST_ASSERT_EQUAL_UINT16(2002u, IDEMIP_PMTU4_IO(work_a)->mtu);
    Pmtu4.plateau_below(work_b);
    TEST_ASSERT_EQUAL_UINT16(1492u, IDEMIP_PMTU4_IO(work_b)->mtu);
    TEST_ASSERT_EQUAL_UINT16(2002u, IDEMIP_PMTU4_IO(work_a)->mtu);
}

// An entry is a function of its borrow alone, so a call interleaved on another borrow cannot change
// what this one reports. This is the determinism the design is named for.
void test_a_call_is_a_function_of_its_borrow_alone(void)
{
    ready(work_a);
    ready(work_b);
    IDEMIP_PMTU4_IO(work_a)->plateau_args.size = 8166u;
    IDEMIP_PMTU4_IO(work_b)->plateau_args.size = 300u;

    Pmtu4.plateau_below(work_a);
    embed_u16 first = IDEMIP_PMTU4_IO(work_a)->mtu;
    Pmtu4.plateau_below(work_b);
    Pmtu4.plateau_below(work_a);
    embed_u16 second = IDEMIP_PMTU4_IO(work_a)->mtu;

    TEST_ASSERT_EQUAL_UINT16(4352u, first);
    TEST_ASSERT_EQUAL_UINT16(first, second);
}

// --- Table 7-1 ---------------------------------------------------------------

// RFC 1191 sec 5's search is "the greatest plateau value that is less than the returned Total Length field",
// so asking one above each row hands that row back. RFC 791 sec 3.1 gives Total Length sixteen bits
// and Table 7-1's first row is 65535, so no length reaches over it: the search can never choose that
// row, and sec 7.1's raise is the only way to it. Every other row is walked here.
void test_every_row_of_table_7_1_is_searched(void)
{
    ready(work_a);
    for (embed_word i = 1; i < TABLE_ROWS; i++)
    {
        TEST_ASSERT_EQUAL_UINT16_MESSAGE(table_7_1[i], below(work_a, (embed_u16)(table_7_1[i] + 1u)),
                                         "a plateau of RFC 1191 Table 7-1 is missing or out of order");
    }
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(table_7_1[1], below(work_a, 65535u),
                                     "the widest Total Length still searches under the first row");
}

// The search is strict, so a length equal to a row lands on the row under it. This is the step the
// discovery process takes each round.
void test_a_length_on_a_row_steps_to_the_row_below(void)
{
    ready(work_a);
    for (embed_word i = 0; i + 1u < TABLE_ROWS; i++)
    {
        TEST_ASSERT_EQUAL_UINT16_MESSAGE(table_7_1[i + 1], below(work_a, table_7_1[i]),
                                         "the search did not step to the next plateau down");
    }
}

// sec 3: "A host MUST never reduce its estimate of the Path MTU below 68 octets", and Table 7-1 ends
// there, so nothing lies below it.
void test_no_plateau_lies_below_the_last_row(void)
{
    ready(work_a);
    IDEMIP_PMTU4_IO(work_a)->plateau_args.size = 68u;
    Pmtu4.plateau_below(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_PMTU4_IO(work_a)->mtu);

    IDEMIP_PMTU4_IO(work_a)->plateau_args.size = 20u;
    Pmtu4.plateau_below(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_PMTU4_IO(work_a)->status);
}

// sec 5: "it takes only two round-trip times to go from an FDDI MTU to an Ethernet MTU". Table 7-1
// puts FDDI at 4352 and Ethernet at 1500, and two searches land at or under 1500.
void test_fddi_reaches_ethernet_in_two_searches(void)
{
    ready(work_a);
    embed_u16 first = below(work_a, 4352u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(2002u, first);
    embed_u16 second = below(work_a, first);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(1492u, second);
    TEST_ASSERT_TRUE_MESSAGE(second <= 1500u, "two searches did not reach the RFC 894 Ethernet MTU");
}

// sec 7.1: "periodically increase the PMTU estimate to the next-highest value in the plateau table".
void test_the_raise_steps_up_the_table(void)
{
    ready(work_a);
    for (embed_word i = TABLE_ROWS; i-- > 1;)
    {
        IDEMIP_PMTU4_IO(work_a)->plateau_args.size = table_7_1[i];
        IDEMIP_PMTU4_IO(work_a)->plateau_args.first_hop_mtu = 0u;
        Pmtu4.plateau_above(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(work_a)->status);
        TEST_ASSERT_EQUAL_UINT16_MESSAGE(table_7_1[i - 1], IDEMIP_PMTU4_IO(work_a)->mtu,
                                         "the raise did not step to the next plateau up");
    }
}

// sec 7.1: "(or the first-hop MTU, if that is smaller)".
void test_the_raise_stops_at_the_first_hop_mtu(void)
{
    ready(work_a);
    IDEMIP_PMTU4_IO(work_a)->plateau_args.size = 1006u;
    IDEMIP_PMTU4_IO(work_a)->plateau_args.first_hop_mtu = 1500u;
    Pmtu4.plateau_above(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(1492u, IDEMIP_PMTU4_IO(work_a)->mtu);

    // The next plateau over 1492 is 2002, which the first hop cannot carry, so the raise stops at
    // the link itself.
    IDEMIP_PMTU4_IO(work_a)->plateau_args.size = 1492u;
    Pmtu4.plateau_above(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(1500u, IDEMIP_PMTU4_IO(work_a)->mtu);

    // And at the link's own MTU there is nothing left to raise to.
    IDEMIP_PMTU4_IO(work_a)->plateau_args.size = 1500u;
    Pmtu4.plateau_above(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_PMTU4_IO(work_a)->status);
}

// The first row of RFC 1191 Table 7-1 is "Official maximum MTU", from RFC 791, so nothing lies above it.
void test_no_plateau_lies_above_the_first_row(void)
{
    ready(work_a);
    IDEMIP_PMTU4_IO(work_a)->plateau_args.size = 65535u;
    IDEMIP_PMTU4_IO(work_a)->plateau_args.first_hop_mtu = 0u;
    Pmtu4.plateau_above(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_PMTU4_IO(work_a)->status);
}

// --- the Datagram Too Big ----------------------------------------------------

// sec 4: the router "MUST include the MTU of that next-hop network in the low-order 16 bits of the
// ICMP header field that is labelled unused".
//
// RFC 1191 sec 3: "When a host receives a Datagram Too Big message, it MUST reduce its estimate of the PMTU for the
// relevant path, based on the value of the Next-Hop MTU field in the message" RFC 1191 sec 3: "after receiving a
// Datagram Too Big message, a host MUST attempt to avoid eliciting more such messages in the near future." RFC 1191 sec
// 3: "Hosts using PMTU Discovery MUST detect decreases in Path MTU as fast as possible."
void test_the_next_hop_mtu_is_the_estimate(void)
{
    ready(work_a);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.msg = g_msg;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.len = datagram_too_big(1006u, 1500u);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.held = 1500u;
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(1006u, IDEMIP_PMTU4_IO(work_a)->next_hop_mtu);
    TEST_ASSERT_EQUAL_UINT16(1006u, IDEMIP_PMTU4_IO(work_a)->mtu);
    TEST_ASSERT_TRUE(IDEMIP_PMTU4_IO(work_a)->decreased);
    TEST_ASSERT_FALSE(IDEMIP_PMTU4_IO(work_a)->old_style);
}

// sec 4: "The high-order 16 bits remain unused, and MUST be set to zero." A sender that ignored that
// must not move the estimate, so only the low half is read.
void test_only_the_low_half_of_the_unused_word_is_read(void)
{
    ready(work_a);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.msg = g_msg;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.len = build(3u, 4u, 0xDEAD03F6u, 5u, 0u, 1500u, 0x0A000001u);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.held = 1500u;
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(1014u, IDEMIP_PMTU4_IO(work_a)->mtu); // 0x03F6
}

// sec 6.2: "A path is identified by a source address, a destination address and an IP
// type-of-service", and sec 5: the message "contain[s] the IP header of the original datagram".
void test_the_path_comes_from_the_quoted_header(void)
{
    ready(work_a);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.msg = g_msg;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.len = build(3u, 4u, 296u, 5u, 0x10u, 1500u, 0xC0A80105u);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.held = 1500u;
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX32(0xC0A80105u, IDEMIP_PMTU4_IO(work_a)->dst);
    TEST_ASSERT_EQUAL_HEX8(0x10u, IDEMIP_PMTU4_IO(work_a)->tos);
    TEST_ASSERT_EQUAL_UINT16(1500u, IDEMIP_PMTU4_IO(work_a)->total_len);
}

// sec 4: "This field will never contain a value less than 68, since every router must be able to
// forward a datagram of 68 octets without fragmentation", and sec 3 forbids reducing below it. A
// message claiming less can never be applied, so it is ERR and not BUSY.
// RFC 1191 sec 3: "A host MUST never reduce its estimate of the Path MTU below 68 octets."
void test_a_next_hop_mtu_below_68_is_refused(void)
{
    ready(work_a);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.msg = g_msg;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.len = datagram_too_big(67u, 1500u);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.held = 1500u;
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_PMTU4_IO(work_a)->mtu);

    // 68 itself is RFC 791's minimum and is accepted.
    IDEMIP_PMTU4_IO(work_a)->too_big_args.len = datagram_too_big(68u, 1500u);
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(68u, IDEMIP_PMTU4_IO(work_a)->mtu);
}

// RFC 1191 sec 2 names one message: Destination Unreachable with "a code meaning fragmentation needed and DF
// set", RFC 792's Type 3 Code 4. Nothing else moves a path MTU.
void test_another_type_or_code_is_refused(void)
{
    ready(work_a);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.msg = g_msg;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.held = 1500u;

    IDEMIP_PMTU4_IO(work_a)->too_big_args.len = build(3u, 1u, 1006u, 5u, 0u, 1500u, 0x0A000001u);
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_PMTU4_IO(work_a)->status, "code 1 is host unreachable");

    IDEMIP_PMTU4_IO(work_a)->too_big_args.len = build(11u, 4u, 1006u, 5u, 0u, 1500u, 0x0A000001u);
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_PMTU4_IO(work_a)->status, "type 11 is time exceeded");
}

// The quoted internet header is where the path and the Total Length are, so a message short of it,
// or one whose quote is not an internet header, is refused.
void test_a_message_without_a_whole_quoted_header_is_refused(void)
{
    ready(work_a);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.msg = g_msg;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.held = 1500u;

    (void)datagram_too_big(1006u, 1500u);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.len = (embed_word)IDEMIP_PMTU4_MSG_MIN - 1u;
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_PMTU4_IO(work_a)->status);

    // An IHL of 8 words needs 32 quoted octets, and only 20 are here.
    IDEMIP_PMTU4_IO(work_a)->too_big_args.len = (embed_word)(build(3u, 4u, 1006u, 8u, 0u, 1500u, 0x0A000001u) - 12u);
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_PMTU4_IO(work_a)->status);

    // Version 6 in the quote, and an IHL below RFC 791's five words.
    IDEMIP_PMTU4_IO(work_a)->too_big_args.len = datagram_too_big(1006u, 1500u);
    g_msg[8] = 0x65u;
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_PMTU4_IO(work_a)->status);
    g_msg[8] = 0x44u;
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_PMTU4_IO(work_a)->status);
}

// sec 3: "A Datagram Too Big message from an unmodified router can be recognized by the presence of
// a zero in the (newly-defined) Next-Hop MTU field", and sec 5 then searches Table 7-1 from the
// returned Total Length.
//
// RFC 1191 sec 3: "the host MUST force the PMTU Discovery process to converge."
// RFC 1191 sec 3: "Hosts MUST be able to deal with Datagram Too Big messages that do not include the next-hop MTU"
void test_an_old_style_message_searches_the_plateau_table(void)
{
    ready(work_a);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.msg = g_msg;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.len = datagram_too_big(0u, 4000u);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.held = 4352u;
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_TRUE(IDEMIP_PMTU4_IO(work_a)->old_style);
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_PMTU4_IO(work_a)->next_hop_mtu);
    TEST_ASSERT_EQUAL_UINT16(2002u, IDEMIP_PMTU4_IO(work_a)->mtu); // the greatest plateau under 4000
    TEST_ASSERT_TRUE(IDEMIP_PMTU4_IO(work_a)->decreased);
}

// sec 5's Note on 4.2BSD-derived routers: "If the Total Length field returned is not less than the
// current PMTU estimate, it must be reduced by 4 times the value of the returned Header Length
// field." A quoted length of 1500 against an estimate of 1500 is corrected to 1480, whose greatest
// plateau is 1006 rather than the 1492 an uncorrected length would have chosen.
void test_the_returned_total_length_is_corrected(void)
{
    ready(work_a);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.msg = g_msg;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.len = datagram_too_big(0u, 1500u);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.held = 1500u;
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(1480u, IDEMIP_PMTU4_IO(work_a)->total_len);
    TEST_ASSERT_EQUAL_UINT16(1006u, IDEMIP_PMTU4_IO(work_a)->mtu);

    // A length already under the estimate is used as it stands.
    IDEMIP_PMTU4_IO(work_a)->too_big_args.len = datagram_too_big(0u, 1499u);
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(1499u, IDEMIP_PMTU4_IO(work_a)->total_len);
    TEST_ASSERT_EQUAL_UINT16(1492u, IDEMIP_PMTU4_IO(work_a)->mtu);
}

// sec 3: "A host MUST not increase its estimate of the Path MTU in response to the contents of a
// Datagram Too Big message. A message purporting to announce an increase in the Path MTU might be a
// stale datagram... a false packet injected as part of a denial-of-service attack".
void test_a_message_never_raises_the_estimate(void)
{
    ready(work_a);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.msg = g_msg;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.len = datagram_too_big(4352u, 1500u);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.held = 1006u;
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(4352u, IDEMIP_PMTU4_IO(work_a)->next_hop_mtu, "the field is reported as it came");
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(1006u, IDEMIP_PMTU4_IO(work_a)->mtu, "the held estimate must stand");
    TEST_ASSERT_FALSE(IDEMIP_PMTU4_IO(work_a)->decreased);

    // The same message, exactly at the held estimate, is not a decrease either.
    IDEMIP_PMTU4_IO(work_a)->too_big_args.len = datagram_too_big(1006u, 1500u);
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(1006u, IDEMIP_PMTU4_IO(work_a)->mtu);
    TEST_ASSERT_FALSE(IDEMIP_PMTU4_IO(work_a)->decreased);
}

// sec 6.2: "The PMTU fields in these route entries should be initialized to be the MTU of the
// associated first-hop data link", so a row carrying no estimate already has one, and the first
// message that names the path decreases it from there.
void test_a_path_with_no_estimate_takes_the_first_message(void)
{
    ready(work_a);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.msg = g_msg;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.len = datagram_too_big(296u, 1500u);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.held = 0u;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.first_hop_mtu = 1500u;
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(296u, IDEMIP_PMTU4_IO(work_a)->mtu);
    TEST_ASSERT_TRUE(IDEMIP_PMTU4_IO(work_a)->decreased);
}

// sec 3: "A host MUST not increase its estimate of the Path MTU in response to the contents of a
// Datagram Too Big message." A path with no cached estimate is bounded by its first hop, so a forged
// message naming a larger MTU cannot raise it. sec 8: "A host, however, should never raise its
// estimate of the PMTU based on a Datagram Too Big message, so should not be vulnerable to this
// attack."
void test_a_path_with_no_estimate_is_still_bounded_by_the_first_hop(void)
{
    // A Next-Hop MTU far above the first hop.
    ready(work_a);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.msg = g_msg;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.len = datagram_too_big(9000u, 1500u);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.held = 0u;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.first_hop_mtu = 1500u;
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(1500u, IDEMIP_PMTU4_IO(work_a)->mtu);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_PMTU4_IO(work_a)->decreased, "a raise was reported as a decrease");

    // The sec 5 search path: Next-Hop MTU zero and a quoted Total Length of 65535.
    ready(work_a);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.msg = g_msg;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.len = datagram_too_big(0u, 65535u);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.held = 0u;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.first_hop_mtu = 1500u;
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_PMTU4_IO(work_a)->mtu <= 1500u, "the estimate rose above the first hop");
    TEST_ASSERT_FALSE(IDEMIP_PMTU4_IO(work_a)->decreased);
}

// --- aging -------------------------------------------------------------------

// sec 6.3 initializes the timestamp "to a reserved value, indicating that the PMTU has never been
// changed", which is a row carrying no estimate. Nothing to raise now, and a Datagram Too Big makes
// something to raise, so it is BUSY and not ERR.
void test_a_row_that_was_never_decreased_is_busy(void)
{
    ready(work_a);
    IDEMIP_PMTU4_IO(work_a)->age_args.pmtu = 0u;
    IDEMIP_PMTU4_IO(work_a)->age_args.stamp_ms = 0u;
    IDEMIP_PMTU4_IO(work_a)->age_args.first_hop_mtu = 1500u;
    IDEMIP_PMTU4_IO(work_a)->now_ms = 10u * 60u * 1000u;
    Pmtu4.age(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_PMTU4_IO(work_a)->mtu);
}

// sec 3: an increase attempt "MUST NOT be done less than 5 minutes after a Datagram Too Big message
// has been received for the given destination", and IDEMIP_PMTU4_INCREASE_MS is the recommended
// twice that. One millisecond short is BUSY; the interval itself is due.
// RFC 1191 sec 3: "because the likelihood is that the PMTU will not have increased, this MUST be done at infrequent
// intervals."
void test_the_raise_waits_out_the_interval(void)
{
    ready(work_a);
    IDEMIP_PMTU4_IO(work_a)->age_args.pmtu = 1006u;
    IDEMIP_PMTU4_IO(work_a)->age_args.stamp_ms = 1000u;
    IDEMIP_PMTU4_IO(work_a)->age_args.first_hop_mtu = 1500u;

    IDEMIP_PMTU4_IO(work_a)->now_ms = 1000u + (embed_u32)IDEMIP_PMTU4_INCREASE_MS - 1u;
    Pmtu4.age(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_PMTU4_IO(work_a)->status);

    IDEMIP_PMTU4_IO(work_a)->now_ms = 1000u + (embed_u32)IDEMIP_PMTU4_INCREASE_MS;
    Pmtu4.age(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(1492u, IDEMIP_PMTU4_IO(work_a)->mtu);
}

// sec 6.3: "the PMTU estimate is set to the MTU of the associated first hop", reached by sec 7.1's
// step. Two ages take 1006 to 1492 and then to the link's own 1500.
void test_the_raise_climbs_to_the_first_hop_mtu(void)
{
    ready(work_a);
    IDEMIP_PMTU4_IO(work_a)->age_args.pmtu = 1006u;
    IDEMIP_PMTU4_IO(work_a)->age_args.stamp_ms = 0u;
    IDEMIP_PMTU4_IO(work_a)->age_args.first_hop_mtu = 1500u;
    IDEMIP_PMTU4_IO(work_a)->now_ms = (embed_u32)IDEMIP_PMTU4_INCREASE_MS;
    Pmtu4.age(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(1492u, IDEMIP_PMTU4_IO(work_a)->mtu);

    // sec 3 puts a minute between successive raises, so the next climb waits out that interval.
    IDEMIP_PMTU4_IO(work_a)->age_args.pmtu = 1492u;
    IDEMIP_PMTU4_IO(work_a)->age_args.raise_ms = IDEMIP_PMTU4_IO(work_a)->now_ms;
    IDEMIP_PMTU4_IO(work_a)->now_ms += (embed_u32)IDEMIP_PMTU4_RAISE_MS;
    Pmtu4.age(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(1500u, IDEMIP_PMTU4_IO(work_a)->mtu);

    // At the first hop's MTU there is nothing left to raise: BUSY, since a later decrease makes
    // room for another climb.
    IDEMIP_PMTU4_IO(work_a)->age_args.pmtu = 1500u;
    IDEMIP_PMTU4_IO(work_a)->age_args.raise_ms = IDEMIP_PMTU4_IO(work_a)->now_ms;
    IDEMIP_PMTU4_IO(work_a)->now_ms += (embed_u32)IDEMIP_PMTU4_RAISE_MS;
    Pmtu4.age(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_PMTU4_IO(work_a)->status);
}

// sec 3: "An attempt to detect an increase (by sending a datagram larger than the current estimate)
// MUST NOT be done ... less than 1 minute after a previous, successful attempted increase."
void test_a_second_raise_inside_the_interval_is_refused(void)
{
    ready(work_a);
    IDEMIP_PMTU4_IO(work_a)->age_args.pmtu = 1006u;
    IDEMIP_PMTU4_IO(work_a)->age_args.stamp_ms = 0u;
    IDEMIP_PMTU4_IO(work_a)->age_args.first_hop_mtu = 1500u;
    IDEMIP_PMTU4_IO(work_a)->now_ms = (embed_u32)IDEMIP_PMTU4_INCREASE_MS;
    Pmtu4.age(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(1492u, IDEMIP_PMTU4_IO(work_a)->mtu);

    // One millisecond later, feeding the raised estimate back: refused.
    IDEMIP_PMTU4_IO(work_a)->age_args.pmtu = 1492u;
    IDEMIP_PMTU4_IO(work_a)->age_args.raise_ms = IDEMIP_PMTU4_IO(work_a)->now_ms;
    IDEMIP_PMTU4_IO(work_a)->now_ms += 1u;
    Pmtu4.age(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_PMTU4_IO(work_a)->status);

    // One millisecond short of the interval, still refused; at it, allowed.
    IDEMIP_PMTU4_IO(work_a)->now_ms =
        IDEMIP_PMTU4_IO(work_a)->age_args.raise_ms + (embed_u32)IDEMIP_PMTU4_RAISE_MS - 1u;
    Pmtu4.age(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_PMTU4_IO(work_a)->status);
    IDEMIP_PMTU4_IO(work_a)->now_ms = IDEMIP_PMTU4_IO(work_a)->age_args.raise_ms + (embed_u32)IDEMIP_PMTU4_RAISE_MS;
    Pmtu4.age(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(work_a)->status);
}

// A first hop that cannot carry the 68 octets RFC 791 requires of every router is not a link an
// estimate can be raised to, and no later call changes that: ERR, not BUSY.
void test_a_first_hop_below_68_is_refused(void)
{
    ready(work_a);
    IDEMIP_PMTU4_IO(work_a)->age_args.pmtu = 296u;
    IDEMIP_PMTU4_IO(work_a)->age_args.stamp_ms = 0u;
    IDEMIP_PMTU4_IO(work_a)->age_args.first_hop_mtu = 67u;
    IDEMIP_PMTU4_IO(work_a)->now_ms = (embed_u32)IDEMIP_PMTU4_INCREASE_MS;
    Pmtu4.age(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_PMTU4_IO(work_a)->status);
}

// The clock is a wrapping millisecond count, so an interval that straddles the wrap is still one
// interval.
void test_the_interval_survives_a_clock_wrap(void)
{
    ready(work_a);
    IDEMIP_PMTU4_IO(work_a)->age_args.pmtu = 1006u;
    IDEMIP_PMTU4_IO(work_a)->age_args.stamp_ms = 0xFFFFFFFFu - 1000u;
    IDEMIP_PMTU4_IO(work_a)->age_args.first_hop_mtu = 1500u;
    IDEMIP_PMTU4_IO(work_a)->now_ms = (embed_u32)(0xFFFFFFFFu - 1000u + (embed_u32)IDEMIP_PMTU4_INCREASE_MS);
    Pmtu4.age(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(1492u, IDEMIP_PMTU4_IO(work_a)->mtu);
}

// The same call on the same bytes reports the same thing, however often it runs.
void test_the_same_message_repeats(void)
{
    ready(work_a);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.msg = g_msg;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.len = datagram_too_big(0u, 8166u);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.held = 17914u;
    Pmtu4.too_big(work_a);
    embed_u16 first = IDEMIP_PMTU4_IO(work_a)->mtu;
    embed_u32 dst = IDEMIP_PMTU4_IO(work_a)->dst;
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_UINT16(first, IDEMIP_PMTU4_IO(work_a)->mtu);
    TEST_ASSERT_EQUAL_HEX32(dst, IDEMIP_PMTU4_IO(work_a)->dst);
    TEST_ASSERT_EQUAL_UINT16(4352u, first);
}

// --- an estimate that is already held -------------------------------------------

// RFC 1191 sec 5 has a host that already holds an estimate lower the message against it: sec 3 says
// "a host MUST not increase its estimate of the Path MTU in response to the contents of a Datagram
// Too Big message", so a message naming more than the estimate leaves it where it is, and only one
// naming less is a decrease. A message with nothing in it at all is no message.
void test_a_message_is_read_against_the_estimate_already_held(void)
{
    ready(work_a);

    IDEMIP_PMTU4_IO(work_a)->too_big_args.msg = EMBED_NULL;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.len = 64u;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.first_hop_mtu = 1500u;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.held = 0u;
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_PMTU4_IO(work_a)->status, "a call with no message was taken");

    // A router naming 1500 where the estimate already stands at 1006: the estimate holds.
    IDEMIP_PMTU4_IO(work_a)->too_big_args.msg = g_msg;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.len = datagram_too_big(1500u, 4000u);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.first_hop_mtu = 1500u;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.held = 1006u;
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(1006u, IDEMIP_PMTU4_IO(work_a)->mtu,
                                     "a message naming more than the estimate raised it");
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_PMTU4_IO(work_a)->decreased, "a message that raised nothing reported a decrease");

    // And one naming less, which is the decrease.
    IDEMIP_PMTU4_IO(work_a)->too_big_args.len = datagram_too_big(576u, 4000u);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.first_hop_mtu = 1500u;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.held = 1006u;
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(576u, IDEMIP_PMTU4_IO(work_a)->mtu);
    TEST_ASSERT_TRUE(IDEMIP_PMTU4_IO(work_a)->decreased);
}

// sec 6.2 initializes a row's estimate to "the MTU of the associated first-hop data link", so a
// caller that names neither an estimate nor a first hop has no ceiling to hold the message under -
// and what the message names is the estimate, with nothing to compare it against.
void test_a_caller_naming_no_estimate_and_no_first_hop_takes_what_the_message_names(void)
{
    ready(work_a);

    IDEMIP_PMTU4_IO(work_a)->too_big_args.msg = g_msg;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.len = datagram_too_big(1006u, 4000u);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.held = 0u;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.first_hop_mtu = 0u;
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(1006u, IDEMIP_PMTU4_IO(work_a)->mtu,
                                     "the next-hop MTU the router named was not the estimate");
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_PMTU4_IO(work_a)->decreased,
                              "a decrease was reported against an estimate that was never held");

    // The old-style message the same way: the length that failed is all there is to go on.
    IDEMIP_PMTU4_IO(work_a)->too_big_args.len = datagram_too_big(0u, 1500u);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.held = 0u;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.first_hop_mtu = 0u;
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_TRUE(IDEMIP_PMTU4_IO(work_a)->old_style);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_PMTU4_IO(work_a)->mtu < 1500u, "the plateau below the length was not taken");
}

// RFC 1191 sec 5: an unmodified router sends the message with the MTU field zero, and the message
// still "contain[s] the IP header of the original datagram, which contains the Total Length of the
// datagram that was too big to be forwarded" - so the plateau below that length is what is taken.
// Where the estimate already held is at or under that length, the header is taken off first, since
// the length that failed is the one the estimate has to fall under.
void test_an_old_style_message_is_read_against_the_estimate_too(void)
{
    ready(work_a);

    // The estimate already stands at 1006 and the datagram that failed was 1006 octets.
    IDEMIP_PMTU4_IO(work_a)->too_big_args.msg = g_msg;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.len = datagram_too_big(0u, 1006u);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.first_hop_mtu = 1500u;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.held = 1006u;
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_PMTU4_IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_PMTU4_IO(work_a)->old_style, "the message was not read as an old-style one");
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_PMTU4_IO(work_a)->mtu < 1006u,
                             "the estimate did not fall below the length that failed");

    // A quoted datagram whose Total Length is its header and no more: there is nothing below it.
    IDEMIP_PMTU4_IO(work_a)->too_big_args.len = datagram_too_big(0u, 20u);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.first_hop_mtu = 1500u;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.held = 20u;
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_PMTU4_IO(work_a)->status,
                                  "a datagram of nothing but its header set an estimate");

    // And one under the smallest plateau sec 5 Table 7-1 lists, which has none below it either.
    IDEMIP_PMTU4_IO(work_a)->too_big_args.len = datagram_too_big(0u, 68u);
    IDEMIP_PMTU4_IO(work_a)->too_big_args.first_hop_mtu = 1500u;
    IDEMIP_PMTU4_IO(work_a)->too_big_args.held = 0u;
    Pmtu4.too_big(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_PMTU4_IO(work_a)->status,
                                  "a length under the last plateau found one below it");
}

// sec 6.4 raises the estimate "to the next-highest value in the plateau table (or the first-hop MTU,
// if that is smaller)". A size above the last plateau has none higher, so the first hop is what is
// left - on the search itself and on the age that uses it.
void test_a_size_above_the_last_plateau_is_held_to_the_first_hop(void)
{
    ready(work_a);

    IDEMIP_PMTU4_IO(work_a)->plateau_args.size = 65535u;
    IDEMIP_PMTU4_IO(work_a)->plateau_args.first_hop_mtu = 1500u;
    Pmtu4.plateau_above(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_PMTU4_IO(work_a)->status,
                                  "a size above the last plateau found one above it after all");

    IDEMIP_PMTU4_IO(work_a)->age_args.pmtu = 65535u;
    IDEMIP_PMTU4_IO(work_a)->age_args.first_hop_mtu = 1500u;
    IDEMIP_PMTU4_IO(work_a)->age_args.raise_ms = 0u;
    IDEMIP_PMTU4_IO(work_a)->age_args.stamp_ms = 0u;
    IDEMIP_PMTU4_IO(work_a)->now_ms = (embed_u32)IDEMIP_PMTU4_INCREASE_MS + 1u;
    Pmtu4.age(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_PMTU4_IO(work_a)->status,
                                  "an estimate already past the first hop was raised anyway");
}
