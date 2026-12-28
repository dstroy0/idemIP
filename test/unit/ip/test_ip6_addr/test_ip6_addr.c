// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// ip6_addr against RFC 4291 sec 2 and RFC 4007 sec 4 through sec 6.
//
// The vectors are the RFCs' own printed addresses: sec 2.2's four text-representation examples,
// sec 2.4's type table, sec 2.7's four NTP-server scopes, and sec 2.7.1's worked solicited-node
// example. Where a section prints no example the case asserts the property its text states.
//
// Same six checks every unit's suite carries:
//   1. the borrow is the caller's, so the suite declares it and passes it to every entry
//   2. every entry is called with a null borrow and must refuse
//   3. the borrow IS the instance, so two borrows share not one byte
//   4. an entry is a function of its borrow alone, so the same call on the same bytes repeats
//   5. the vectors are the RFC's own
//   6. BUSY and ERR are separated by whether retrying can ever succeed
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/ip/ip6_addr.h"

#include "src/ip/ipv6_defines.h"
#include "support/borrows.h"
#include <unity.h>

// Eight 16-bit pieces, the "preferred form" of RFC 4291 sec 2.2.
typedef struct
{
    embed_u8 *out;
    embed_u16 g0;
    embed_u16 g1;
    embed_u16 g2;
    embed_u16 g3;
    embed_u16 g4;
    embed_u16 g5;
    embed_u16 g6;
    embed_u16 g7;
} A6Args;

static void a6_ctx(const A6Args *args)
{
    const embed_u16 g[8] = {args->g0, args->g1, args->g2, args->g3, args->g4, args->g5, args->g6, args->g7};
    for (int i = 0; i < 8; i++)
    {
        args->out[i * 2] = (embed_u8)(g[i] >> 8);
        args->out[i * 2 + 1] = (embed_u8)(g[i] & 0xFFu);
    }
}

#define a6(...) EMBED_CALL(a6_ctx, A6Args, __VA_ARGS__)

static embed_u8 addr_a[IDEMIP_IP6_ADDR_LEN];
static embed_u8 addr_b[IDEMIP_IP6_ADDR_LEN];
static embed_u8 want[IDEMIP_IP6_ADDR_LEN];

// The borrow, the caller's. Two of them, because the borrow is the instance. A canary follows each
// so a write past the map is visible.
#define CANARY 0x5Au
#define WORK_A_BYTES ((embed_word)(IDEMIP_IP6_ADDR_BORROW + 16))
static embed_u8 *work_a;
#define WORK_B_BYTES ((embed_word)(IDEMIP_IP6_ADDR_BORROW + 16))
static embed_u8 *work_b;

static void arm(embed_u8 *w, embed_word cap)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w, .val = 0, .bytes = cap);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w + IDEMIP_IP6_ADDR_BORROW, .val = CANARY,
               .bytes = (embed_word)(cap - IDEMIP_IP6_ADDR_BORROW));
}

static void check_canary(const embed_u8 *w, embed_word cap)
{
    for (embed_word i = IDEMIP_IP6_ADDR_BORROW; i < cap; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, w[i], "a write landed past IDEMIP_IP6_ADDR_BORROW");
    }
}

void setUp(void)
{
    idemip_test_borrow(&work_a, WORK_A_BYTES, idemip_owner_ip6_addr);
    idemip_test_borrow(&work_b, WORK_B_BYTES, idemip_owner_ip6_addr);
    arm(work_a, WORK_A_BYTES);
    arm(work_b, WORK_B_BYTES);
    mmgr_buf_zero(addr_a, EMBED_SIZEOF(addr_a));
    mmgr_buf_zero(addr_b, EMBED_SIZEOF(addr_b));
    mmgr_buf_zero(want, EMBED_SIZEOF(want));
}

void tearDown(void)
{
    check_canary(work_a, WORK_A_BYTES);
    check_canary(work_b, WORK_B_BYTES);
}

static void classify(embed_u8 *w, const embed_u8 *addr)
{
    IDEMIP_IP6_ADDR_IO(w)->classify_args.addr = addr;
    Ip6Addr.classify(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_ADDR_IO(w)->status);
}

static void zone_of(embed_u8 *w, const embed_u8 *addr, embed_u8 netif)
{
    IDEMIP_IP6_ADDR_IO(w)->zone_args.addr = addr;
    IDEMIP_IP6_ADDR_IO(w)->zone_args.netif = netif;
    Ip6Addr.zone(w);
}

// --- the borrow --------------------------------------------------------------

void test_every_entry_survives_a_null_borrow(void)
{
    Ip6Addr.clear(EMBED_NULL);
    Ip6Addr.classify(EMBED_NULL);
    Ip6Addr.solicited(EMBED_NULL);
    Ip6Addr.zone(EMBED_NULL);
    Ip6Addr.match(EMBED_NULL);
    TEST_PASS();
}

void test_two_borrows_share_no_byte(void)
{
    Ip6Addr.clear(work_a);
    Ip6Addr.clear(work_b);
    a6(addr_a, 0xFE80u, 0, 0, 0, 0, 0, 0, 1u);
    a6(addr_b, 0xFF02u, 0, 0, 0, 0, 0, 0, 1u);

    IDEMIP_IP6_ADDR_IO(work_a)->classify_args.addr = addr_a;
    IDEMIP_IP6_ADDR_IO(work_b)->classify_args.addr = addr_b;
    TEST_ASSERT_EQUAL_PTR(addr_a, IDEMIP_IP6_ADDR_IO(work_a)->classify_args.addr);
    TEST_ASSERT_EQUAL_PTR(addr_b, IDEMIP_IP6_ADDR_IO(work_b)->classify_args.addr);

    Ip6Addr.classify(work_a);
    Ip6Addr.classify(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_TYPE_LINK_LOCAL, IDEMIP_IP6_ADDR_IO(work_a)->type);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_TYPE_MULTICAST, IDEMIP_IP6_ADDR_IO(work_b)->type);
}

void test_a_call_is_a_function_of_its_borrow_alone(void)
{
    Ip6Addr.clear(work_a);
    Ip6Addr.clear(work_b);
    a6(addr_a, 0x4037u, 0, 0, 0, 0x0001u, 0x0800u, 0x200Eu, 0x8C6Cu);
    a6(addr_b, 0x2001u, 0x0DB8u, 0, 0, 0, 0, 0, 1u);

    IDEMIP_IP6_ADDR_IO(work_a)->solicited_args.addr = addr_a;
    IDEMIP_IP6_ADDR_IO(work_b)->solicited_args.addr = addr_b;

    Ip6Addr.solicited(work_a);
    embed_u8 first[IDEMIP_IP6_ADDR_LEN];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = first, .at = IDEMIP_IP6_ADDR_IO(work_a)->solicited,
               .size = IDEMIP_IP6_ADDR_LEN);
    Ip6Addr.solicited(work_b);
    Ip6Addr.solicited(work_a);

    TEST_ASSERT_EQUAL_UINT8_ARRAY(first, IDEMIP_IP6_ADDR_IO(work_a)->solicited, IDEMIP_IP6_ADDR_LEN);
}

// Zeroed, never cleared: every entry must refuse rather than answer out of whatever was in the
// bytes. ERR and not BUSY, because no later tick clears the borrow for the caller.
void test_uncleared_borrow_refuses_work(void)
{
    a6(addr_a, 0xFE80u, 0, 0, 0, 0, 0, 0, 1u);
    IDEMIP_IP6_ADDR_IO(work_a)->classify_args.addr = addr_a;
    IDEMIP_IP6_ADDR_IO(work_a)->solicited_args.addr = addr_a;
    IDEMIP_IP6_ADDR_IO(work_a)->zone_args.addr = addr_a;
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.a = addr_a;
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.b = addr_a;

    Ip6Addr.classify(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_ADDR_IO(work_a)->status);
    Ip6Addr.solicited(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_ADDR_IO(work_a)->status);
    Ip6Addr.zone(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_ADDR_IO(work_a)->status);
    Ip6Addr.match(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_ADDR_IO(work_a)->status);
}

void test_a_null_address_is_refused(void)
{
    Ip6Addr.clear(work_a);
    IDEMIP_IP6_ADDR_IO(work_a)->classify_args.addr = EMBED_NULL;
    Ip6Addr.classify(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_ADDR_IO(work_a)->status);
    IDEMIP_IP6_ADDR_IO(work_a)->solicited_args.addr = EMBED_NULL;
    Ip6Addr.solicited(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_ADDR_IO(work_a)->status);
}

// --- RFC 4291 sec 2.4, the type table ----------------------------------------

// "Unspecified 00...0 (128 bits) ::/128" and "Loopback 00...1 (128 bits) ::1/128", which sec 2.2
// prints as 0:0:0:0:0:0:0:0 and 0:0:0:0:0:0:0:1.
void test_sec2_4_unspecified_and_loopback(void)
{
    Ip6Addr.clear(work_a);
    a6(addr_a, 0, 0, 0, 0, 0, 0, 0, 0);
    classify(work_a, addr_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_TYPE_UNSPECIFIED, IDEMIP_IP6_ADDR_IO(work_a)->type);

    a6(addr_a, 0, 0, 0, 0, 0, 0, 0, 1u);
    classify(work_a, addr_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_TYPE_LOOPBACK, IDEMIP_IP6_ADDR_IO(work_a)->type);
}

// "Multicast 11111111 FF00::/8" and "Link-Local unicast 1111111010 FE80::/10".
void test_sec2_4_multicast_and_link_local(void)
{
    Ip6Addr.clear(work_a);
    a6(addr_a, 0xFF00u, 0, 0, 0, 0, 0, 0, 0);
    classify(work_a, addr_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_TYPE_MULTICAST, IDEMIP_IP6_ADDR_IO(work_a)->type);

    a6(addr_a, 0xFE80u, 0, 0, 0, 0, 0, 0, 1u);
    classify(work_a, addr_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_TYPE_LINK_LOCAL, IDEMIP_IP6_ADDR_IO(work_a)->type);

    // The tenth bit is what ends the prefix: FEBF:: is still link-local, FEC0:: is not.
    a6(addr_a, 0xFEBFu, 0, 0, 0, 0, 0, 0, 1u);
    classify(work_a, addr_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_TYPE_LINK_LOCAL, IDEMIP_IP6_ADDR_IO(work_a)->type);
}

// "Global Unicast (everything else)", with sec 2.2's own example 2001:DB8:0:0:8:800:200C:417A.
//
// RFC 8504 sec 6.1: "The IPv6 Addressing Architecture [RFC4291] MUST be supported."
// RFC 4291 sec 2.4: "implementations must treat all addresses that do not start with any of the above-listed prefixes
// as Global Unicast addresses."
void test_sec2_4_global_unicast_is_everything_else(void)
{
    Ip6Addr.clear(work_a);
    a6(addr_a, 0x2001u, 0x0DB8u, 0, 0, 0x0008u, 0x0800u, 0x200Cu, 0x417Au);
    classify(work_a, addr_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_TYPE_GLOBAL, IDEMIP_IP6_ADDR_IO(work_a)->type);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_SCOPE_GLOBAL, IDEMIP_IP6_ADDR_IO(work_a)->scope);
}

// RFC 4291 sec 2.5.7: "Site-Local addresses have the following format: 1111111011", the prefix new
// implementations "must treat ... as Global Unicast" and RFC 6724 sec 3.1 still gives site-local
// scope.
void test_sec2_5_7_site_local_is_fec0_slash_10(void)
{
    Ip6Addr.clear(work_a);
    a6(addr_a, 0xFEC0u, 0, 0, 0, 0, 0, 0, 1u);
    classify(work_a, addr_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_TYPE_SITE_LOCAL, IDEMIP_IP6_ADDR_IO(work_a)->type);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_SCOPE_SITE_LOCAL, IDEMIP_IP6_ADDR_IO(work_a)->scope);

    a6(addr_a, 0xFEFFu, 0, 0, 0, 0, 0, 0, 1u);
    classify(work_a, addr_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_TYPE_SITE_LOCAL, IDEMIP_IP6_ADDR_IO(work_a)->type);
}

// sec 2.2 prints ::13.1.68.3 and ::FFFF:129.144.52.38 as its mixed-notation examples, which are
// sec 2.5.5.1's IPv4-compatible and sec 2.5.5.2's IPv4-mapped forms.
void test_sec2_5_5_embedded_ipv4_forms(void)
{
    Ip6Addr.clear(work_a);
    // ::13.1.68.3
    a6(addr_a, 0, 0, 0, 0, 0, 0, 0x0D01u, 0x4403u);
    classify(work_a, addr_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_TYPE_V4_COMPAT, IDEMIP_IP6_ADDR_IO(work_a)->type);

    // ::FFFF:129.144.52.38
    a6(addr_a, 0, 0, 0, 0, 0, 0xFFFFu, 0x8190u, 0x3426u);
    classify(work_a, addr_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_TYPE_V4_MAPPED, IDEMIP_IP6_ADDR_IO(work_a)->type);

    // sec 2.5.5 puts both in Global Unicast space, so both carry global scope.
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_SCOPE_GLOBAL, IDEMIP_IP6_ADDR_IO(work_a)->scope);
}

// --- RFC 4291 sec 2.7, scope and flags ---------------------------------------

// sec 2.7's own worked set: "if the 'NTP servers group' is assigned a permanent multicast address
// with a group ID of 101 (hex)", then FF01::101 is interface-local, FF02::101 link-local,
// FF05::101 site-local and FF0E::101 global.
void test_sec2_7_ntp_group_scopes(void)
{
    Ip6Addr.clear(work_a);
    a6(addr_a, 0xFF01u, 0, 0, 0, 0, 0, 0, 0x0101u);
    classify(work_a, addr_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_SCOPE_INTERFACE_LOCAL, IDEMIP_IP6_ADDR_IO(work_a)->scope);

    a6(addr_a, 0xFF02u, 0, 0, 0, 0, 0, 0, 0x0101u);
    classify(work_a, addr_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_SCOPE_LINK_LOCAL, IDEMIP_IP6_ADDR_IO(work_a)->scope);

    a6(addr_a, 0xFF05u, 0, 0, 0, 0, 0, 0, 0x0101u);
    classify(work_a, addr_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_SCOPE_SITE_LOCAL, IDEMIP_IP6_ADDR_IO(work_a)->scope);

    a6(addr_a, 0xFF0Eu, 0, 0, 0, 0, 0, 0, 0x0101u);
    classify(work_a, addr_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_SCOPE_GLOBAL, IDEMIP_IP6_ADDR_IO(work_a)->scope);
}

// sec 2.7: "T = 0 indicates a permanently-assigned ('well-known') multicast address ... T = 1
// indicates a non-permanently-assigned ('transient' ...) multicast address." sec 2.7's own
// transient example is FF15:0:0:0:0:0:0:101.
void test_sec2_7_transient_flag(void)
{
    Ip6Addr.clear(work_a);
    a6(addr_a, 0xFF05u, 0, 0, 0, 0, 0, 0, 0x0101u);
    classify(work_a, addr_a);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_IP6_ADDR_IO(work_a)->flags & IDEMIP_IP6_MCAST_FLAG_T);

    a6(addr_a, 0xFF15u, 0, 0, 0, 0, 0, 0, 0x0101u);
    classify(work_a, addr_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_MCAST_FLAG_T, IDEMIP_IP6_ADDR_IO(work_a)->flags & IDEMIP_IP6_MCAST_FLAG_T);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_SCOPE_SITE_LOCAL, IDEMIP_IP6_ADDR_IO(work_a)->scope);
}

// RFC 7371 sec 3: "Implementations MUST treat flag bits as separate bits." Each flag reads the same whatever the
// others hold, X of ff1 and the four of ff2 also, and none of them moves the type or the scope.
//
// RFC 8504 sec 6.1: "Implementations MUST also support the multicast flag updates documented in [RFC7371]."
//
// RFC 7371 sec 4.1.1: "r bits MUST each be sent as zero and MUST be ignored on receipt."
// RFC 7371 sec 4.2.1: "r bits MUST each be sent as zero and MUST be ignored on receipt."
void test_rfc7371_each_flag_is_a_separate_bit(void)
{
    static const embed_u8 each[4] = {IDEMIP_IP6_MCAST_FLAG_T, IDEMIP_IP6_MCAST_FLAG_P, IDEMIP_IP6_MCAST_FLAG_R,
                                     IDEMIP_IP6_MCAST_FLAG_X};
    Ip6Addr.clear(work_a);
    for (embed_u16 flags = 0u; flags < 16u; flags++)
    {
        a6(addr_a, (embed_u16)(0xFF05u | (flags << 4)), 0xF000u, 0, 0, 0, 0, 0, 0x0101u);
        classify(work_a, addr_a);
        for (embed_word i = 0u; i < 4u; i++)
        {
            TEST_ASSERT_EQUAL_UINT8(flags & each[i], IDEMIP_IP6_ADDR_IO(work_a)->flags & each[i]);
        }
        TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_TYPE_MULTICAST, IDEMIP_IP6_ADDR_IO(work_a)->type);
        TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_SCOPE_SITE_LOCAL, IDEMIP_IP6_ADDR_IO(work_a)->scope);
    }
}

// A unicast address has no flgs nibble at all.
void test_a_unicast_address_reports_no_multicast_flags(void)
{
    Ip6Addr.clear(work_a);
    a6(addr_a, 0xFE80u, 0, 0, 0, 0, 0, 0, 1u);
    classify(work_a, addr_a);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_IP6_ADDR_IO(work_a)->flags);
}

// --- RFC 4291 sec 2.7.1, the solicited-node address --------------------------

// The section's own worked example: "the Solicited-Node multicast address corresponding to the IPv6
// address 4037::01:800:200E:8C6C is FF02::1:FF0E:8C6C".
void test_sec2_7_1_worked_example(void)
{
    Ip6Addr.clear(work_a);
    a6(addr_a, 0x4037u, 0, 0, 0, 0x0001u, 0x0800u, 0x200Eu, 0x8C6Cu);
    a6(want, 0xFF02u, 0, 0, 0, 0, 0x0001u, 0xFF0Eu, 0x8C6Cu);

    IDEMIP_IP6_ADDR_IO(work_a)->solicited_args.addr = addr_a;
    Ip6Addr.solicited(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_ADDR_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(want, IDEMIP_IP6_ADDR_IO(work_a)->solicited, IDEMIP_IP6_ADDR_LEN);
}

// sec 2.7.1 bounds the result "in the range FF02:0:0:0:0:1:FF00:0000 to FF02:0:0:0:0:1:FFFF:FFFF".
void test_sec2_7_1_range_endpoints(void)
{
    Ip6Addr.clear(work_a);
    a6(addr_a, 0x2001u, 0x0DB8u, 0, 0, 0, 0, 0xFF00u, 0x0000u);
    a6(want, 0xFF02u, 0, 0, 0, 0, 0x0001u, 0xFF00u, 0x0000u);
    IDEMIP_IP6_ADDR_IO(work_a)->solicited_args.addr = addr_a;
    Ip6Addr.solicited(work_a);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(want, IDEMIP_IP6_ADDR_IO(work_a)->solicited, IDEMIP_IP6_ADDR_LEN);

    a6(addr_a, 0x2001u, 0x0DB8u, 0, 0, 0, 0, 0x00FFu, 0xFFFFu);
    a6(want, 0xFF02u, 0, 0, 0, 0, 0x0001u, 0xFFFFu, 0xFFFFu);
    IDEMIP_IP6_ADDR_IO(work_a)->solicited_args.addr = addr_a;
    Ip6Addr.solicited(work_a);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(want, IDEMIP_IP6_ADDR_IO(work_a)->solicited, IDEMIP_IP6_ADDR_LEN);
}

// sec 2.7.1: "IPv6 addresses that differ only in the high-order bits ... will map to the same
// Solicited-Node address, thereby reducing the number of multicast addresses a node must join."
void test_sec2_7_1_high_order_bits_alias(void)
{
    Ip6Addr.clear(work_a);
    a6(addr_a, 0x4037u, 0, 0, 0, 0x0001u, 0x0800u, 0x200Eu, 0x8C6Cu);
    a6(addr_b, 0x2001u, 0x0DB8u, 0x1234u, 0, 0, 0, 0x110Eu, 0x8C6Cu);
    a6(want, 0xFF02u, 0, 0, 0, 0, 0x0001u, 0xFF0Eu, 0x8C6Cu);

    IDEMIP_IP6_ADDR_IO(work_a)->solicited_args.addr = addr_a;
    Ip6Addr.solicited(work_a);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(want, IDEMIP_IP6_ADDR_IO(work_a)->solicited, IDEMIP_IP6_ADDR_LEN);

    IDEMIP_IP6_ADDR_IO(work_a)->solicited_args.addr = addr_b;
    Ip6Addr.solicited(work_a);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(want, IDEMIP_IP6_ADDR_IO(work_a)->solicited, IDEMIP_IP6_ADDR_LEN);
}

// sec 2.7.1 forms the address from "a node's unicast and anycast addresses". A multicast address is
// neither, and sec 2.5.2 says the unspecified address "must never be assigned to any node". Both
// are ERR and not BUSY: no later tick gives either one a solicited-node form.
void test_solicited_refuses_a_multicast_or_unspecified_address(void)
{
    Ip6Addr.clear(work_a);
    a6(addr_a, 0xFF02u, 0, 0, 0, 0, 0, 0, 1u);
    IDEMIP_IP6_ADDR_IO(work_a)->solicited_args.addr = addr_a;
    Ip6Addr.solicited(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_ADDR_IO(work_a)->status);

    a6(addr_a, 0, 0, 0, 0, 0, 0, 0, 0);
    IDEMIP_IP6_ADDR_IO(work_a)->solicited_args.addr = addr_a;
    Ip6Addr.solicited(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_ADDR_IO(work_a)->status);
}

// --- RFC 4007 sec 5 and sec 6, zones -----------------------------------------

// sec 5: "Each link and the interfaces attached to that link comprise a single zone of link-local
// scope", and sec 6's default assignment gives "A unique link index for each interface". sec 6 also
// reserves index zero, "the index value zero at each scope SHOULD be reserved to mean 'use the
// default zone'", so a derived index is one past the interface it came from.
void test_rfc4007_link_local_takes_the_interface_index(void)
{
    Ip6Addr.clear(work_a);
    a6(addr_a, 0xFE80u, 0, 0, 0, 0, 0, 0, 1u);
    zone_of(work_a, addr_a, 3u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_ADDR_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(4u, IDEMIP_IP6_ADDR_IO(work_a)->zone);
    TEST_ASSERT_TRUE(IDEMIP_IP6_ADDR_IO(work_a)->zone_derived);

    // Two interfaces derive two different zones, which is what keeps sec 5's "two different physical
    // links may each contain a node with the link-local address fe80::1" distinct.
    zone_of(work_a, addr_a, 4u);
    TEST_ASSERT_EQUAL_UINT32(5u, IDEMIP_IP6_ADDR_IO(work_a)->zone);
}

// Interface zero is a real interface here, and sec 6 reserves zone index zero for the default zone,
// so a derived index must never land on it. sec 5 is what breaks if it does: "addresses of a given
// (non-global) scope may be re-used in different zones of that scope."
//
// RFC 4007 sec 6: "Zero SHOULD be reserved to represent the default zone."
void test_rfc4007_interface_zero_does_not_derive_the_default_zone(void)
{
    Ip6Addr.clear(work_a);
    a6(addr_a, 0xFE80u, 0, 0, 0, 0, 0, 0, 1u);
    zone_of(work_a, addr_a, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_ADDR_IO(work_a)->status);
    TEST_ASSERT_TRUE(IDEMIP_IP6_ADDR_IO(work_a)->zone_derived);
    embed_u32 zone0 = IDEMIP_IP6_ADDR_IO(work_a)->zone;
    TEST_ASSERT_NOT_EQUAL_MESSAGE(IDEMIP_IP6_ZONE_DEFAULT, zone0,
                                  "interface zero must not derive the reserved default-zone index");

    // The same fe80::1 on interface 0 and on interface 2 names two different interfaces.
    zone_of(work_a, addr_a, 2u);
    embed_u32 zone2 = IDEMIP_IP6_ADDR_IO(work_a)->zone;
    Ip6Addr.clear(work_a);
    a6(addr_b, 0xFE80u, 0, 0, 0, 0, 0, 0, 1u);
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.a = addr_a;
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.b = addr_b;
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.a_zone = zone0;
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.b_zone = zone2;
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.prefix_len = 128u;
    Ip6Addr.match(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_ADDR_IO(work_a)->status);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IP6_ADDR_IO(work_a)->equal,
                              "one link-local address on two links is two addresses");
}

// sec 5: "Each interface on a node comprises a single zone of interface-local scope (for multicast
// only)."
void test_rfc4007_interface_local_multicast_takes_the_interface_index(void)
{
    Ip6Addr.clear(work_a);
    a6(addr_a, 0xFF01u, 0, 0, 0, 0, 0, 0, 1u);
    zone_of(work_a, addr_a, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_ADDR_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(3u, IDEMIP_IP6_ADDR_IO(work_a)->zone);
    TEST_ASSERT_TRUE(IDEMIP_IP6_ADDR_IO(work_a)->zone_derived);
}

// RFC 4291 sec 2.7: "Nodes should not originate a packet to a multicast address whose scop field
// contains the reserved value F; if such a packet is sent or received, it must be treated the same
// as packets destined to a global (scop E) multicast address." RFC 6724 sec 3.1 enumerates only
// "interface-local (0x1), link-local (0x2), admin-local (0x4), site-local (0x5),
// organization-local (0x8), and global (0xE) scopes", so nothing above global exists to compare.
void test_rfc4291_a_scop_f_multicast_address_has_global_scope(void)
{
    Ip6Addr.clear(work_a);
    a6(addr_a, 0xFF1Fu, 0, 0, 0, 0, 0, 0, 1u);
    IDEMIP_IP6_ADDR_IO(work_a)->classify_args.addr = addr_a;
    Ip6Addr.classify(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_ADDR_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_TYPE_MULTICAST, IDEMIP_IP6_ADDR_IO(work_a)->type);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_IP6_SCOPE_GLOBAL, IDEMIP_IP6_ADDR_IO(work_a)->scope,
                                  "scop F is treated the same as scop E");

    // The scop-E address it must be indistinguishable from.
    a6(addr_b, 0xFF1Eu, 0, 0, 0, 0, 0, 0, 1u);
    IDEMIP_IP6_ADDR_IO(work_a)->classify_args.addr = addr_b;
    Ip6Addr.classify(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_SCOPE_GLOBAL, IDEMIP_IP6_ADDR_IO(work_a)->scope);

    // And scop E's neighbour below it still reads as itself.
    a6(addr_b, 0xFF08u, 0, 0, 0, 0, 0, 0, 1u);
    IDEMIP_IP6_ADDR_IO(work_a)->classify_args.addr = addr_b;
    Ip6Addr.classify(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_SCOPE_ORG_LOCAL, IDEMIP_IP6_ADDR_IO(work_a)->scope);
}

// sec 5: "There is a single zone of global scope", so the default index names it whatever interface
// the address is used on.
void test_rfc4007_global_scope_is_the_default_zone(void)
{
    Ip6Addr.clear(work_a);
    a6(addr_a, 0x2001u, 0x0DB8u, 0, 0, 0, 0, 0, 1u);
    zone_of(work_a, addr_a, 7u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_ADDR_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_IP6_ZONE_DEFAULT, IDEMIP_IP6_ADDR_IO(work_a)->zone);
    TEST_ASSERT_TRUE(IDEMIP_IP6_ADDR_IO(work_a)->zone_derived);
}

// sec 5: "The boundaries of zones of a scope other than interface-local, link-local, and global must
// be defined and configured by network administrators", so no index is derived for one.
void test_rfc4007_a_site_zone_is_not_derived(void)
{
    Ip6Addr.clear(work_a);
    a6(addr_a, 0xFF05u, 0, 0, 0, 0, 0, 0, 1u);
    zone_of(work_a, addr_a, 4u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_ADDR_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_IP6_ZONE_DEFAULT, IDEMIP_IP6_ADDR_IO(work_a)->zone);
    TEST_ASSERT_FALSE(IDEMIP_IP6_ADDR_IO(work_a)->zone_derived);
}

// RFC 4291 sec 2.7: "Nodes must not originate a packet to a multicast address whose scop field
// contains the reserved value 0; if such a packet is received, it must be silently dropped." So it
// has no zone. ERR and not BUSY: a later tick does not give scop 0 a meaning.
void test_a_reserved_scop_of_zero_has_no_zone(void)
{
    Ip6Addr.clear(work_a);
    a6(addr_a, 0xFF00u, 0, 0, 0, 0, 0, 0, 1u);
    zone_of(work_a, addr_a, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_ADDR_IO(work_a)->status);
    TEST_ASSERT_FALSE(IDEMIP_IP6_ADDR_IO(work_a)->zone_derived);
}

// sec 2.7: a packet to scop F "must be treated the same as packets destined to a global (scop E)
// multicast address", so it takes the single global zone.
void test_a_reserved_scop_of_f_takes_the_global_zone(void)
{
    Ip6Addr.clear(work_a);
    a6(addr_a, 0xFF0Fu, 0, 0, 0, 0, 0, 0, 1u);
    zone_of(work_a, addr_a, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_ADDR_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_IP6_ZONE_DEFAULT, IDEMIP_IP6_ADDR_IO(work_a)->zone);
    TEST_ASSERT_TRUE(IDEMIP_IP6_ADDR_IO(work_a)->zone_derived);
}

// RFC 4007 sec 4: the unspecified address "does not have any scope because it must never be
// assigned to any node".
void test_the_unspecified_address_has_no_scope(void)
{
    Ip6Addr.clear(work_a);
    a6(addr_a, 0, 0, 0, 0, 0, 0, 0, 0);
    classify(work_a, addr_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_SCOPE_RESERVED, IDEMIP_IP6_ADDR_IO(work_a)->scope);
    zone_of(work_a, addr_a, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_ADDR_IO(work_a)->status);
}

// RFC 4007 sec 4: "The IPv6 unicast loopback address, ::1, is treated as having link-local scope
// within an imaginary link".
void test_the_loopback_address_has_link_local_scope(void)
{
    Ip6Addr.clear(work_a);
    a6(addr_a, 0, 0, 0, 0, 0, 0, 0, 1u);
    classify(work_a, addr_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP6_SCOPE_LINK_LOCAL, IDEMIP_IP6_ADDR_IO(work_a)->scope);
}

// --- RFC 4007 sec 5, the same address in two zones ---------------------------

// sec 5's own example: "two different physical links may each contain a node with the link-local
// address fe80::1", so the address alone does not name an interface.
void test_the_same_link_local_address_in_two_zones_is_not_one_interface(void)
{
    Ip6Addr.clear(work_a);
    a6(addr_a, 0xFE80u, 0, 0, 0, 0, 0, 0, 1u);
    a6(addr_b, 0xFE80u, 0, 0, 0, 0, 0, 0, 1u);

    IDEMIP_IP6_ADDR_IO(work_a)->match_args.a = addr_a;
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.b = addr_b;
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.a_zone = 1u;
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.b_zone = 2u;
    Ip6Addr.match(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_ADDR_IO(work_a)->status);
    TEST_ASSERT_FALSE(IDEMIP_IP6_ADDR_IO(work_a)->equal);

    IDEMIP_IP6_ADDR_IO(work_a)->match_args.b_zone = 1u;
    Ip6Addr.match(work_a);
    TEST_ASSERT_TRUE(IDEMIP_IP6_ADDR_IO(work_a)->equal);
}

// sec 6: "the index value zero at each scope SHOULD be reserved to mean 'use the default zone'."
void test_the_default_zone_matches_whatever_the_other_names(void)
{
    Ip6Addr.clear(work_a);
    a6(addr_a, 0xFE80u, 0, 0, 0, 0, 0, 0, 1u);
    a6(addr_b, 0xFE80u, 0, 0, 0, 0, 0, 0, 1u);
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.a = addr_a;
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.b = addr_b;
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.a_zone = IDEMIP_IP6_ZONE_DEFAULT;
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.b_zone = 9u;
    Ip6Addr.match(work_a);
    TEST_ASSERT_TRUE(IDEMIP_IP6_ADDR_IO(work_a)->equal);
}

// sec 5: "There is a single zone of global scope", so two equal global addresses are the same one
// whatever indices accompany them.
void test_a_global_address_ignores_zone_indices(void)
{
    Ip6Addr.clear(work_a);
    a6(addr_a, 0x2001u, 0x0DB8u, 0, 0, 0, 0, 0, 1u);
    a6(addr_b, 0x2001u, 0x0DB8u, 0, 0, 0, 0, 0, 1u);
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.a = addr_a;
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.b = addr_b;
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.a_zone = 1u;
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.b_zone = 2u;
    Ip6Addr.match(work_a);
    TEST_ASSERT_TRUE(IDEMIP_IP6_ADDR_IO(work_a)->equal);
}

// RFC 4291 sec 2.3 writes a prefix as "how many of the leftmost contiguous bits of the address
// comprise the prefix", which the comparison reads over.
void test_prefix_equality_over_the_leading_bits(void)
{
    Ip6Addr.clear(work_a);
    a6(addr_a, 0xFE80u, 0, 0, 0, 0, 0, 0, 1u);
    a6(addr_b, 0xFE80u, 0, 0, 0, 0, 0, 0, 2u);
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.a = addr_a;
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.b = addr_b;
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.prefix_len = 64u;
    Ip6Addr.match(work_a);
    TEST_ASSERT_TRUE(IDEMIP_IP6_ADDR_IO(work_a)->prefix_equal);
    TEST_ASSERT_FALSE(IDEMIP_IP6_ADDR_IO(work_a)->equal);

    IDEMIP_IP6_ADDR_IO(work_a)->match_args.prefix_len = 128u;
    Ip6Addr.match(work_a);
    TEST_ASSERT_FALSE(IDEMIP_IP6_ADDR_IO(work_a)->prefix_equal);

    // The tenth bit, which sec 2.5.6 ends the link-local prefix at.
    a6(addr_b, 0xFEC0u, 0, 0, 0, 0, 0, 0, 1u);
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.prefix_len = 9u;
    Ip6Addr.match(work_a);
    TEST_ASSERT_TRUE(IDEMIP_IP6_ADDR_IO(work_a)->prefix_equal);
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.prefix_len = 10u;
    Ip6Addr.match(work_a);
    TEST_ASSERT_FALSE(IDEMIP_IP6_ADDR_IO(work_a)->prefix_equal);
}

// An address is 128 bits, so a longer prefix names nothing. ERR and not BUSY.
void test_a_prefix_longer_than_the_address_is_refused(void)
{
    Ip6Addr.clear(work_a);
    a6(addr_a, 0xFE80u, 0, 0, 0, 0, 0, 0, 1u);
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.a = addr_a;
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.b = addr_a;
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.prefix_len = 129u;
    Ip6Addr.match(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP6_ADDR_IO(work_a)->status);
}

// Nothing here defers, so no entry ever reports BUSY on a well-formed call.
void test_no_entry_ever_reports_busy(void)
{
    Ip6Addr.clear(work_a);
    TEST_ASSERT_NOT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_IP6_ADDR_IO(work_a)->status);
    a6(addr_a, 0x2001u, 0x0DB8u, 0, 0, 0, 0, 0, 1u);
    classify(work_a, addr_a);
    IDEMIP_IP6_ADDR_IO(work_a)->solicited_args.addr = addr_a;
    Ip6Addr.solicited(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_ADDR_IO(work_a)->status);
    zone_of(work_a, addr_a, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_ADDR_IO(work_a)->status);
}

// RFC 4291 sec 2.5.6 and RFC 3879 sec 2 each name a prefix by its first ten bits, and RFC 4291 sec
// 2.5.5 puts an IPv4 address behind eighty zero bits with either FFFF or 0000 in the two octets
// between. An address differing from any of those in the bits that name it is a different kind.
void test_the_type_of_an_address_is_read_to_the_width_of_its_prefix(void)
{
    // FE00::/10 shares the site-local first octet and differs in the two bits behind it.
    static const embed_u8 near_site[16] = {0xFE, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
    TEST_ASSERT_NOT_EQUAL_INT_MESSAGE(IDEMIP_IP6_TYPE_SITE_LOCAL, idemip_ip6_addr_type(near_site),
                                      "an address sharing the site-local first octet was read as site-local");

    // Eighty zero bits and two octets that are neither FFFF nor 0000: not an embedded IPv4 address.
    static const embed_u8 neither[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34, 192u, 0u, 2u, 1u};
    TEST_ASSERT_NOT_EQUAL_INT_MESSAGE(IDEMIP_IP6_TYPE_V4_MAPPED, idemip_ip6_addr_type(neither),
                                      "an address with neither tag was read as a mapped one");

    // FFFF in one octet and not the other, which is neither tag: the two octets are read as a pair.
    static const embed_u8 half_mapped[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0x00, 192u, 0u, 2u, 1u};
    TEST_ASSERT_NOT_EQUAL_INT_MESSAGE(IDEMIP_IP6_TYPE_V4_MAPPED, idemip_ip6_addr_type(half_mapped),
                                      "an address with half the mapped tag was read as mapped");
    static const embed_u8 half_compat[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x12, 192u, 0u, 2u, 1u};
    TEST_ASSERT_NOT_EQUAL_INT_MESSAGE(IDEMIP_IP6_TYPE_V4_MAPPED, idemip_ip6_addr_type(half_compat),
                                      "an address with half the compatible tag was read as mapped");
}

// RFC 4291 sec 2.7 gives a multicast address four flag bits, and sec 2.7.1's all-nodes group is
// assigned with none of them set. An address with a flag set is a different group, and one that is
// not multicast at all is not that group either.
void test_the_all_nodes_group_is_the_assigned_one_and_not_a_transient_copy(void)
{
    static const embed_u8 flagged[16] = {0xFF, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
    TEST_ASSERT_FALSE_MESSAGE(idemip_ip6_addr_is_all_nodes(flagged),
                              "a transient group with the all-nodes identifier was read as the assigned one");

    static const embed_u8 unicast[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
    TEST_ASSERT_FALSE_MESSAGE(idemip_ip6_addr_is_all_nodes(unicast), "a unicast address was read as a group");
}

// Each entry works over an address the caller holds, and RFC 4291 sec 2.3 gives a prefix at most 128
// bits, so a call naming no address or a longer prefix than an address has is refused.
void test_the_entries_refuse_what_no_address_can_answer(void)
{
    Ip6Addr.clear(work_a);
    a6(addr_a, 0xFE80u, 0, 0, 0, 0, 0, 0, 1u);
    a6(addr_b, 0x2001u, 0x0DB8u, 0, 0, 0, 0, 0, 1u);

    IDEMIP_IP6_ADDR_IO(work_a)->zone_args.addr = EMBED_NULL;
    IDEMIP_IP6_ADDR_IO(work_a)->zone_args.netif = 1u;
    Ip6Addr.zone(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IP6_ADDR_IO(work_a)->status, "a zone was derived for no address");

    IDEMIP_IP6_ADDR_IO(work_a)->match_args.a = EMBED_NULL;
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.b = addr_b;
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.prefix_len = 64u;
    Ip6Addr.match(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IP6_ADDR_IO(work_a)->status,
                                  "a match was made against no address");

    IDEMIP_IP6_ADDR_IO(work_a)->match_args.a = addr_b;
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.b = EMBED_NULL;
    Ip6Addr.match(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IP6_ADDR_IO(work_a)->status,
                                  "a match was made with no second address");

    IDEMIP_IP6_ADDR_IO(work_a)->match_args.b = addr_b;
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.prefix_len = (embed_u8)(IDEMIP_IP6_ADDR_BITS + 1u);
    Ip6Addr.match(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IP6_ADDR_IO(work_a)->status,
                                  "a prefix longer than an address was matched on");
}

// RFC 4007 sec 6: "the same non-global address may be in use in more than one zone of the same
// scope", so two equal
// non-global addresses in different zones are different addresses - and two equal global ones are
// the same address whatever zone either was named in.
void test_two_equal_addresses_in_different_zones_are_not_the_same_address(void)
{
    Ip6Addr.clear(work_a);
    a6(addr_a, 0xFE80u, 0, 0, 0, 0, 0, 0, 1u);

    IDEMIP_IP6_ADDR_IO(work_a)->match_args.a = addr_a;
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.b = addr_a;
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.prefix_len = 64u;
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.a_zone = 1u;
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.b_zone = 2u;
    Ip6Addr.match(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_ADDR_IO(work_a)->status);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IP6_ADDR_IO(work_a)->equal,
                              "one link-local address in two zones was read as one address");

    // The same octets in one zone are the one address.
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.b_zone = 1u;
    Ip6Addr.match(work_a);
    TEST_ASSERT_TRUE(IDEMIP_IP6_ADDR_IO(work_a)->equal);

    // And a zone nobody named is not a second zone: sec 6 leaves the zone of an address a caller
    // gave none for to be decided by whoever holds it, so it does not tell the two apart.
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.a_zone = 1u;
    IDEMIP_IP6_ADDR_IO(work_a)->match_args.b_zone = IDEMIP_IP6_ZONE_DEFAULT;
    Ip6Addr.match(work_a);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IP6_ADDR_IO(work_a)->equal, "a zone nobody named was read as one that differs");
}
