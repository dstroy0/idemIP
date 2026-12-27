// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The storage suite for the RFC 6528 sec 3 ISN generator. It tests the contract, not the PRF:
//
//   1. the borrow is the caller's, so the suite declares it and passes it to every entry
//   2. every entry is called with a null borrow and must refuse
//   3. the borrow IS the instance, so two generators share not one byte
//   4. the published offsets are ordered, non-overlapping, and inside IDEMIP_TCP_ISN_BORROW
//   5. reset zeroes the connection-id block and the working set, so no key octet survives it, and a
//      borrow that was never reset is refused
//   6. a key shorter than IDEMIP_TCP_ISN_SECRET_BYTES and a generate before a seed are refused
//
// Phase 3 added the behavior half below "the RFC equation". Neither RFC 6528 sec 3 nor RFC 9293 sec
// 3.4.1 prints a test vector, a figure, or an example ISN: both state only the expression and its
// properties. So the pinned digests here were computed by an independent SHA-256 (Python hashlib)
// over the RFC 6528 sec 3 concatenation, and every other case asserts a property the RFC text states.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/tcp/tcp_isn.h"

#include "support/borrows.h"
#include <unity.h>

// The borrow, the caller's. Two of them, because the borrow is the instance. A canary follows each so
// a write past the map is visible.
#define CANARY 0x5Au
#define WORK_A_BYTES ((embed_word)(IDEMIP_TCP_ISN_BORROW + 16))
static embed_u8 *work_a;
#define WORK_B_BYTES ((embed_word)(IDEMIP_TCP_ISN_BORROW + 16))
static embed_u8 *work_b;

static const embed_u8 g_key[IDEMIP_TCP_ISN_SECRET_BYTES] = {0x00u, 0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u, 0x77u,
                                                            0x88u, 0x99u, 0xAAu, 0xBBu, 0xCCu, 0xDDu, 0xEEu, 0xFFu};
static const embed_u8 g_local[IDEMIP_TCP_ISN_ADDR_BYTES] = {192u, 0u, 2u, 1u};
static const embed_u8 g_remote[IDEMIP_TCP_ISN_ADDR_BYTES] = {192u, 0u, 2u, 9u};

static void arm(embed_u8 *w, embed_word cap)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w, .val = 0, .bytes = cap);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w + IDEMIP_TCP_ISN_BORROW, .val = CANARY,
               .bytes = (embed_word)(cap - IDEMIP_TCP_ISN_BORROW));
}

static void check_canary(const embed_u8 *w, embed_word cap)
{
    for (embed_word i = IDEMIP_TCP_ISN_BORROW; i < cap; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, w[i], "a write landed past IDEMIP_TCP_ISN_BORROW");
    }
}

static void check_zero(const embed_u8 *w, embed_word off, embed_word len, const char *what)
{
    for (embed_word i = 0; i < len; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0u, w[off + i], what);
    }
}

static void aim(embed_u8 *w)
{
    IDEMIP_TCP_ISN_IO(w)->gen_args.local_ip = g_local;
    IDEMIP_TCP_ISN_IO(w)->gen_args.remote_ip = g_remote;
    IDEMIP_TCP_ISN_IO(w)->gen_args.local_port = 40000u;
    IDEMIP_TCP_ISN_IO(w)->gen_args.remote_port = 80u;
    IDEMIP_TCP_ISN_IO(w)->gen_args.ip_version = 4u;
    IDEMIP_TCP_ISN_IO(w)->gen_args.now_ms = 1000u;
}

void setUp(void)
{
    idemip_test_borrow(&work_a, WORK_A_BYTES, idemip_owner_tcp_isn);
    idemip_test_borrow(&work_b, WORK_B_BYTES, idemip_owner_tcp_isn);
    arm(work_a, WORK_A_BYTES);
    arm(work_b, WORK_B_BYTES);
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
    TcpIsn.reset(EMBED_NULL);
    TcpIsn.seed(EMBED_NULL);
    TcpIsn.generate(EMBED_NULL);
    TEST_PASS();
}

// The map is public, so a reader can place all four regions without opening the .c. Each starts where
// the one before it ends, and the last ends inside the borrow.
void test_the_published_offsets_are_ordered_and_do_not_overlap(void)
{
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_TCP_ISN_OFF_IO);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_TCP_ISN_OFF_IO + EMBED_SIZEOF(TcpIsnIo), (embed_word)IDEMIP_TCP_ISN_OFF_CTX);
    TEST_ASSERT_TRUE_MESSAGE((embed_word)IDEMIP_TCP_ISN_OFF_BLOCK >= (embed_word)IDEMIP_TCP_ISN_OFF_CTX,
                             "the connection-id block overlaps the context");
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_TCP_ISN_OFF_BLOCK + IDEMIP_TCP_ISN_BLOCK_BYTES,
                           (embed_word)IDEMIP_TCP_ISN_OFF_HASH);
    TEST_ASSERT_TRUE_MESSAGE((embed_word)IDEMIP_TCP_ISN_OFF_HASH + IDEMIP_TCP_ISN_HASH_BYTES <=
                                 (embed_word)IDEMIP_TCP_ISN_BORROW,
                             "the working set runs past IDEMIP_TCP_ISN_BORROW");
    TEST_ASSERT_TRUE_MESSAGE(EMBED_SIZEOF(TcpIsnIo) <= (embed_word)IDEMIP_TCP_ISN_CTX_BYTES,
                             "the operand block runs into the connection-id block");
    TEST_ASSERT_EQUAL_PTR(work_a + IDEMIP_TCP_ISN_OFF_IO, IDEMIP_TCP_ISN_IO(work_a));
}

// RFC 6528 sec 3 feeds the PRF localip, localport, remoteip, remoteport and secretkey, so the block
// holds two addresses, two ports and the key.
void test_the_connection_id_block_holds_the_prf_inputs(void)
{
    TEST_ASSERT_TRUE_MESSAGE((2u * IDEMIP_TCP_ISN_ADDR_BYTES) + 4u + IDEMIP_TCP_ISN_SECRET_BYTES <=
                                 IDEMIP_TCP_ISN_BLOCK_BYTES,
                             "the connection-id block is short of RFC 6528 sec 3's inputs");
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_TCP_ISN_SECRET_BYTES >= 16u,
                             "RFC 6528 sec 3: \"Key lengths of 128 bits should be adequate\"");
}

// RFC 6528 sec 3: "M is the 4 microsecond timer", and the caller's clock counts milliseconds.
void test_the_four_microsecond_timer_scales_from_milliseconds(void)
{
    TEST_ASSERT_EQUAL_UINT32(1000u, IDEMIP_TCP_ISN_TICKS_PER_MS * 4u);
}

// Zeroed, never reset: every entry must refuse rather than hash a key that was never set.
void test_an_unreset_borrow_is_refused(void)
{
    aim(work_a);
    IDEMIP_TCP_ISN_IO(work_a)->seed_args.key = g_key;
    IDEMIP_TCP_ISN_IO(work_a)->seed_args.key_len = EMBED_SIZEOF(g_key);

    TcpIsn.seed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_ISN_IO(work_a)->status);
    TcpIsn.generate(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_ISN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_TCP_ISN_IO(work_a)->isn);
}

// --- reset -------------------------------------------------------------------

// A former key is in the block and in the working set as well as the context, so reset zeroes all
// three.
void test_reset_zeroes_the_block_and_the_working_set(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a + IDEMIP_TCP_ISN_OFF_CTX, .val = 0xEE,
               .bytes = (embed_word)IDEMIP_TCP_ISN_BORROW - IDEMIP_TCP_ISN_OFF_CTX);
    TcpIsn.reset(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_ISN_IO(work_a)->status);
    check_zero(work_a, IDEMIP_TCP_ISN_OFF_BLOCK, IDEMIP_TCP_ISN_BLOCK_BYTES,
               "reset left an octet of the connection-id block");
    check_zero(work_a, IDEMIP_TCP_ISN_OFF_HASH, IDEMIP_TCP_ISN_HASH_BYTES, "reset left an octet of the working set");
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_TCP_ISN_IO(work_a)->isn);
}

// A second reset is the same call on the same bytes, so it reports the same thing.
void test_reset_repeats(void)
{
    TcpIsn.reset(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_ISN_IO(work_a)->status);
    TcpIsn.reset(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_ISN_IO(work_a)->status);
}

// The operand block is the caller's. reset reports through the result member and leaves the operands
// where they were.
void test_reset_leaves_the_operands_alone(void)
{
    aim(work_a);
    IDEMIP_TCP_ISN_IO(work_a)->seed_args.key = g_key;
    TcpIsn.reset(work_a);
    TEST_ASSERT_EQUAL_PTR(g_key, IDEMIP_TCP_ISN_IO(work_a)->seed_args.key);
    TEST_ASSERT_EQUAL_PTR(g_local, IDEMIP_TCP_ISN_IO(work_a)->gen_args.local_ip);
    TEST_ASSERT_EQUAL_UINT16(80u, IDEMIP_TCP_ISN_IO(work_a)->gen_args.remote_port);
}

// --- two borrows -------------------------------------------------------------

// The borrow IS the generator, and the operand block is in it, so two generators share no byte at
// all. One connection's connection-id never reaches another's.
void test_two_borrows_share_no_byte(void)
{
    aim(work_a);
    aim(work_b);
    IDEMIP_TCP_ISN_IO(work_a)->gen_args.local_port = 40000u;
    IDEMIP_TCP_ISN_IO(work_b)->gen_args.local_port = 40001u;

    TEST_ASSERT_EQUAL_UINT16(40000u, IDEMIP_TCP_ISN_IO(work_a)->gen_args.local_port);
    TEST_ASSERT_EQUAL_UINT16(40001u, IDEMIP_TCP_ISN_IO(work_b)->gen_args.local_port);

    TcpIsn.reset(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_ISN_IO(work_a)->status);

    TEST_ASSERT_EQUAL_UINT16(40001u, IDEMIP_TCP_ISN_IO(work_b)->gen_args.local_port);
    TEST_ASSERT_EQUAL_UINT16(40000u, IDEMIP_TCP_ISN_IO(work_a)->gen_args.local_port);
}

// A reset on one borrow reaches no byte of the other's regions.
void test_a_reset_on_one_borrow_leaves_the_other_regions_untouched(void)
{
    const embed_word span = (embed_word)IDEMIP_TCP_ISN_BORROW - IDEMIP_TCP_ISN_OFF_BLOCK;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_b + IDEMIP_TCP_ISN_OFF_BLOCK, .val = 0xC3, .bytes = span);
    TcpIsn.reset(work_a);
    for (embed_word i = 0; i < span; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0xC3u, work_b[IDEMIP_TCP_ISN_OFF_BLOCK + i], "a reset crossed into b");
    }
    TcpIsn.reset(work_b);
    check_zero(work_b, IDEMIP_TCP_ISN_OFF_BLOCK, span, "reset left an octet behind");
}

// --- the bounds on an operand ------------------------------------------------

// RFC 6528 sec 3: "The result of F() is no more secure than the secret key... Key lengths of 128 bits
// should be adequate." A shorter key is refused, and a retry with the same key can never succeed.
void test_a_key_shorter_than_the_secret_is_refused(void)
{
    TcpIsn.reset(work_a);
    IDEMIP_TCP_ISN_IO(work_a)->seed_args.key = g_key;
    IDEMIP_TCP_ISN_IO(work_a)->seed_args.key_len = IDEMIP_TCP_ISN_SECRET_BYTES - 1u;
    TcpIsn.seed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_ISN_IO(work_a)->status);

    IDEMIP_TCP_ISN_IO(work_a)->seed_args.key = EMBED_NULL;
    IDEMIP_TCP_ISN_IO(work_a)->seed_args.key_len = EMBED_SIZEOF(g_key);
    TcpIsn.seed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_ISN_IO(work_a)->status);
}

// F() is a function of the connection-id and the key, so with no key there is nothing to compute and
// no retry can produce one.
void test_generate_before_a_seed_is_refused(void)
{
    TcpIsn.reset(work_a);
    aim(work_a);
    TcpIsn.generate(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_ISN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_TCP_ISN_IO(work_a)->isn);
}

// localip and remoteip are read from the operand, so a null one is refused rather than dereferenced.
void test_a_missing_address_operand_is_refused(void)
{
    TcpIsn.reset(work_a);
    aim(work_a);
    IDEMIP_TCP_ISN_IO(work_a)->gen_args.local_ip = EMBED_NULL;
    TcpIsn.generate(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_ISN_IO(work_a)->status);

    aim(work_a);
    IDEMIP_TCP_ISN_IO(work_a)->gen_args.remote_ip = EMBED_NULL;
    TcpIsn.generate(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_ISN_IO(work_a)->status);
}

// =============================================================================
// The RFC equation
// =============================================================================
// RFC 6528 sec 3 and RFC 9293 sec 3.4.1 both state:
//
//   ISN = M + F(localip, localport, remoteip, remoteport, secretkey)
//
// "where M is the 4 microsecond timer, and F() is a pseudorandom function (PRF) of the connection-id.
// F() MUST NOT be computable from the outside" (RFC 9293 numbers that MUST-9).

// RFC 3849 sec 4 records 2001:DB8::/32 "as a documentation-only prefix in the IPv6 address registry",
// so a v6 pair comes from it. The pair below carries the same host numbers as the v4 pair declared
// above, which is out of RFC 5737 sec 3's 192.0.2.0/24 (TEST-NET-1).
static const embed_u8 g_local6[IDEMIP_TCP_ISN_ADDR_BYTES] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0u,
                                                             0u,    0u,    0u,    0u,    0u, 0u, 0u, 1u};
static const embed_u8 g_remote6[IDEMIP_TCP_ISN_ADDR_BYTES] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0u,
                                                              0u,    0u,    0u,    0u,    0u, 0u, 0u, 9u};

static const embed_u8 g_key2[IDEMIP_TCP_ISN_SECRET_BYTES] = {0xA5u, 0xA5u, 0xA5u, 0xA5u, 0xA5u, 0xA5u, 0xA5u, 0xA5u,
                                                             0xA5u, 0xA5u, 0xA5u, 0xA5u, 0xA5u, 0xA5u, 0xA5u, 0xA5u};
static const embed_u8 g_key_zero[IDEMIP_TCP_ISN_SECRET_BYTES] = {0};

// reset, take a key at a base, and aim at the v4 documentation pair.
static void ready(embed_u8 *w, const embed_u8 *key, embed_word key_len, embed_u32 base)
{
    TcpIsn.reset(w);
    IDEMIP_TCP_ISN_IO(w)->seed_args.key = key;
    IDEMIP_TCP_ISN_IO(w)->seed_args.key_len = key_len;
    IDEMIP_TCP_ISN_IO(w)->seed_args.base = base;
    TcpIsn.seed(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_ISN_IO(w)->status);
    aim(w);
}

static embed_u32 gen(embed_u8 *w)
{
    TcpIsn.generate(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_ISN_IO(w)->status);
    return IDEMIP_TCP_ISN_IO(w)->isn;
}

static embed_u32 gen_at(embed_u8 *w, embed_u32 now_ms)
{
    IDEMIP_TCP_ISN_IO(w)->gen_args.now_ms = now_ms;
    return gen(w);
}

// Does @p needle appear anywhere in w[off .. off+len)?
static int carries(const embed_u8 *w, embed_word off, embed_word len, const embed_u8 *needle, embed_word nlen)
{
    if (len < nlen)
    {
        return 0;
    }
    for (embed_word i = 0; i + nlen <= len; i++)
    {
        if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = w + off + i, .other = needle, .bytes = nlen) == 0)
        {
            return 1;
        }
    }
    return 0;
}

// The connection-id is localip, localport, remoteip, remoteport, secretkey concatenated in that order
// (RFC 6528 sec 3). For the v4 pair that is c00002019c40c0000209005000112233445566778899aabbccddeeff,
// 28 octets, whose SHA-256 begins 7f9fa667. M is base 0 plus 1000 ms at 250 ticks each, so
// ISN = 250000 + 0x7F9FA667 = 0x7FA376F7. The digest is an independent SHA-256's, not this code's, so
// the case pins the byte layout and the hash together.
// RFC 9293 MUST-8 has the clock M, and SHLD-1 the sum.
void test_the_isn_is_m_plus_f_over_the_connection_id(void)
{
    ready(work_a, g_key, EMBED_SIZEOF(g_key), 0u);
    TEST_ASSERT_EQUAL_HEX32(0x7FA376F7u, gen(work_a));
}

// The same expression over an RFC 8200 sec 3 pair: all sixteen octets of each address enter, so the
// connection-id is 52 octets and its SHA-256 begins c72df26c.
void test_the_isn_is_m_plus_f_over_an_ipv6_connection_id(void)
{
    ready(work_a, g_key, EMBED_SIZEOF(g_key), 0u);
    IDEMIP_TCP_ISN_IO(work_a)->gen_args.local_ip = g_local6;
    IDEMIP_TCP_ISN_IO(work_a)->gen_args.remote_ip = g_remote6;
    IDEMIP_TCP_ISN_IO(work_a)->gen_args.ip_version = 6u;
    TEST_ASSERT_EQUAL_HEX32(0xC731C2FCu, gen(work_a));
}

// F is fixed by the connection-id, so the whole difference between two ISNs of one tuple is M. RFC
// 6528 sec 3: "M is the 4 microsecond timer", which is 250 ticks in each of the caller's milliseconds.
void test_m_advances_two_hundred_fifty_ticks_per_millisecond(void)
{
    ready(work_a, g_key, EMBED_SIZEOF(g_key), 0u);
    embed_u32 at0 = gen_at(work_a, 0u);
    embed_u32 at1 = gen_at(work_a, 1u);
    embed_u32 at4 = gen_at(work_a, 4u);
    TEST_ASSERT_EQUAL_UINT32(250u, at1 - at0);
    TEST_ASSERT_EQUAL_UINT32(1000u, at4 - at0);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_ISN_TICKS_PER_MS, at1 - at0);
}

// RFC 6528 sec 3 changes the key on events including "The system is being bootstrapped (e.g., the
// secret key could be a combination of some secret and the boot time of the machine)", so M counts
// from the base a seed took rather than from zero.
void test_m_counts_from_the_seeded_base(void)
{
    ready(work_a, g_key, EMBED_SIZEOF(g_key), 0u);
    embed_u32 from_zero = gen_at(work_a, 0u);
    TEST_ASSERT_EQUAL_HEX32(0x7F9FA667u, from_zero);

    ready(work_b, g_key, EMBED_SIZEOF(g_key), 7u);
    TEST_ASSERT_EQUAL_HEX32(0x7F9FA66Eu, gen_at(work_b, 0u));
    TEST_ASSERT_EQUAL_UINT32(7u, gen_at(work_b, 0u) - from_zero);
}

// RFC 9293 sec 3.4.1: "This clock is a 32-bit counter that typically increments at least once every
// roughly 4 microseconds". A counter that wide wraps, and the sum wraps with it.
void test_m_wraps_as_a_thirty_two_bit_counter(void)
{
    ready(work_a, g_key, EMBED_SIZEOF(g_key), 0u);
    embed_u32 at_zero = gen_at(work_a, 0u);

    ready(work_b, g_key, EMBED_SIZEOF(g_key), 0xFFFFFFFFu);
    embed_u32 wrapped = gen_at(work_b, 0u);
    TEST_ASSERT_EQUAL_UINT32(at_zero, wrapped + 1u);
    TEST_ASSERT_NOT_EQUAL_UINT32(at_zero, wrapped);
}

// An entry is a function of its borrow alone, so the same call on the same bytes reports the same ISN.
void test_generate_repeats_on_the_same_borrow(void)
{
    ready(work_a, g_key, EMBED_SIZEOF(g_key), 0u);
    embed_u32 first = gen(work_a);
    TEST_ASSERT_EQUAL_HEX32(first, gen(work_a));
    TEST_ASSERT_EQUAL_HEX32(first, gen(work_a));
}

// =============================================================================
// F is a PRF of the connection-id
// =============================================================================

// RFC 6528 sec 2: "We can prevent sequence number guessing attacks by giving each connection -- that
// is, each four-tuple of (localip, localport, remoteip, remoteport) -- a separate sequence number
// space." Each of the four legs is an input, so moving any one of them alone moves the ISN, and no two
// of the five spaces coincide.
void test_each_leg_of_the_four_tuple_changes_the_isn(void)
{
    static const embed_u8 local_alt[IDEMIP_TCP_ISN_ADDR_BYTES] = {192u, 0u, 2u, 2u};
    static const embed_u8 remote_alt[IDEMIP_TCP_ISN_ADDR_BYTES] = {192u, 0u, 2u, 10u};

    ready(work_a, g_key, EMBED_SIZEOF(g_key), 0u);
    embed_u32 base = gen(work_a);

    ready(work_a, g_key, EMBED_SIZEOF(g_key), 0u);
    IDEMIP_TCP_ISN_IO(work_a)->gen_args.local_port = 40001u;
    embed_u32 moved_lport = gen(work_a);

    ready(work_a, g_key, EMBED_SIZEOF(g_key), 0u);
    IDEMIP_TCP_ISN_IO(work_a)->gen_args.remote_port = 81u;
    embed_u32 moved_rport = gen(work_a);

    ready(work_a, g_key, EMBED_SIZEOF(g_key), 0u);
    IDEMIP_TCP_ISN_IO(work_a)->gen_args.local_ip = local_alt;
    embed_u32 moved_lip = gen(work_a);

    ready(work_a, g_key, EMBED_SIZEOF(g_key), 0u);
    IDEMIP_TCP_ISN_IO(work_a)->gen_args.remote_ip = remote_alt;
    embed_u32 moved_rip = gen(work_a);

    TEST_ASSERT_NOT_EQUAL_UINT32(base, moved_lport);
    TEST_ASSERT_NOT_EQUAL_UINT32(base, moved_rport);
    TEST_ASSERT_NOT_EQUAL_UINT32(base, moved_lip);
    TEST_ASSERT_NOT_EQUAL_UINT32(base, moved_rip);
    TEST_ASSERT_NOT_EQUAL_UINT32(moved_lport, moved_rport);
    TEST_ASSERT_NOT_EQUAL_UINT32(moved_lip, moved_rip);
    TEST_ASSERT_NOT_EQUAL_UINT32(moved_lport, moved_lip);
    TEST_ASSERT_NOT_EQUAL_UINT32(moved_rport, moved_rip);
}

// The v4 pair contributes four octets and the v6 pair sixteen, so a v6 tuple whose leading four octets
// are the v4 tuple's is still a separate space: the connection-ids differ in length, and FIPS 180-4
// sec 5.1.1 digests the length along with the message.
void test_the_ipv4_and_ipv6_spaces_are_disjoint(void)
{
    static const embed_u8 local_lead[IDEMIP_TCP_ISN_ADDR_BYTES] = {192u, 0u, 2u, 1u};
    static const embed_u8 remote_lead[IDEMIP_TCP_ISN_ADDR_BYTES] = {192u, 0u, 2u, 9u};

    ready(work_a, g_key, EMBED_SIZEOF(g_key), 0u);
    embed_u32 v4 = gen_at(work_a, 0u);
    TEST_ASSERT_EQUAL_HEX32(0x7F9FA667u, v4);

    ready(work_b, g_key, EMBED_SIZEOF(g_key), 0u);
    IDEMIP_TCP_ISN_IO(work_b)->gen_args.local_ip = local_lead;
    IDEMIP_TCP_ISN_IO(work_b)->gen_args.remote_ip = remote_lead;
    IDEMIP_TCP_ISN_IO(work_b)->gen_args.ip_version = 6u;
    embed_u32 v6 = gen_at(work_b, 0u);

    TEST_ASSERT_EQUAL_HEX32(0x265F2932u, v6);
    TEST_ASSERT_NOT_EQUAL_UINT32(v4, v6);
}

// RFC 6528 sec 4: "the offset between a fake connection and a given real connection will be more or
// less constant for the lifetime of the secret". M is common to both spaces, so the offset is F(A) -
// F(B) and does not move with the clock.
void test_two_tuples_keep_a_constant_offset_across_time(void)
{
    ready(work_a, g_key, EMBED_SIZEOF(g_key), 0u);
    ready(work_b, g_key, EMBED_SIZEOF(g_key), 0u);
    IDEMIP_TCP_ISN_IO(work_b)->gen_args.remote_port = 443u;

    embed_u32 offset_early = gen_at(work_a, 1000u) - gen_at(work_b, 1000u);
    embed_u32 offset_late = gen_at(work_a, 900000u) - gen_at(work_b, 900000u);

    TEST_ASSERT_EQUAL_HEX32(offset_early, offset_late);
    TEST_ASSERT_NOT_EQUAL_UINT32(0u, offset_early);
}

// =============================================================================
// F is keyed, and the key does not come back out
// =============================================================================

// RFC 6528 sec 3: "Note that changing the secret would change the ISN space used for reincarnated
// connections". Same tuple, same M, a different secret: a different space. The pinned value is the
// independent SHA-256 of the same connection-id under the second key.
void test_a_different_secret_moves_the_isn_space(void)
{
    ready(work_a, g_key, EMBED_SIZEOF(g_key), 0u);
    embed_u32 under_key1 = gen(work_a);

    ready(work_b, g_key2, EMBED_SIZEOF(g_key2), 0u);
    embed_u32 under_key2 = gen(work_b);

    TEST_ASSERT_EQUAL_HEX32(0x7FA376F7u, under_key1);
    TEST_ASSERT_EQUAL_HEX32(0x89249192u, under_key2);
    TEST_ASSERT_NOT_EQUAL_UINT32(under_key1, under_key2);
}

// RFC 9293 sec 3.4.1 MUST-9: "F() MUST NOT be computable from the outside". An attacker knows the
// four-tuple, so an F over the tuple alone would be computable. The all-zero key stands in for that:
// it produces a different ISN, so the secret is an input and not decoration. Both run at M zero, where
// the ISN is F itself.
void test_the_isn_is_not_the_connection_id_alone(void)
{
    ready(work_a, g_key, EMBED_SIZEOF(g_key), 0u);
    embed_u32 keyed = gen_at(work_a, 0u);

    ready(work_b, g_key_zero, EMBED_SIZEOF(g_key_zero), 0u);
    embed_u32 unkeyed = gen_at(work_b, 0u);

    TEST_ASSERT_EQUAL_HEX32(0x7F9FA667u, keyed);
    TEST_ASSERT_EQUAL_HEX32(0x398E2F21u, unkeyed);
    TEST_ASSERT_NOT_EQUAL_UINT32(keyed, unkeyed);
}

// The ISN is 32 bits and goes on the wire, so a PRF that passed key octets through would hand an
// eavesdropper the secret four octets at a time. No window of the key, read either way, appears in it.
// Non-invertibility of SHA-256 is not something a unit suite can assert; a passthrough is.
void test_the_isn_carries_no_window_of_the_secret(void)
{
    ready(work_a, g_key, EMBED_SIZEOF(g_key), 0u);
    embed_u32 isn = gen(work_a);

    for (embed_word i = 0; i + 4u <= EMBED_SIZEOF(g_key); i++)
    {
        embed_u32 be = ((embed_u32)g_key[i] << 24) | ((embed_u32)g_key[i + 1] << 16) | ((embed_u32)g_key[i + 2] << 8) |
                       (embed_u32)g_key[i + 3];
        embed_u32 le = ((embed_u32)g_key[i + 3] << 24) | ((embed_u32)g_key[i + 2] << 16) |
                       ((embed_u32)g_key[i + 1] << 8) | (embed_u32)g_key[i];
        TEST_ASSERT_NOT_EQUAL_UINT32_MESSAGE(be, isn, "the ISN is a window of the secret key, read big-endian");
        TEST_ASSERT_NOT_EQUAL_UINT32_MESSAGE(le, isn, "the ISN is a window of the secret key, read little-endian");
    }
}

// RFC 6528 sec 3 changes the key "whenever one of the following events occur", and the third is "The
// secret key has been used sufficiently often that it should be regarded as insecure". A reseed on a
// running generator takes the new key and leaves M counting, so the new space still advances 250 ticks
// per millisecond.
void test_a_reseed_leaves_m_rising(void)
{
    ready(work_a, g_key, EMBED_SIZEOF(g_key), 0u);
    embed_u32 old_space = gen_at(work_a, 1000u);

    IDEMIP_TCP_ISN_IO(work_a)->seed_args.key = g_key2;
    IDEMIP_TCP_ISN_IO(work_a)->seed_args.key_len = EMBED_SIZEOF(g_key2);
    TcpIsn.seed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_ISN_IO(work_a)->status);

    embed_u32 new_space = gen_at(work_a, 1000u);
    TEST_ASSERT_NOT_EQUAL_UINT32(old_space, new_space);
    TEST_ASSERT_EQUAL_HEX32(0x89249192u, new_space);
    TEST_ASSERT_EQUAL_UINT32(250u, gen_at(work_a, 1001u) - new_space);
}

// The context holds IDEMIP_TCP_ISN_SECRET_BYTES, so a longer key contributes its leading octets and a
// key that agrees with a shorter one over those octets reaches the same space.
void test_a_longer_key_contributes_its_leading_octets(void)
{
    static const embed_u8 long_key[IDEMIP_TCP_ISN_SECRET_BYTES + 8u] = {
        0x00u, 0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u, 0x77u, 0x88u, 0x99u, 0xAAu, 0xBBu,
        0xCCu, 0xDDu, 0xEEu, 0xFFu, 0xDEu, 0xADu, 0xBEu, 0xEFu, 0xDEu, 0xADu, 0xBEu, 0xEFu};

    ready(work_a, g_key, EMBED_SIZEOF(g_key), 0u);
    embed_u32 from_short = gen(work_a);

    ready(work_b, long_key, EMBED_SIZEOF(long_key), 0u);
    TEST_ASSERT_EQUAL_HEX32(from_short, gen(work_b));
}

// reset zeroes the context, so the mark a seed set is gone with it and the generator refuses again
// rather than hashing whatever the borrow now holds.
void test_reset_unkeys_the_generator(void)
{
    ready(work_a, g_key, EMBED_SIZEOF(g_key), 0u);
    (void)gen(work_a);

    TcpIsn.reset(work_a);
    aim(work_a);
    TcpIsn.generate(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_ISN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_TCP_ISN_IO(work_a)->isn);
}

// =============================================================================
// The bounds, and the line between BUSY and ERR
// =============================================================================

// An address is RFC 791 sec 3.1's four octets or RFC 8200 sec 3's sixteen. Any other version names no
// width to read, so the call is refused and no retry on the same operand can succeed.
void test_an_unknown_ip_version_is_refused(void)
{
    static const embed_u8 versions[4] = {0u, 5u, 7u, 255u};

    for (embed_word i = 0; i < EMBED_SIZEOF(versions); i++)
    {
        ready(work_a, g_key, EMBED_SIZEOF(g_key), 0u);
        IDEMIP_TCP_ISN_IO(work_a)->gen_args.ip_version = versions[i];
        TcpIsn.generate(work_a);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_TCP_ISN_IO(work_a)->status,
                                      "an IP version that is neither 4 nor 6 must be refused");
        TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_TCP_ISN_IO(work_a)->isn);
    }
}

// Nothing here waits on hardware, on a peer, or on a timer: the PRF runs to completion on the operands
// it was handed. So no path reports BUSY, and every refusal is one that a retry cannot mend.
void test_no_entry_ever_reports_busy(void)
{
    TcpIsn.reset(work_a);
    TEST_ASSERT_NOT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_TCP_ISN_IO(work_a)->status);

    IDEMIP_TCP_ISN_IO(work_a)->seed_args.key = EMBED_NULL;
    TcpIsn.seed(work_a);
    TEST_ASSERT_NOT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_TCP_ISN_IO(work_a)->status);

    aim(work_a);
    TcpIsn.generate(work_a);
    TEST_ASSERT_NOT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_TCP_ISN_IO(work_a)->status);

    ready(work_a, g_key, EMBED_SIZEOF(g_key), 0u);
    TcpIsn.generate(work_a);
    TEST_ASSERT_NOT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_TCP_ISN_IO(work_a)->status);

    IDEMIP_TCP_ISN_IO(work_a)->gen_args.ip_version = 9u;
    TcpIsn.generate(work_a);
    TEST_ASSERT_NOT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_TCP_ISN_IO(work_a)->status);
}

// A refused seed writes no key, so the generator is still unkeyed and a good seed after it takes
// normally rather than mixing the two.
void test_a_refused_seed_leaves_the_generator_unkeyed(void)
{
    TcpIsn.reset(work_a);
    IDEMIP_TCP_ISN_IO(work_a)->seed_args.key = g_key2;
    IDEMIP_TCP_ISN_IO(work_a)->seed_args.key_len = IDEMIP_TCP_ISN_SECRET_BYTES - 1u;
    TcpIsn.seed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_ISN_IO(work_a)->status);

    aim(work_a);
    TcpIsn.generate(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_ISN_IO(work_a)->status);

    ready(work_a, g_key, EMBED_SIZEOF(g_key), 0u);
    TEST_ASSERT_EQUAL_HEX32(0x7FA376F7u, gen(work_a));
}

// The operand block is the caller's. generate reports through status and isn and leaves every operand
// where it found it, so nothing it read is disturbed and nothing of the key reaches the operands.
void test_generate_reports_only_through_status_and_isn(void)
{
    ready(work_a, g_key, EMBED_SIZEOF(g_key), 0u);
    (void)gen(work_a);

    TEST_ASSERT_EQUAL_PTR(g_key, IDEMIP_TCP_ISN_IO(work_a)->seed_args.key);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(g_key), IDEMIP_TCP_ISN_IO(work_a)->seed_args.key_len);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_TCP_ISN_IO(work_a)->seed_args.base);
    TEST_ASSERT_EQUAL_PTR(g_local, IDEMIP_TCP_ISN_IO(work_a)->gen_args.local_ip);
    TEST_ASSERT_EQUAL_PTR(g_remote, IDEMIP_TCP_ISN_IO(work_a)->gen_args.remote_ip);
    TEST_ASSERT_EQUAL_UINT16(40000u, IDEMIP_TCP_ISN_IO(work_a)->gen_args.local_port);
    TEST_ASSERT_EQUAL_UINT16(80u, IDEMIP_TCP_ISN_IO(work_a)->gen_args.remote_port);
    TEST_ASSERT_EQUAL_UINT8(4u, IDEMIP_TCP_ISN_IO(work_a)->gen_args.ip_version);
    TEST_ASSERT_EQUAL_UINT32(1000u, IDEMIP_TCP_ISN_IO(work_a)->gen_args.now_ms);
}

// The borrow IS the generator, so two generators on two borrows keyed differently produce their own
// spaces at the same instant with nothing crossing between them.
void test_two_borrows_generate_in_their_own_spaces(void)
{
    ready(work_a, g_key, EMBED_SIZEOF(g_key), 0u);
    ready(work_b, g_key2, EMBED_SIZEOF(g_key2), 0u);

    embed_u32 a1 = gen_at(work_a, 1000u);
    embed_u32 b1 = gen_at(work_b, 1000u);
    embed_u32 a2 = gen_at(work_a, 1000u);

    TEST_ASSERT_EQUAL_HEX32(0x7FA376F7u, a1);
    TEST_ASSERT_EQUAL_HEX32(0x89249192u, b1);
    TEST_ASSERT_EQUAL_HEX32(a1, a2);
}

// RFC 6528 sec 3 forms the sequence number over "localip, localport, remoteip, remoteport,
// secretkey", so a call naming neither address has no connection to form one for.
void test_a_generation_that_names_no_address_is_refused(void)
{
    TcpIsn.reset(work_a);
    IDEMIP_TCP_ISN_IO(work_a)->seed_args.key = g_key;
    IDEMIP_TCP_ISN_IO(work_a)->seed_args.key_len = EMBED_SIZEOF(g_key);
    TcpIsn.seed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_ISN_IO(work_a)->status);

    aim(work_a);
    IDEMIP_TCP_ISN_IO(work_a)->gen_args.local_ip = EMBED_NULL;
    TcpIsn.generate(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_TCP_ISN_IO(work_a)->status,
                                  "a sequence number was formed with no local address");

    aim(work_a);
    IDEMIP_TCP_ISN_IO(work_a)->gen_args.remote_ip = EMBED_NULL;
    TcpIsn.generate(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_TCP_ISN_IO(work_a)->status,
                                  "a sequence number was formed with no remote address");
}

// --- RFC 4987 sec 3.6 SYN cookies ------------------------------------------------

// A reset, a seed and an aim: a generator that can make cookies.
static void keyed(embed_u8 *w)
{
    TcpIsn.reset(w);
    IDEMIP_TCP_ISN_IO(w)->seed_args.key = g_key;
    IDEMIP_TCP_ISN_IO(w)->seed_args.key_len = EMBED_SIZEOF(g_key);
    TcpIsn.seed(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_ISN_IO(w)->status);
    aim(w);
}

// The cookie for an IRS and a client MSS, at the clock of aim().
static embed_u32 cookie_of(embed_u8 *w, embed_u32 irs, embed_u16 mss)
{
    IDEMIP_TCP_ISN_IO(w)->cookie_args.irs = irs;
    IDEMIP_TCP_ISN_IO(w)->cookie_args.mss = mss;
    TcpIsn.cookie(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_ISN_IO(w)->status);
    return IDEMIP_TCP_ISN_IO(w)->cookie_args.value;
}

// The check of @p value for @p irs at the clock @p now_ms. The MSS that it names is in cookie_args.mss.
static IdemIpStatus check_of(embed_u8 *w, embed_u32 value, embed_u32 irs, embed_u32 now_ms)
{
    IDEMIP_TCP_ISN_IO(w)->cookie_args.value = value;
    IDEMIP_TCP_ISN_IO(w)->cookie_args.irs = irs;
    IDEMIP_TCP_ISN_IO(w)->gen_args.now_ms = now_ms;
    TcpIsn.cookie_check(w);
    return IDEMIP_TCP_ISN_IO(w)->status;
}

void test_the_cookie_entries_survive_a_null_borrow(void)
{
    TcpIsn.cookie(EMBED_NULL);
    TcpIsn.cookie_check(EMBED_NULL);
    TEST_PASS();
}

// No key, no cookie: a cookie that anybody could compute would let anybody open a connection with no handshake.
void test_a_cookie_before_a_seed_is_refused(void)
{
    TcpIsn.reset(work_a);
    aim(work_a);
    TcpIsn.cookie(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_ISN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, check_of(work_a, 0u, 0u, 1000u));
}

// A borrow with no reset has no key. A call with no local or no remote address names no connection. Each call gets
// ERR, and no cookie.
void test_a_cookie_with_no_reset_or_no_address_is_refused(void)
{
    aim(work_a);
    TcpIsn.cookie(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_TCP_ISN_IO(work_a)->status,
                                  "a borrow with no reset made a cookie");

    keyed(work_a);
    IDEMIP_TCP_ISN_IO(work_a)->gen_args.local_ip = EMBED_NULL;
    TcpIsn.cookie(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_TCP_ISN_IO(work_a)->status, "a cookie named no local address");

    aim(work_a);
    IDEMIP_TCP_ISN_IO(work_a)->gen_args.remote_ip = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, check_of(work_a, 0u, 0u, 1000u), "a check named no remote address");
}

// The ACK of the client brings the cookie back, and the check takes it and gives the MSS that the cookie names.
void test_a_cookie_checks_and_gives_its_mss(void)
{
    keyed(work_a);
    const embed_u32 c = cookie_of(work_a, 0x12345678u, 1460u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, check_of(work_a, c, 0x12345678u, 1000u));
    TEST_ASSERT_EQUAL_UINT16(1460u, IDEMIP_TCP_ISN_IO(work_a)->cookie_args.mss);
}

// RFC 4987 Appendix A: "the next 3 bits encode a usable MSS near to the one in the SYN". The value is the largest of
// the table that is not above the MSS of the client. No option is the default 536.
void test_the_mss_of_a_cookie_is_the_largest_value_not_above_the_client(void)
{
    const embed_u16 client[] = {0u, 536u, 1000u, 1300u, 1460u, 1500u, 9000u};
    const embed_u16 named[] = {536u, 536u, 536u, 1280u, 1460u, 1460u, 8960u};
    for (embed_word i = 0u; i < EMBED_SIZEOF(client) / EMBED_SIZEOF(client[0]); i++)
    {
        keyed(work_a);
        const embed_u32 c = cookie_of(work_a, 7u, client[i]);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, check_of(work_a, c, 7u, 1000u));
        TEST_ASSERT_EQUAL_UINT16(named[i], IDEMIP_TCP_ISN_IO(work_a)->cookie_args.mss);
    }
}

// The MAC takes the IRS, the connection-id and the MSS bits. Thus a cookie for one SYN does not open another
// connection, and a peer cannot raise the MSS that the cookie names.
void test_a_cookie_does_not_check_for_another_syn(void)
{
    keyed(work_a);
    const embed_u32 c = cookie_of(work_a, 1000u, 536u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, check_of(work_a, c, 1001u, 1000u), "another IRS checked");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, check_of(work_a, c ^ (7u << 24), 1000u, 1000u), "other MSS bits checked");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, check_of(work_a, c ^ 1u, 1000u, 1000u), "another MAC checked");
    aim(work_a);
    IDEMIP_TCP_ISN_IO(work_a)->gen_args.remote_port = 81u;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, check_of(work_a, c, 1000u, 1000u), "another port checked");
    aim(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, check_of(work_a, c, 1000u, 1000u));
}

// The check takes the counter of now and of the period before it. Thus a cookie of one period checks in the next,
// and not in the one after that.
void test_a_cookie_holds_for_its_period_and_the_next(void)
{
    const embed_u32 period = 1u << IDEMIP_TCP_COOKIE_TIME_SHIFT;
    keyed(work_a);
    const embed_u32 c = cookie_of(work_a, 42u, 536u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, check_of(work_a, c, 42u, 1000u + period));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, check_of(work_a, c, 42u, 1000u + (2u * period)));
}

// A cookie is a key of another generator only by chance, as two generators share no key.
void test_a_cookie_of_one_key_does_not_check_under_another(void)
{
    static const embed_u8 other_key[IDEMIP_TCP_ISN_SECRET_BYTES] = {1u};
    keyed(work_a);
    const embed_u32 c = cookie_of(work_a, 42u, 536u);
    TcpIsn.reset(work_b);
    IDEMIP_TCP_ISN_IO(work_b)->seed_args.key = other_key;
    IDEMIP_TCP_ISN_IO(work_b)->seed_args.key_len = EMBED_SIZEOF(other_key);
    TcpIsn.seed(work_b);
    aim(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, check_of(work_b, c, 42u, 1000u));
}

// --- RFC 7323 sec 5.4, the timestamp offset -------------------------------------------

#if IDEMIP_ENABLE_TCP_TS_OFFSET
static embed_u32 ts_offset_of(embed_u8 *w)
{
    TcpIsn.ts_offset(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_ISN_IO(w)->status);
    return IDEMIP_TCP_ISN_IO(w)->ts_offset;
}

// The first word of SHA-256 over the connection-id, g_key and the octets 8 and 10, from an independent SHA-256 (Python
// hashlib). The clock has no part in it, so PAWS sees the clock of a four-tuple rise from one connection to the next.
//
// RFC 7323 sec 7: "It is therefore RECOMMENDED to generate a random, per-connection offset to be used with the clock
// source when generating the Timestamps option value"
// RFC 7323 sec 7.1: "It is therefore RECOMMENDED to generate a random, per- connection offset to be used with the clock
// source when generating the Timestamps option value"
void test_the_timestamp_offset_is_one_value_for_a_connection(void)
{
    keyed(work_a);
    aim(work_a);
    TEST_ASSERT_EQUAL_HEX32(0x572A6A43u, ts_offset_of(work_a));
    IDEMIP_TCP_ISN_IO(work_a)->gen_args.now_ms = 900000u;
    TEST_ASSERT_EQUAL_HEX32(0x572A6A43u, ts_offset_of(work_a));
    IDEMIP_TCP_ISN_IO(work_a)->gen_args.remote_port = 81u;
    TEST_ASSERT_NOT_EQUAL(0x572A6A43u, ts_offset_of(work_a));
}
#endif

void test_the_timestamp_offset_is_refused_without_a_key_or_an_address(void)
{
    TcpIsn.ts_offset(EMBED_NULL);
    aim(work_a);
    TcpIsn.ts_offset(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_ISN_IO(work_a)->status);
    keyed(work_a);
    aim(work_a);
    IDEMIP_TCP_ISN_IO(work_a)->gen_args.ip_version = 5u;
    TcpIsn.ts_offset(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_ISN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_TCP_ISN_IO(work_a)->ts_offset);
}

// --- RFC 7413 sec 4.1.2 Fast Open cookies -------------------------------------------

void test_the_fastopen_entries_survive_a_null_borrow(void)
{
    TcpIsn.fastopen_cookie(EMBED_NULL);
    TcpIsn.fastopen_check(EMBED_NULL);
    TEST_PASS();
}

// With IDEMIP_ENABLE_TCP_FASTOPEN at 0 the two entries stay on the namespace and refuse each call.
void test_the_fastopen_entries_refuse_each_call_with_the_feature_off(void)
{
#if IDEMIP_ENABLE_TCP_FASTOPEN
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_TCP_FASTOPEN is 1");
#else
    keyed(work_a);
    TcpIsn.fastopen_cookie(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_ISN_IO(work_a)->status);
    TcpIsn.fastopen_check(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_ISN_IO(work_a)->status);
#endif
}

#if IDEMIP_ENABLE_TCP_FASTOPEN

// The first 16 octets of SHA-256 over 0x22, the client 192.0.2.9, the server 192.0.2.1, g_key and the counter 0,
// from an independent SHA-256 (Python hashlib). A cookie is the first IDEMIP_TCP_FASTOPEN_COOKIE_BYTES of them.
static const embed_u8 g_fastopen_mac[IDEMIP_TCP_FASTOPEN_COOKIE_MAX] = {
    0x98u, 0x44u, 0x04u, 0xA4u, 0x99u, 0xF9u, 0xF7u, 0xD3u, 0x14u, 0xADu, 0x61u, 0x07u, 0xBAu, 0xEDu, 0x98u, 0x1Eu};

// The Fast Open cookie at the clock of aim().
static void fastopen_cookie_of(embed_u8 *w, embed_u8 *cookie)
{
    TcpIsn.fastopen_cookie(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_ISN_IO(w)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_FASTOPEN_COOKIE_BYTES, IDEMIP_TCP_ISN_IO(w)->fastopen_args.cookie_len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = cookie, .at = IDEMIP_TCP_ISN_IO(w)->fastopen_args.cookie,
               .size = IDEMIP_TCP_FASTOPEN_COOKIE_MAX);
}

// The check of @p len octets of @p cookie at the clock @p now_ms.
static IdemIpStatus fastopen_check_of(embed_u8 *w, const embed_u8 *cookie, embed_u8 len, embed_u32 now_ms)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = IDEMIP_TCP_ISN_IO(w)->fastopen_args.cookie, .at = cookie,
               .size = IDEMIP_TCP_FASTOPEN_COOKIE_MAX);
    IDEMIP_TCP_ISN_IO(w)->fastopen_args.cookie_len = len;
    IDEMIP_TCP_ISN_IO(w)->gen_args.now_ms = now_ms;
    TcpIsn.fastopen_check(w);
    return IDEMIP_TCP_ISN_IO(w)->status;
}

// RFC 7413 sec 4.1.2: "The cookie authenticates the client's (source) IP address of the SYN packet." The cookie is
// the MAC over the client, the server, the key and the counter, and no octet past its length is set.
void test_a_fastopen_cookie_is_the_mac_over_the_client_the_server_and_the_counter(void)
{
    embed_u8 cookie[IDEMIP_TCP_FASTOPEN_COOKIE_MAX];
    keyed(work_a);
    fastopen_cookie_of(work_a, cookie);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_fastopen_mac, cookie, IDEMIP_TCP_FASTOPEN_COOKIE_BYTES);
    for (embed_word i = IDEMIP_TCP_FASTOPEN_COOKIE_BYTES; i < IDEMIP_TCP_FASTOPEN_COOKIE_MAX; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0u, cookie[i], "an octet past the cookie was set");
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, fastopen_check_of(work_a, cookie, IDEMIP_TCP_FASTOPEN_COOKIE_BYTES, 1000u));
}

// sec 4.1.2: "The cookie can only be generated by the server". No key, no reset and no address each refuse the call,
// and a refused cookie has no octet.
void test_a_fastopen_cookie_with_no_key_no_reset_or_no_address_is_refused(void)
{
    aim(work_a);
    TcpIsn.fastopen_cookie(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_TCP_ISN_IO(work_a)->status,
                                  "a borrow with no reset made a cookie");

    TcpIsn.reset(work_a);
    aim(work_a);
    TcpIsn.fastopen_cookie(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_TCP_ISN_IO(work_a)->status,
                                  "a generator with no key made a cookie");
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_TCP_ISN_IO(work_a)->fastopen_args.cookie_len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR,
                          fastopen_check_of(work_a, g_fastopen_mac, IDEMIP_TCP_FASTOPEN_COOKIE_BYTES, 1000u));

    keyed(work_a);
    IDEMIP_TCP_ISN_IO(work_a)->gen_args.remote_ip = EMBED_NULL;
    TcpIsn.fastopen_cookie(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_TCP_ISN_IO(work_a)->status, "a cookie named no client");
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR,
                          fastopen_check_of(work_a, g_fastopen_mac, IDEMIP_TCP_FASTOPEN_COOKIE_BYTES, 1000u));
}

// sec 4.1.2: "The cookie expires after a certain amount of time." The check takes the counter of now and of the
// period before it. Thus a cookie of one period checks in the next, and not in the one after that.
void test_a_fastopen_cookie_holds_for_its_period_and_the_next(void)
{
    const embed_u32 period = 1u << IDEMIP_TCP_FASTOPEN_TIME_SHIFT;
    embed_u8 cookie[IDEMIP_TCP_FASTOPEN_COOKIE_MAX];
    keyed(work_a);
    fastopen_cookie_of(work_a, cookie);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK,
                          fastopen_check_of(work_a, cookie, IDEMIP_TCP_FASTOPEN_COOKIE_BYTES, 1000u + period));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR,
                          fastopen_check_of(work_a, cookie, IDEMIP_TCP_FASTOPEN_COOKIE_BYTES, 1000u + (2u * period)));
}

// The cookie names the client and the server, and no port: sec 4.1.3.1 says "cookies are independent of service ports".
void test_a_fastopen_cookie_names_the_address_pair_and_no_port(void)
{
    static const embed_u8 other[IDEMIP_TCP_ISN_ADDR_BYTES] = {192u, 0u, 2u, 77u};
    embed_u8 cookie[IDEMIP_TCP_FASTOPEN_COOKIE_MAX];
    keyed(work_a);
    fastopen_cookie_of(work_a, cookie);
    IDEMIP_TCP_ISN_IO(work_a)->gen_args.remote_ip = other;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR,
                                  fastopen_check_of(work_a, cookie, IDEMIP_TCP_FASTOPEN_COOKIE_BYTES, 1000u),
                                  "another client checked");
    aim(work_a);
    IDEMIP_TCP_ISN_IO(work_a)->gen_args.local_ip = other;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR,
                                  fastopen_check_of(work_a, cookie, IDEMIP_TCP_FASTOPEN_COOKIE_BYTES, 1000u),
                                  "another server checked");
    aim(work_a);
    IDEMIP_TCP_ISN_IO(work_a)->gen_args.local_port = 443u;
    IDEMIP_TCP_ISN_IO(work_a)->gen_args.remote_port = 50000u;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, fastopen_check_of(work_a, cookie, IDEMIP_TCP_FASTOPEN_COOKIE_BYTES, 1000u),
                                  "the ports changed the cookie");
}

// A cookie of another length, and a cookie with one octet changed, do not check.
void test_a_fastopen_check_refuses_another_length_or_a_changed_octet(void)
{
    embed_u8 cookie[IDEMIP_TCP_FASTOPEN_COOKIE_MAX];
    keyed(work_a);
    fastopen_cookie_of(work_a, cookie);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, fastopen_check_of(work_a, cookie, IDEMIP_TCP_FASTOPEN_COOKIE_BYTES - 2u, 1000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, fastopen_check_of(work_a, cookie, 0u, 1000u));
    cookie[IDEMIP_TCP_FASTOPEN_COOKIE_BYTES - 1u] ^= 1u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, fastopen_check_of(work_a, cookie, IDEMIP_TCP_FASTOPEN_COOKIE_BYTES, 1000u));
}

#endif // IDEMIP_ENABLE_TCP_FASTOPEN
