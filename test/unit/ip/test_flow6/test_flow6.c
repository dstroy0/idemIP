// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The RFC 6437 sec 3 flow label. RFC 6437 prints no vector for a keyed hash, so the pinned labels come
// from an independent SHA-256 (Python hashlib) over the block flow6.c documents: dest addr, source
// addr, protocol, dest port, source port and the key. The 5-tuple whose hash is zero was found the
// same way, by a search over the two ports.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/ip/flow6.h"

#include "support/borrows.h"
#include <unity.h>

#define CANARY 0x5Au
#define WORK_BYTES ((embed_word)(IDEMIP_FLOW6_BORROW + 16))
static embed_u8 *work;

static const embed_u8 g_key[IDEMIP_FLOW6_SECRET_BYTES] = {0x40u, 0x41u, 0x42u, 0x43u, 0x44u, 0x45u, 0x46u, 0x47u,
                                                          0x48u, 0x49u, 0x4Au, 0x4Bu, 0x4Cu, 0x4Du, 0x4Eu, 0x4Fu};
static const embed_u8 g_other_key[IDEMIP_FLOW6_SECRET_BYTES] = {0x50u};
static const embed_u8 g_dst[16] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01u};
static const embed_u8 g_src[16] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02u};

void setUp(void)
{
    idemip_test_borrow(&work, WORK_BYTES, idemip_owner_flow6);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = WORK_BYTES);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_FLOW6_BORROW, .val = CANARY,
               .bytes = WORK_BYTES - IDEMIP_FLOW6_BORROW);
}

void tearDown(void)
{
    for (embed_word i = IDEMIP_FLOW6_BORROW; i < WORK_BYTES; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, work[i], "a write landed past IDEMIP_FLOW6_BORROW");
    }
}

static Flow6Io *io(void)
{
    return IDEMIP_FLOW6_IO(work);
}

static void seed_with(const embed_u8 *key)
{
    io()->seed_args.key = key;
    Flow6.seed(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
}

static embed_u32 label_of(embed_u8 protocol, embed_u16 dst_port, embed_u16 src_port)
{
    io()->label_args =
        (Flow6LabelArgs){.dst = g_dst, .src = g_src, .dst_port = dst_port, .src_port = src_port, .protocol = protocol};
    Flow6.label(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    return io()->label;
}

void test_every_entry_survives_a_null_borrow(void)
{
    Flow6.clear(EMBED_NULL);
    Flow6.seed(EMBED_NULL);
    Flow6.label(EMBED_NULL);
}

// A borrow clear never ran on, a label before a seed, and a missing key or address are refused.
void test_a_label_needs_a_cleared_seeded_borrow_and_both_addresses(void)
{
    io()->seed_args.key = g_key;
    Flow6.seed(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    io()->label_args = (Flow6LabelArgs){.dst = g_dst, .src = g_src};
    Flow6.label(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);

    Flow6.clear(work);
    Flow6.label(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "a label ran with no key");
    io()->seed_args.key = EMBED_NULL;
    Flow6.seed(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);

    seed_with(g_key);
    io()->label_args = (Flow6LabelArgs){.dst = EMBED_NULL, .src = g_src};
    Flow6.label(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    TEST_ASSERT_EQUAL_UINT32(0u, io()->label);
    io()->label_args = (Flow6LabelArgs){.dst = g_dst, .src = EMBED_NULL};
    Flow6.label(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
}

// sec 3: "setting the flow label field for all packets of a given flow to the same value". The label
// is the low 20 bits of the keyed hash.
//
// RFC 8504 sec 5.1: "source hosts support the flow label by setting the Flow Label field for all packets of a given
// flow to the same value chosen from an approximation to a discrete uniform distribution."
void test_one_flow_has_one_label(void)
{
    Flow6.clear(work);
    seed_with(g_key);
    const embed_u32 first = label_of(6u, 443u, 49152u);
    TEST_ASSERT_EQUAL_HEX32(0xB30DDu, first);
    TEST_ASSERT_EQUAL_HEX32(first, label_of(6u, 443u, 49152u));
}

// The flow is the whole 5-tuple, so a change in any member is another flow. sec 6: the hash "SHOULD
// include a step that makes the flow label value significantly difficult to predict", and a label
// under another key is another label.
//
// RFC 6437 sec 3: "To enable Flow-Label-based classification, source nodes SHOULD assign each unrelated transport
// connection and application data stream to a new flow." RFC 6437 sec 3: "The algorithm SHOULD ensure that the
// resulting flow label values are unique with high probability." RFC 6437 sec 3: "An implementation in which flow
// labels are assigned sequentially is NOT RECOMMENDED"
void test_each_member_of_the_five_tuple_and_the_key_move_the_label(void)
{
    Flow6.clear(work);
    seed_with(g_key);
    const embed_u32 base = label_of(6u, 443u, 49152u);
    TEST_ASSERT_NOT_EQUAL(base, label_of(17u, 443u, 49152u));
    TEST_ASSERT_NOT_EQUAL(base, label_of(6u, 444u, 49152u));
    TEST_ASSERT_NOT_EQUAL(base, label_of(6u, 443u, 49153u));
    io()->label_args =
        (Flow6LabelArgs){.dst = g_src, .src = g_dst, .dst_port = 443u, .src_port = 49152u, .protocol = 6u};
    Flow6.label(work);
    TEST_ASSERT_NOT_EQUAL_MESSAGE(base, io()->label, "the hash did not tell dest addr from source addr");
    seed_with(g_other_key);
    TEST_ASSERT_NOT_EQUAL(base, label_of(6u, 443u, 49152u));
}

// Appendix A step 6: "In the highly unlikely event that the result is exactly zero, set the flow label
// arbitrarily to the value 1." This 5-tuple hashes to zero under g_key.
void test_a_hash_of_zero_gives_label_one(void)
{
    Flow6.clear(work);
    seed_with(g_key);
    TEST_ASSERT_EQUAL_HEX32(1u, label_of(17u, 10u, 5901u));
}

// Clear zeroes the key, so a label after it is refused.
void test_clear_drops_the_key(void)
{
    Flow6.clear(work);
    seed_with(g_key);
    Flow6.clear(work);
    TEST_ASSERT_EQUAL_UINT32(0u, io()->label);
    io()->label_args = (Flow6LabelArgs){.dst = g_dst, .src = g_src};
    Flow6.label(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
}
