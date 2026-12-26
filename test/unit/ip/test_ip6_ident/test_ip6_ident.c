// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The Identification of IPv6 fragments. RFC 7739 prints no vector, so the values here come from the independent model
// of permute.c that test_permute uses.

#include "src/ip/ip6_ident.h"
#include "src/permute.h"

#include "support/borrows.h"
#include <unity.h>

#define CANARY 0x5Au
#define WORK_BYTES ((size_t)(IDEMIP_IP6_IDENT_BORROW + 16))
static uint8_t *work;

static const uint8_t g_key[IDEMIP_PERMUTE_KEY_BYTES] = {0x40u, 0x41u, 0x42u, 0x43u, 0x44u, 0x45u, 0x46u, 0x47u,
                                                        0x48u, 0x49u, 0x4Au, 0x4Bu, 0x4Cu, 0x4Du, 0x4Eu, 0x4Fu};
static const uint8_t g_other_key[IDEMIP_PERMUTE_KEY_BYTES] = {0x50u};

void setUp(void)
{
    idemip_test_borrow(&work, WORK_BYTES, idemip_owner_ip6_ident);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = WORK_BYTES);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_IP6_IDENT_BORROW, .val = CANARY,
               .bytes = WORK_BYTES - IDEMIP_IP6_IDENT_BORROW);
}

void tearDown(void)
{
    for (size_t i = IDEMIP_IP6_IDENT_BORROW; i < WORK_BYTES; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, work[i], "a write landed past IDEMIP_IP6_IDENT_BORROW");
    }
}

static Ip6IdentIo *io(void)
{
    return IDEMIP_IP6_IDENT_IO(work);
}

static IdemIpStatus seed_with(const uint8_t *key)
{
    io()->key = key;
    Ip6Ident.seed(work);
    return io()->status;
}

static uint32_t next_ident(void)
{
    Ip6Ident.take(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    return io()->ident;
}

static void start(const uint8_t *key)
{
    Ip6Ident.clear(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, seed_with(key));
}

void test_every_entry_survives_a_null_borrow(void)
{
    Ip6Ident.clear(NULL);
    Ip6Ident.seed(NULL);
    Ip6Ident.take(NULL);
}

void test_a_take_needs_a_cleared_seeded_borrow(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, seed_with(g_key));
    Ip6Ident.take(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);

    Ip6Ident.clear(work);
    io()->ident = 7u;
    Ip6Ident.take(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "a take ran with no key");
    TEST_ASSERT_EQUAL_UINT32(0u, io()->ident);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, seed_with(NULL));
}

// The counts 0 to 3, against the independent model.
void test_the_value_is_the_place_of_the_count(void)
{
    start(g_key);
    TEST_ASSERT_EQUAL_HEX32(0x7B06D361u, next_ident());
    TEST_ASSERT_EQUAL_HEX32(0x13C8F81Cu, next_ident());
    TEST_ASSERT_EQUAL_HEX32(0x17794676u, next_ident());
    TEST_ASSERT_EQUAL_HEX32(0xA9CDC1ADu, next_ident());
}

// RFC 8200 sec 4.5: the value must differ from that of each packet sent recently. A permutation gives each count its
// own value, so none of these is equal to another.
//
// RFC 8200 sec 4.5: "The Identification must be different than that of any other fragmented packet sent recently*"
void test_no_value_comes_twice(void)
{
    static uint32_t seen[2048];
    start(g_key);
    for (size_t n = 0u; n < 2048u; n++)
    {
        seen[n] = next_ident();
        for (size_t before = 0u; before < n; before++)
        {
            TEST_ASSERT_TRUE_MESSAGE(seen[before] != seen[n], "a value came twice");
        }
    }
}

// RFC 7739 sec 4: "unpredictable Identification values are desirable". A node that has one value must not have the next
// one from it, as it has with a counter.
//
// RFC 8504 sec 5.1: "nodes SHOULD avoid using predictable Fragment Identification values in Fragment headers"
void test_the_next_value_does_not_follow_from_the_last(void)
{
    start(g_key);
    uint32_t last = next_ident();
    for (size_t n = 0u; n < 1000u; n++)
    {
        const uint32_t value = next_ident();
        TEST_ASSERT_TRUE_MESSAGE(value - last > 1000u, "the step from one value to the next is small");
        last = value;
    }
}

// Another key is another order. A second seed does not take the count back.
void test_the_key_selects_the_order(void)
{
    start(g_other_key);
    TEST_ASSERT_NOT_EQUAL(0x7B06D361u, next_ident());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, seed_with(g_key));
    TEST_ASSERT_EQUAL_HEX32(0x13C8F81Cu, next_ident());
}

// No octet of the key stays in the work region, and clear drops the key.
void test_no_key_stays_behind(void)
{
    start(g_key);
    (void)next_ident();
    for (size_t i = IDEMIP_IP6_IDENT_OFF_PERMUTE; i < IDEMIP_IP6_IDENT_BORROW; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0u, work[i], "an octet stayed in the work region");
    }
    Ip6Ident.clear(work);
    Ip6Ident.take(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
}
