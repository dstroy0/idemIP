// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for dnssl: the borrow, the DNSSL option of RFC 8106 sec 5.2, and the list of sec 6.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/idemip_config.h"

#include "endian/endian.h"

#include "src/nd/dnssl.h"

#include "support/borrows.h"
#include <unity.h>

#define CANARY 0x5Au
#define WORK_BYTES ((embed_word)(IDEMIP_DNSSL_BORROW + 16))

static embed_u8 *work;
static embed_u8 g_opt[2048];
static embed_word g_len;

// Each name is a text here, with the length octet of a label in place of each dot.
#define NAME(text_) ((const embed_u8 *)(text_)), EMBED_SIZEOF(text_)

static DnsslIo *io(void)
{
    return IDEMIP_DNSSL_IO(work);
}

void setUp(void)
{
    idemip_test_borrow(&work, WORK_BYTES, idemip_owner_dnssl);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = IDEMIP_DNSSL_BORROW);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_DNSSL_BORROW, .val = CANARY, .bytes = 16u);
    Dnssl.clear(work);
}

void tearDown(void)
{
    for (embed_word i = IDEMIP_DNSSL_BORROW; i < WORK_BYTES; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, work[i], "a write landed past IDEMIP_DNSSL_BORROW");
    }
}

static void begin(embed_u32 lifetime_s)
{
    mmgr_buf_zero(g_opt, EMBED_SIZEOF(g_opt));
    g_opt[0] = IDEMIP_DNSSL_OPT_TYPE;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_opt + IDEMIP_DNSSL_OPT_OFF_LIFETIME, .val = lifetime_s,
               .width = MMGR_ENDIAN_32);
    g_len = IDEMIP_DNSSL_OPT_OFF_NAMES;
}

static void add(const embed_u8 *name, embed_word len)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_opt + g_len, .src = name, .bytes = len);
    g_len += len;
}

// The option, with zeros up to a multiple of 8 octets.
static void give(embed_u32 now_ms)
{
    g_len = (g_len + 7u) & ~7u;
    g_opt[1] = (embed_u8)(g_len >> 3);
    io()->option_args = (DnsslOptionArgs){.option = g_opt, .len = g_len, .now_ms = now_ms};
    Dnssl.option_in(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
}

static void one(const embed_u8 *name, embed_word len, embed_u32 lifetime_s, embed_u32 now_ms)
{
    begin(lifetime_s);
    add(name, len);
    give(now_ms);
}

static void holds(embed_u8 index, const embed_u8 *name, embed_word len)
{
    io()->name_args.index = index;
    Dnssl.get(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT8(len, io()->name_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(name, io()->name, len);
}

static embed_u32 wait_at(embed_u32 now_ms)
{
    io()->tick_args.now_ms = now_ms;
    Dnssl.wait(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    return io()->until_ms;
}

static IdemIpStatus tick_at(embed_u32 now_ms)
{
    io()->tick_args.now_ms = now_ms;
    Dnssl.tick(work);
    return io()->status;
}

// The names go in the order of the option, ahead of those that are there.
//
// RFC 8106 sec 5.3.1: "If the DNS options are valid, the host SHOULD copy the values of the options into the DNS
// Repository and the Resolver Repository in order."
void test_the_names_of_an_option_go_first(void)
{
    one(NAME("\3old"), 1000u, 0u);
    TEST_ASSERT_TRUE(io()->changed);
    begin(1000u);
    add(NAME("\3lan\7example"));
    add(NAME("\4home"));
    give(0u);
    TEST_ASSERT_TRUE(io()->changed);
    TEST_ASSERT_FALSE(io()->ignored);
    TEST_ASSERT_EQUAL_UINT8(3u, io()->names);
    holds(0u, NAME("\3lan\7example"));
    holds(1u, NAME("\4home"));
    holds(2u, NAME("\3old"));
    // RFC 4343 sec 3: a name with letters of the other case is the same name.
    one(NAME("\4HoMe"), 2000u, 0u);
    TEST_ASSERT_FALSE(io()->changed);
    TEST_ASSERT_EQUAL_UINT8(3u, io()->names);
    one(NAME("\4home\1a"), 0u, 0u);
    TEST_ASSERT_FALSE_MESSAGE(io()->changed, "a longer name is another name, and it was not there");
    io()->name_args.index = 3u;
    Dnssl.get(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    TEST_ASSERT_NULL(io()->name);
}

// The name goes up to the last octet that the call can read. The second option is the first one again.
void test_no_read_goes_past_an_option(void)
{
    static const embed_u8 option[16] = {31u, 2u, [7] = 100u, [8] = 6u, 'd', 'o', 'm', 'a', 'i', 'n'};
    for (unsigned i = 0u; i < 2u; i++)
    {
        io()->option_args = (DnsslOptionArgs){.option = option, .len = EMBED_SIZEOF(option)};
        Dnssl.option_in(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        TEST_ASSERT_EQUAL(i == 0u, io()->changed);
        TEST_ASSERT_EQUAL_UINT8(1u, io()->names);
    }
    holds(0u, option + 8, 8u);
}

// RFC 8106 sec 5.2: "A value of zero means that the DNSSL domain names MUST no longer be used."
void test_a_lifetime_of_zero_takes_a_name_out(void)
{
    begin(1000u);
    add(NAME("\1a"));
    add(NAME("\1b"));
    add(NAME("\1c"));
    give(0u);
    one(NAME("\1b"), 0u, 0u);
    TEST_ASSERT_TRUE(io()->changed);
    TEST_ASSERT_EQUAL_UINT8(2u, io()->names);
    holds(0u, NAME("\1a"));
    holds(1u, NAME("\1c"));
}

// RFC 8106 sec 6.2 step (d): the name that expires first gives its place to a new one. One with no end goes last.
//
// RFC 8106 sec 5.3.1: "the ability to store a total of at least three RDNSS addresses (or DNSSL domain names) from the
// multiple sources is RECOMMENDED."
void test_a_full_list_loses_the_name_that_expires_first(void)
{
    TEST_ASSERT_GREATER_OR_EQUAL_UINT(3u, IDEMIP_DNSSL_NAMES);
    one(NAME("\1a"), IDEMIP_DNSSL_LIFETIME_INFINITE, 0u);
    one(NAME("\1b"), 500u, 0u);
    one(NAME("\1c"), 400u, 0u);
    one(NAME("\1d"), 600u, 0u);
    TEST_ASSERT_EQUAL_UINT8(3u, io()->names);
    holds(0u, NAME("\1d"));
    holds(1u, NAME("\1b"));
    holds(2u, NAME("\1a"));
    // An option with more names than places: the later ones take the places of the first ones.
    begin(100u);
    add(NAME("\1e"));
    add(NAME("\1f"));
    add(NAME("\1g"));
    add(NAME("\1h"));
    give(0u);
    TEST_ASSERT_EQUAL_UINT8(3u, io()->names);
    holds(2u, NAME("\1a"));
    // The name with no end is the first one here, and it stays.
    Dnssl.clear(work);
    one(NAME("\1b"), 500u, 0u);
    one(NAME("\1c"), 400u, 0u);
    one(NAME("\1a"), IDEMIP_DNSSL_LIFETIME_INFINITE, 0u);
    one(NAME("\1d"), 600u, 0u);
    holds(1u, NAME("\1a"));
    holds(2u, NAME("\1b"));
}

// RFC 8106 sec 6.1: "When the current time becomes larger than Expiration-time, this entry is regarded as expired".
void test_a_name_ends_with_its_lifetime(void)
{
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, wait_at(0u));
    one(NAME("\1a"), IDEMIP_DNSSL_LIFETIME_INFINITE, 0u);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, wait_at(0u));
    one(NAME("\1b"), 10u, 0u);
    one(NAME("\1c"), 20u, 0u);
    TEST_ASSERT_EQUAL_UINT32(10001u, wait_at(0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, tick_at(10000u));
    one(NAME("\1b"), 5u, 10000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, tick_at(15000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tick_at(15001u));
    TEST_ASSERT_TRUE(io()->changed);
    TEST_ASSERT_EQUAL_UINT8(2u, io()->names);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, tick_at(15001u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tick_at(20001u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, tick_at(0xFFFFFFFFu));
    holds(0u, NAME("\1a"));
}

// Each option has one fault, and the list stays as it was. The last one has none.
void test_an_option_with_a_fault_changes_nothing(void)
{
    static embed_u8 large[300];
    one(NAME("\1a"), 1000u, 0u);
    enum
    {
        TYPE,
        SHORT,
        CUT,
        NO_NAME,
        POINTER,
        LONG_NAME,
        SECOND,
        NONE
    };
    for (unsigned fault = TYPE; fault <= NONE; fault++)
    {
        begin(1000u);
        if (fault == LONG_NAME)
        {
            // Four labels of 63 octets and the root are 257 octets.
            EMBED_CALL(memor.set, MemoriaCfg, .dst = large, .val = 'x', .bytes = 256u);
            large[0] = 63u;
            large[64] = 63u;
            large[128] = 63u;
            large[192] = 63u;
            large[256] = 0u;
            add(large, 257u);
        }
        else if (fault == POINTER)
        {
            add(NAME("\1b\xC0\x08"));
        }
        else if (fault != NO_NAME && fault != SHORT)
        {
            add(NAME("\1b"));
        }
        if (fault == SECOND)
        {
            add(NAME("\2c"));
            g_opt[g_len - 3u] = 60u;
        }
        g_opt[0] = (embed_u8)(g_opt[0] + ((fault == TYPE) ? 1u : 0u));
        if (fault == NO_NAME)
        {
            g_len += 8u;
        }
        g_len = (g_len + 7u) & ~7u;
        g_opt[1] = (embed_u8)(g_len >> 3);
        io()->option_args =
            (DnsslOptionArgs){.option = g_opt, .len = (embed_u16)((embed_u16)g_len - ((fault == CUT) ? 1u : 0u))};
        Dnssl.option_in(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        TEST_ASSERT_EQUAL(fault != NONE, io()->ignored);
        TEST_ASSERT_EQUAL(fault == NONE, io()->changed);
        TEST_ASSERT_EQUAL_UINT8((fault == NONE) ? 2u : 1u, io()->names);
    }
    // Two names that differ behind a zero octet are two names.
    Dnssl.clear(work);
    one(NAME("\3b\0c"), 1000u, 0u);
    one(NAME("\3b\0d"), 1000u, 0u);
    holds(0u, NAME("\3b\0d"));
    holds(1u, NAME("\3b\0c"));
    // A name of 255 octets is whole.
    large[192] = 61u;
    large[254] = 0u;
    one(large, 255u, 1000u, 0u);
    holds(0u, large, 255u);
}

void test_a_call_with_a_missing_part_is_refused(void)
{
    void (*const each[])(embed_u8 *) = {Dnssl.option_in, Dnssl.get, Dnssl.tick, Dnssl.wait};
    Dnssl.clear(EMBED_NULL);
    begin(1u);
    add(NAME("\1a"));
    for (unsigned i = 0u; i < 4u; i++)
    {
        each[i](EMBED_NULL);
        EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = IDEMIP_DNSSL_BORROW);
        io()->option_args = (DnsslOptionArgs){.option = g_opt, .len = 16u};
        io()->status = IDEMIP_OK;
        each[i](work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    }
    Dnssl.clear(work);
    io()->option_args = (DnsslOptionArgs){.option = EMBED_NULL, .len = 16u};
    Dnssl.option_in(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    io()->option_args = (DnsslOptionArgs){.option = g_opt, .len = 1u};
    Dnssl.option_in(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
}
