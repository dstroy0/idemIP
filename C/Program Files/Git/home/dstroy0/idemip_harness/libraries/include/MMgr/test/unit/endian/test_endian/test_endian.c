#include "endian/endian.c"

#include "unity.h"

static uint8_t b[16];

void setUp(void)
{
    for (unsigned i = 0; i < sizeof b; i++)
    {
        b[i] = 0x5Au;
    }
}

void tearDown(void)
{
}

void test_endian_header_is_self_contained(void)
{
    TEST_PASS_MESSAGE("endian.h compiled with no header before it");
}

void test_little_endian_puts_the_low_byte_first(void)
{
    TEST_ASSERT_EQUAL_size_t(2u, EMBED_CALL(parva_extremitas.wr, EndianCfg, b, 0, 0x1122u, MMGR_ENDIAN_16));
    TEST_ASSERT_EQUAL_HEX8(0x22u, b[0]);
    TEST_ASSERT_EQUAL_HEX8(0x11u, b[1]);

    TEST_ASSERT_EQUAL_size_t(4u, EMBED_CALL(parva_extremitas.wr, EndianCfg, b, 0, 0x11223344u, MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_HEX8(0x44u, b[0]);
    TEST_ASSERT_EQUAL_HEX8(0x11u, b[3]);

    TEST_ASSERT_EQUAL_size_t(8u,
                             EMBED_CALL(parva_extremitas.wr, EndianCfg, b, 0, 0x1122334455667788ull, MMGR_ENDIAN_64));
    TEST_ASSERT_EQUAL_HEX8(0x88u, b[0]);
    TEST_ASSERT_EQUAL_HEX8(0x11u, b[7]);
}

void test_big_endian_puts_the_high_byte_first(void)
{
    TEST_ASSERT_EQUAL_size_t(2u, EMBED_CALL(magna_extremitas.wr, EndianCfg, b, 0, 0x1122u, MMGR_ENDIAN_16));
    TEST_ASSERT_EQUAL_HEX8(0x11u, b[0]);
    TEST_ASSERT_EQUAL_HEX8(0x22u, b[1]);

    TEST_ASSERT_EQUAL_size_t(4u, EMBED_CALL(magna_extremitas.wr, EndianCfg, b, 0, 0x11223344u, MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_HEX8(0x11u, b[0]);
    TEST_ASSERT_EQUAL_HEX8(0x44u, b[3]);

    TEST_ASSERT_EQUAL_size_t(8u,
                             EMBED_CALL(magna_extremitas.wr, EndianCfg, b, 0, 0x1122334455667788ull, MMGR_ENDIAN_64));
    TEST_ASSERT_EQUAL_HEX8(0x11u, b[0]);
    TEST_ASSERT_EQUAL_HEX8(0x88u, b[7]);
}

void test_every_width_round_trips_little_endian(void)
{
    static const uint64_t vals[] = {0ull,
                                    1ull,
                                    0x7Full,
                                    0x80ull,
                                    0xFFull,
                                    0x1234ull,
                                    0xFFFFull,
                                    0x12345678ull,
                                    0xFFFFFFFFull,
                                    0x123456789ABCDEF0ull,
                                    0xFFFFFFFFFFFFFFFFull};

    for (unsigned i = 0; i < sizeof vals / sizeof vals[0]; i++)
    {
        EMBED_CALL(parva_extremitas.wr, EndianCfg, b, 0, (uint16_t)vals[i], MMGR_ENDIAN_16);
        TEST_ASSERT_EQUAL_HEX16((uint16_t)vals[i],
                                (uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, 0, b, 0, MMGR_ENDIAN_16));

        EMBED_CALL(parva_extremitas.wr, EndianCfg, b, 0, (uint32_t)vals[i], MMGR_ENDIAN_32);
        TEST_ASSERT_EQUAL_HEX32((uint32_t)vals[i],
                                (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, 0, b, 0, MMGR_ENDIAN_32));

        EMBED_CALL(parva_extremitas.wr, EndianCfg, b, 0, vals[i], MMGR_ENDIAN_64);
        TEST_ASSERT_EQUAL_HEX64(vals[i], EMBED_CALL(parva_extremitas.rd, EndianCfg, 0, b, 0, MMGR_ENDIAN_64));
    }
}

void test_every_width_round_trips_big_endian(void)
{
    static const uint64_t vals[] = {0ull,
                                    1ull,
                                    0x7Full,
                                    0x80ull,
                                    0xFFull,
                                    0x1234ull,
                                    0xFFFFull,
                                    0x12345678ull,
                                    0xFFFFFFFFull,
                                    0x123456789ABCDEF0ull,
                                    0xFFFFFFFFFFFFFFFFull};

    for (unsigned i = 0; i < sizeof vals / sizeof vals[0]; i++)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, b, 0, (uint16_t)vals[i], MMGR_ENDIAN_16);
        TEST_ASSERT_EQUAL_HEX16((uint16_t)vals[i],
                                (uint16_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, 0, b, 0, MMGR_ENDIAN_16));

        EMBED_CALL(magna_extremitas.wr, EndianCfg, b, 0, (uint32_t)vals[i], MMGR_ENDIAN_32);
        TEST_ASSERT_EQUAL_HEX32((uint32_t)vals[i],
                                (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, 0, b, 0, MMGR_ENDIAN_32));

        EMBED_CALL(magna_extremitas.wr, EndianCfg, b, 0, vals[i], MMGR_ENDIAN_64);
        TEST_ASSERT_EQUAL_HEX64(vals[i], EMBED_CALL(magna_extremitas.rd, EndianCfg, 0, b, 0, MMGR_ENDIAN_64));
    }
}

void test_the_two_orders_are_byte_reverses_of_each_other(void)
{
    uint8_t lo_first[8];
    uint8_t hi_first[8];

    EMBED_CALL(parva_extremitas.wr, EndianCfg, lo_first, 0, 0x0102030405060708ull, MMGR_ENDIAN_64);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, hi_first, 0, 0x0102030405060708ull, MMGR_ENDIAN_64);
    for (unsigned i = 0; i < 8u; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(lo_first[i], hi_first[7u - i], "one order is the other reversed");
    }
}

void test_a_read_of_the_other_order_is_the_byte_swap(void)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, b, 0, 0x1234u, MMGR_ENDIAN_16);
    TEST_ASSERT_EQUAL_HEX16(0x3412u, (uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, 0, b, 0, MMGR_ENDIAN_16));

    EMBED_CALL(magna_extremitas.wr, EndianCfg, b, 0, 0x12345678u, MMGR_ENDIAN_32);
    TEST_ASSERT_EQUAL_HEX32(0x78563412u, (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, 0, b, 0, MMGR_ENDIAN_32));

    EMBED_CALL(magna_extremitas.wr, EndianCfg, b, 0, 0x123456789ABCDEF0ull, MMGR_ENDIAN_64);
    TEST_ASSERT_EQUAL_HEX64(0xF0DEBC9A78563412ull, EMBED_CALL(parva_extremitas.rd, EndianCfg, 0, b, 0, MMGR_ENDIAN_64));
}

void test_writes_touch_exactly_their_width(void)
{
    EMBED_CALL(parva_extremitas.wr, EndianCfg, b, 0, 0xFFFFu, MMGR_ENDIAN_16);
    TEST_ASSERT_EQUAL_HEX8_MESSAGE(0x5Au, b[2], "a 16-bit write must not touch the third byte");

    for (unsigned i = 0; i < sizeof b; i++)
    {
        b[i] = 0x5Au;
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, b, 0, 0xFFFFFFFFu, MMGR_ENDIAN_32);
    TEST_ASSERT_EQUAL_HEX8_MESSAGE(0x5Au, b[4], "a 32-bit write must not touch the fifth byte");

    for (unsigned i = 0; i < sizeof b; i++)
    {
        b[i] = 0x5Au;
    }
    EMBED_CALL(parva_extremitas.wr, EndianCfg, b, 0, 0xFFFFFFFFFFFFFFFFull, MMGR_ENDIAN_64);
    TEST_ASSERT_EQUAL_HEX8_MESSAGE(0x5Au, b[8], "a 64-bit write must not touch the ninth byte");
}

void test_each_width_from_one_to_eight_places_and_reads_its_bytes(void)
{
    // Byte p of the value is 0x08 - p, and so each byte names the place it came from
    const uint64_t value = 0x0102030405060708ull;

    for (unsigned width = 1u; width <= 8u; width++)
    {
        const uint64_t low = (width == 8u) ? value : (value & ((1ull << (8u * width)) - 1ull));

        setUp();
        TEST_ASSERT_EQUAL_size_t(width, EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = b, .val = value,
                                                   .width = (mmgr_endian_width)width));
        for (unsigned at = 0u; at < width; at++)
        {
            TEST_ASSERT_EQUAL_HEX8_MESSAGE(0x08u - at, b[at], "little endian puts the low byte first");
        }
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0x5Au, b[width], "a little endian write stays inside its width");
        TEST_ASSERT_EQUAL_HEX64(
            low, EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = b, .width = (mmgr_endian_width)width));

        setUp();
        TEST_ASSERT_EQUAL_size_t(width, EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = b, .val = value,
                                                   .width = (mmgr_endian_width)width));
        for (unsigned at = 0u; at < width; at++)
        {
            TEST_ASSERT_EQUAL_HEX8_MESSAGE(0x08u - (width - 1u - at), b[at], "big endian puts the high byte first");
        }
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0x5Au, b[width], "a big endian write stays inside its width");
        TEST_ASSERT_EQUAL_HEX64(
            low, EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = b, .width = (mmgr_endian_width)width));
    }
}

void test_one_byte_piece_moves_as_it_is(void)
{
    for (unsigned high_first = 0u; high_first <= 1u; high_first++)
    {
        setUp();
        EMBED_CALL(endian_store, EndianCtx, .dst = b, .val = 0x1122u, .width = MMGR_ENDIAN_8, .high_first = high_first);
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0x22u, b[0], "a byte is stored as it is");
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0x5Au, b[1], "a byte is stored as it is");
        TEST_ASSERT_EQUAL_HEX64_MESSAGE(
            0x22ull, EMBED_CALL(endian_load, EndianCtx, .src = b, .width = MMGR_ENDIAN_8, .high_first = high_first),
            "a byte is loaded as it is");
    }
}

void test_reads_are_unaffected_by_the_bytes_after_them(void)
{
    EMBED_CALL(parva_extremitas.wr, EndianCfg, b, 0, 0x1122u, MMGR_ENDIAN_16);
    b[2] = 0xFFu;
    b[3] = 0xFFu;
    TEST_ASSERT_EQUAL_HEX16(0x1122u, (uint16_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, 0, b, 0, MMGR_ENDIAN_16));
}
