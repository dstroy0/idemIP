// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The packet cipher chacha20-poly1305@openssh.com. The values are those of the same construction from the ChaCha20 and
// the Poly1305 of OpenSSL.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/crypto/aead/chacha20_poly1305_ssh.h"
#include "src/sha256.h"

#include "support/hex.h"

#include <unity.h>

void setUp(void)
{
    // Nothing to arrange: every case builds the state it needs.
}
void tearDown(void)
{
    // Nothing to release: this suite holds no allocation, only file-scope storage.
}

// The working set, on eight octets so its words are aligned.
static embed_u64 g_words[(IDEMIP_CHACHA20_POLY1305_SSH_WORK_BYTES + 7u) / 8u];
#define WORK ((embed_u8 *)(void *)g_words)

static void fill(embed_u8 *out, embed_word len, embed_u32 step, embed_u32 start)
{
    for (embed_word at = 0u; at < len; at++)
    {
        out[at] = (embed_u8)((at * step) + start);
    }
}

static const embed_u8 SWEEP[32] = {
    0xdd, 0x3a, 0xc1, 0x49, 0x97, 0x7a, 0xf1, 0x3f, 0x1d, 0xd0, 0xef, 0x44, 0x54, 0xd2, 0xfc, 0x45,
    0xcf, 0x6c, 0xd1, 0x61, 0xdf, 0xee, 0x91, 0x1a, 0x71, 0xdb, 0x9f, 0x0d, 0x2d, 0x33, 0xd6, 0xd7,
};

// Packets with 0 to 150 octets behind the length field. Each one opens again, in place and to another address.
// RFC 8439 sec 4: "The Poly1305 key MUST be unpredictable to an attacker." The key of the tag is the block 0 of the key
// stream.
void test_each_length_gives_the_values_of_openssl(void)
{
    static embed_u64 hash_words[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
    embed_u8 *const hash = (embed_u8 *)(void *)hash_words;
    embed_u8 key[64];
    fill(key, EMBED_SIZEOF(key), 7u, 1u);
    sha256.begin(hash);
    for (embed_u32 len = 0u; len <= 150u; len++)
    {
        const embed_u32 sequence = 0xFFFFFFFFu - (len * 0x1000001u);
        embed_u8 plain[154] = {0u, 0u, 0u, (embed_u8)len};
        embed_u8 sealed[171];
        embed_u8 out[154];
        fill(plain + 4, (embed_word)len, 31u, len);
        sealed[len + 20u] = 0xEEu;
        chacha20_poly1305_ssh.seal(WORK, key, sequence, plain, sealed, (embed_word)(len + 4u));
        TEST_ASSERT_EQUAL_HEX8(0xEEu, sealed[len + 20u]);
        sha256.take(hash, sealed, (embed_word)(len + 20u));
        TEST_ASSERT_EQUAL_UINT32(len, chacha20_poly1305_ssh.length(WORK, key, sequence, sealed));
        TEST_ASSERT_TRUE(chacha20_poly1305_ssh.open(WORK, key, sequence, sealed, out, (embed_word)(len + 4u)));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(plain, out, len + 4u);
        TEST_ASSERT_TRUE(chacha20_poly1305_ssh.open(WORK, key, sequence, sealed, sealed, (embed_word)(len + 4u)));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(plain, sealed, len + 4u);
    }
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SWEEP, sha256.finish(hash), EMBED_SIZEOF(SWEEP));
}

// Each bit of a packet, its sequence number and each half of the key. The output stays as it was. RFC 8439 sec 4: "any
// protocol using this algorithm MUST include the complete tag", and "Tag truncation MUST NOT be done."
// RFC 8439 sec 4: "implementation MUST use a constant-time comparison function".
void test_a_packet_that_is_not_right_does_not_open(void)
{
    embed_u8 key[64];
    embed_u8 packet[40] = {0u, 0u, 0u, 20u};
    embed_u8 out[24];
    fill(key, EMBED_SIZEOF(key), 7u, 1u);
    chacha20_poly1305_ssh.seal(WORK, key, 5u, packet, packet, 24u);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0x5A, .bytes = EMBED_SIZEOF(out));
    for (embed_word bit = 0u; bit < 8u * EMBED_SIZEOF(packet); bit++)
    {
        packet[bit / 8u] ^= (embed_u8)(1u << (bit % 8u));
        TEST_ASSERT_FALSE(chacha20_poly1305_ssh.open(WORK, key, 5u, packet, out, 24u));
        packet[bit / 8u] ^= (embed_u8)(1u << (bit % 8u));
    }
    TEST_ASSERT_FALSE(chacha20_poly1305_ssh.open(WORK, key, 6u, packet, out, 24u));
    TEST_ASSERT_FALSE(chacha20_poly1305_ssh.open(WORK, key, 5u, packet, out, 23u));
    key[0] ^= 1u;
    TEST_ASSERT_FALSE(chacha20_poly1305_ssh.open(WORK, key, 5u, packet, out, 24u));
    key[0] ^= 1u;
    TEST_ASSERT_EACH_EQUAL_HEX8(0x5Au, out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(chacha20_poly1305_ssh.open(WORK, key, 5u, packet, out, 24u));
    TEST_ASSERT_EQUAL_HEX8(20u, out[3]);
    // The length field has the second half of the key alone.
    key[32] ^= 1u;
    TEST_ASSERT_TRUE(chacha20_poly1305_ssh.length(WORK, key, 5u, packet) != 20u);
}

// Open the @p len octets at @p packet in parts of @p step octets, in place. The tag is behind them. The return is what
// check gave.
static embed_bool open_in_parts(const embed_u8 *key, embed_u32 sequence, embed_u8 *packet, embed_word len,
                                embed_word step)
{
    chacha20_poly1305_ssh.begin(WORK, key, sequence, packet);
    for (embed_word at = 4u; at < len; at += step)
    {
        TEST_ASSERT_TRUE(
            chacha20_poly1305_ssh.take(WORK, packet + at, (embed_word)((len - at < step) ? len - at : step)));
    }
    const embed_bool right = chacha20_poly1305_ssh.check(WORK, packet + len);
    for (embed_word at = 4u; at < len; at += step)
    {
        const embed_word rest = len - at;
        const embed_word part = (rest < step) ? rest : step;
        TEST_ASSERT_EQUAL(right, chacha20_poly1305_ssh.part(WORK, packet + at, packet + at, part));
    }
    return right;
}

// Each length of a packet and each size of a part gives the text of the packet that is sealed in one call.
void test_a_packet_in_parts_opens(void)
{
    static const embed_word steps[] = {64u, 128u, 192u};
    embed_u8 key[64];
    fill(key, EMBED_SIZEOF(key), 7u, 1u);
    for (embed_u32 len = 0u; len <= 260u; len++)
    {
        for (embed_word row = 0u; row < EMBED_SIZEOF(steps) / EMBED_SIZEOF(steps[0]); row++)
        {
            embed_u8 plain[264] = {0u, 0u, (embed_u8)(len >> 8), (embed_u8)len};
            embed_u8 packet[280];
            fill(plain + 4, (embed_word)len, 31u, len);
            chacha20_poly1305_ssh.seal(WORK, key, len, plain, packet, (embed_word)(len + 4u));
            TEST_ASSERT_EQUAL_UINT32(len, chacha20_poly1305_ssh.length(WORK, key, len, packet));
            TEST_ASSERT_TRUE(open_in_parts(key, len, packet, (embed_word)(len + 4u), steps[row]));
            if (len != 0u)
            {
                TEST_ASSERT_EQUAL_HEX8_ARRAY(plain + 4, packet + 4, len);
            }
        }
    }
}

// Each bit of a packet gives a refusal, its length field and its tag among them, and no octet of the text comes out.
// RFC 8439 sec 4: "any protocol using this algorithm MUST include the complete tag".
void test_a_packet_in_parts_that_is_not_right(void)
{
    embed_u8 key[64];
    embed_u8 sealed[100] = {0u, 0u, 0u, 80u};
    embed_u8 packet[100];
    fill(key, EMBED_SIZEOF(key), 7u, 1u);
    chacha20_poly1305_ssh.seal(WORK, key, 5u, sealed, sealed, 84u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = packet, .src = sealed, .bytes = EMBED_SIZEOF(packet));
    for (embed_word bit = 0u; bit < 8u * EMBED_SIZEOF(packet); bit++)
    {
        packet[bit / 8u] ^= (embed_u8)(1u << (bit % 8u));
        TEST_ASSERT_FALSE(open_in_parts(key, 5u, packet, 84u, 64u));
        packet[bit / 8u] ^= (embed_u8)(1u << (bit % 8u));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(sealed, packet, EMBED_SIZEOF(packet));
    }
    TEST_ASSERT_FALSE(open_in_parts(key, 6u, packet, 84u, 64u));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(sealed, packet, EMBED_SIZEOF(packet));
    TEST_ASSERT_TRUE(open_in_parts(key, 5u, packet, 84u, 64u));
}

// The text comes behind a right tag only. Thus each call out of its order is a refusal, and the packet is over behind
// it.
void test_the_order_of_a_packet_in_parts(void)
{
    embed_u8 key[64];
    embed_u8 packet[100] = {0u, 0u, 0u, 80u};
    embed_u8 out[128];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0x5A, .bytes = EMBED_SIZEOF(out));
    fill(key, EMBED_SIZEOF(key), 7u, 1u);
    chacha20_poly1305_ssh.seal(WORK, key, 5u, packet, packet, 84u);

    // no packet
    TEST_ASSERT_FALSE(chacha20_poly1305_ssh.take(WORK, packet + 4, 80u));
    TEST_ASSERT_FALSE(chacha20_poly1305_ssh.check(WORK, packet + 84));
    TEST_ASSERT_FALSE(chacha20_poly1305_ssh.part(WORK, packet + 4, out, 64u));

    // part before check
    chacha20_poly1305_ssh.begin(WORK, key, 5u, packet);
    TEST_ASSERT_TRUE(chacha20_poly1305_ssh.take(WORK, packet + 4, 80u));
    TEST_ASSERT_FALSE(chacha20_poly1305_ssh.part(WORK, packet + 4, out, 64u));
    TEST_ASSERT_FALSE(chacha20_poly1305_ssh.check(WORK, packet + 84));

    // more octets in part than in take
    chacha20_poly1305_ssh.begin(WORK, key, 5u, packet);
    TEST_ASSERT_TRUE(chacha20_poly1305_ssh.take(WORK, packet + 4, 80u));
    TEST_ASSERT_TRUE(chacha20_poly1305_ssh.check(WORK, packet + 84));
    TEST_ASSERT_FALSE(chacha20_poly1305_ssh.part(WORK, packet + 4, out, 81u));
    TEST_ASSERT_FALSE(chacha20_poly1305_ssh.part(WORK, packet + 4, out, 80u));

    // take after check
    chacha20_poly1305_ssh.begin(WORK, key, 5u, packet);
    TEST_ASSERT_TRUE(chacha20_poly1305_ssh.take(WORK, packet + 4, 80u));
    TEST_ASSERT_TRUE(chacha20_poly1305_ssh.check(WORK, packet + 84));
    TEST_ASSERT_FALSE(chacha20_poly1305_ssh.take(WORK, packet + 4, 0u));
    TEST_ASSERT_FALSE(chacha20_poly1305_ssh.part(WORK, packet + 4, out, 80u));

    // check after check
    chacha20_poly1305_ssh.begin(WORK, key, 5u, packet);
    TEST_ASSERT_TRUE(chacha20_poly1305_ssh.take(WORK, packet + 4, 80u));
    TEST_ASSERT_TRUE(chacha20_poly1305_ssh.check(WORK, packet + 84));
    TEST_ASSERT_FALSE(chacha20_poly1305_ssh.check(WORK, packet + 84));
    TEST_ASSERT_FALSE(chacha20_poly1305_ssh.part(WORK, packet + 4, out, 80u));

    // a length field between check and part
    chacha20_poly1305_ssh.begin(WORK, key, 5u, packet);
    TEST_ASSERT_TRUE(chacha20_poly1305_ssh.take(WORK, packet + 4, 80u));
    TEST_ASSERT_TRUE(chacha20_poly1305_ssh.check(WORK, packet + 84));
    TEST_ASSERT_EQUAL_UINT32(80u, chacha20_poly1305_ssh.length(WORK, key, 5u, packet));
    TEST_ASSERT_FALSE(chacha20_poly1305_ssh.part(WORK, packet + 4, out, 80u));
    TEST_ASSERT_EACH_EQUAL_HEX8(0x5Au, out, EMBED_SIZEOF(out));
}

// A part behind a shorter one has no place in the packet, and neither has a text that a length field of 32 bits does
// not count. No tag is right behind a refusal.
void test_a_part_that_has_no_place(void)
{
    embed_u8 key[64];
    embed_u8 packet[90] = {0u, 0u, 0u, 63u};
    embed_u8 out[64];
    fill(key, EMBED_SIZEOF(key), 7u, 1u);
    chacha20_poly1305_ssh.seal(WORK, key, 5u, packet, packet, 67u);
    chacha20_poly1305_ssh.begin(WORK, key, 5u, packet);
    TEST_ASSERT_TRUE(chacha20_poly1305_ssh.take(WORK, packet + 4, 20u));
    TEST_ASSERT_TRUE(chacha20_poly1305_ssh.take(WORK, packet + 24, 43u));
    TEST_ASSERT_TRUE(chacha20_poly1305_ssh.check(WORK, packet + 67));
    TEST_ASSERT_TRUE(chacha20_poly1305_ssh.part(WORK, packet + 4, out, 62u));
    TEST_ASSERT_FALSE(chacha20_poly1305_ssh.part(WORK, packet + 66, out, 1u));
#if EMBED_WORD_BITS > 16
    // A word of 16 bits has no length that a packet cannot have.
    chacha20_poly1305_ssh.begin(WORK, key, 5u, packet);
    TEST_ASSERT_FALSE(chacha20_poly1305_ssh.take(WORK, packet + 4, MMGR_WORD_MAX));
    TEST_ASSERT_FALSE(chacha20_poly1305_ssh.check(WORK, packet + 67));
#endif
}
