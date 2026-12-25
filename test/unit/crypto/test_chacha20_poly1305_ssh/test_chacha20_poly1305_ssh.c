// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
static uint64_t g_words[(IDEMIP_CHACHA20_POLY1305_SSH_WORK_BYTES + 7u) / 8u];
#define WORK ((uint8_t *)(void *)g_words)

static void fill(uint8_t *out, size_t len, uint32_t step, uint32_t start)
{
    for (size_t at = 0u; at < len; at++)
    {
        out[at] = (uint8_t)((at * step) + start);
    }
}

static const uint8_t SWEEP[32] = {
    0xdd, 0x3a, 0xc1, 0x49, 0x97, 0x7a, 0xf1, 0x3f, 0x1d, 0xd0, 0xef, 0x44, 0x54, 0xd2, 0xfc, 0x45,
    0xcf, 0x6c, 0xd1, 0x61, 0xdf, 0xee, 0x91, 0x1a, 0x71, 0xdb, 0x9f, 0x0d, 0x2d, 0x33, 0xd6, 0xd7,
};

// Packets with 0 to 150 octets behind the length field. Each one opens again, in place and to another address.
// RFC 8439 sec 4: "The Poly1305 key MUST be unpredictable to an attacker." The key of the tag is the block 0 of the key
// stream.
void test_each_length_gives_the_values_of_openssl(void)
{
    static uint64_t hash_words[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
    uint8_t *const hash = (uint8_t *)(void *)hash_words;
    uint8_t key[64];
    fill(key, sizeof key, 7u, 1u);
    sha256.begin(hash);
    for (uint32_t len = 0u; len <= 150u; len++)
    {
        const uint32_t sequence = 0xFFFFFFFFu - (len * 0x1000001u);
        uint8_t plain[154] = {0u, 0u, 0u, (uint8_t)len};
        uint8_t sealed[171];
        uint8_t out[154];
        fill(plain + 4, len, 31u, len);
        sealed[len + 20u] = 0xEEu;
        chacha20_poly1305_ssh.seal(WORK, key, sequence, plain, sealed, len + 4u);
        TEST_ASSERT_EQUAL_HEX8(0xEEu, sealed[len + 20u]);
        sha256.take(hash, sealed, len + 20u);
        TEST_ASSERT_EQUAL_UINT32(len, chacha20_poly1305_ssh.length(WORK, key, sequence, sealed));
        TEST_ASSERT_TRUE(chacha20_poly1305_ssh.open(WORK, key, sequence, sealed, out, len + 4u));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(plain, out, len + 4u);
        TEST_ASSERT_TRUE(chacha20_poly1305_ssh.open(WORK, key, sequence, sealed, sealed, len + 4u));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(plain, sealed, len + 4u);
    }
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SWEEP, sha256.finish(hash), sizeof SWEEP);
}

// Each bit of a packet, its sequence number and each half of the key. The output stays as it was. RFC 8439 sec 4: "any
// protocol using this algorithm MUST include the complete tag", and "Tag truncation MUST NOT be done."
// RFC 8439 sec 4: "implementation MUST use a constant-time comparison function".
void test_a_packet_that_is_not_right_does_not_open(void)
{
    uint8_t key[64];
    uint8_t packet[40] = {0u, 0u, 0u, 20u};
    uint8_t out[24];
    fill(key, sizeof key, 7u, 1u);
    chacha20_poly1305_ssh.seal(WORK, key, 5u, packet, packet, 24u);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0x5A, .bytes = sizeof out);
    for (size_t bit = 0u; bit < 8u * sizeof packet; bit++)
    {
        packet[bit / 8u] ^= (uint8_t)(1u << (bit % 8u));
        TEST_ASSERT_FALSE(chacha20_poly1305_ssh.open(WORK, key, 5u, packet, out, 24u));
        packet[bit / 8u] ^= (uint8_t)(1u << (bit % 8u));
    }
    TEST_ASSERT_FALSE(chacha20_poly1305_ssh.open(WORK, key, 6u, packet, out, 24u));
    TEST_ASSERT_FALSE(chacha20_poly1305_ssh.open(WORK, key, 5u, packet, out, 23u));
    key[0] ^= 1u;
    TEST_ASSERT_FALSE(chacha20_poly1305_ssh.open(WORK, key, 5u, packet, out, 24u));
    key[0] ^= 1u;
    TEST_ASSERT_EACH_EQUAL_HEX8(0x5Au, out, sizeof out);
    TEST_ASSERT_TRUE(chacha20_poly1305_ssh.open(WORK, key, 5u, packet, out, 24u));
    TEST_ASSERT_EQUAL_HEX8(20u, out[3]);
    // The length field has the second half of the key alone.
    key[32] ^= 1u;
    TEST_ASSERT_TRUE(chacha20_poly1305_ssh.length(WORK, key, 5u, packet) != 20u);
    chacha20_poly1305_ssh.wipe(WORK);
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, WORK, IDEMIP_CHACHA20_POLY1305_SSH_WORK_BYTES);
}
