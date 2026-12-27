// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The counter mode of SP 800-38A sec 6.5. The values are those of its sec F.5.1 and sec F.5.5. OpenSSL gave the key
// stream where a counter goes from ones to zeros.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/crypto/cipher/aes_ctr.h"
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
static embed_u64 g_words[(IDEMIP_AES_CTR_WORK_BYTES + 7u) / 8u];
#define WORK ((embed_u8 *)(void *)g_words)

static const char PLAIN[] = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
                            "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";
static const char FIRST[] = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";

static void expect(const char *key_text, const char *cipher_text)
{
    embed_u8 key[32];
    embed_u8 in[64];
    embed_u8 want[64];
    embed_u8 counter[16];
    embed_u8 after[16];
    embed_u8 out[65];
    const embed_word key_len = from_hex(key, key_text);
    from_hex(in, PLAIN);
    from_hex(want, cipher_text);
    from_hex(after, "f0f1f2f3f4f5f6f7f8f9fafbfcfdff03");
    TEST_ASSERT_TRUE(aes_ctr.key(WORK, key, key_len));
    for (embed_word len = 0u; len <= EMBED_SIZEOF(in); len++)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0xEE, .bytes = EMBED_SIZEOF(out));
        from_hex(counter, FIRST);
        TEST_ASSERT_TRUE(aes_ctr.crypt(WORK, counter, 16u, in, out, len));
        for (embed_word at = 0u; at < len; at++)
        {
            TEST_ASSERT_EQUAL_HEX8(want[at], out[at]);
        }
        TEST_ASSERT_EQUAL_HEX8(0xEEu, out[len]);
    }
    // The counter is behind the last block, and the decryption is the same call.
    TEST_ASSERT_EQUAL_HEX8_ARRAY(after, counter, EMBED_SIZEOF(counter));
    from_hex(counter, FIRST);
    TEST_ASSERT_TRUE(aes_ctr.crypt(WORK, counter, 16u, out, out, 16u));
    TEST_ASSERT_TRUE(aes_ctr.crypt(WORK, counter, 16u, out + 16, out + 16, 48u));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(in, out, EMBED_SIZEOF(in));
}

// SP 800-38A sec B.2: "Procedures should be established to ensure the maintenance of the state of the final counter
// block of the latest encrypted message". The call leaves the next block at the counter.
// SP 800-38A sec 6.5, with the vectors of SP 800-38A sec F.5.1, SP 800-38A sec F.5.2, SP 800-38A sec F.5.5 and
// SP 800-38A sec F.5.6.
void test_the_vectors_of_sp_800_38a(void)
{
    expect("2b7e151628aed2a6abf7158809cf4f3c", "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff"
                                               "5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee");
    expect("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
           "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5"
           "2b0930daa23de94ce87017ba2d84988ddfc9c58db67aada613c2dd08457941a6");
}

// SP 800-38A sec B.1 and SP 800-38D sec 6.2. The counter turns to zero in its own octets, and the octets in front of it
// stay.
void test_a_counter_turns_in_its_own_octets(void)
{
    static const embed_u32 widths[4] = {2u, 4u, 8u, 16u};
    static const char *const streams[4] = {"a05a54a0e5674b697c63af594c595852cbe674249c88485e64016b7f097107fc",
                                           "cc863b3f68a7b7516ab01f63586803805a2c94cd05826e9db16430495a9f5a27",
                                           "d804394c6e2ad3ebdaa799958c0b4846f02b0f19d530e5f7b992e6262487425b",
                                           "8af2860142f786f409307c1a3f7eaaac7df76b0c1ab899b33e42f047b91b546f"};
    embed_u8 key[16];
    from_hex(key, "2b7e151628aed2a6abf7158809cf4f3c");
    TEST_ASSERT_TRUE(aes_ctr.key(WORK, key, EMBED_SIZEOF(key)));
    for (embed_word row = 0u; row < 4u; row++)
    {
        embed_u8 counter[16];
        embed_u8 want[32];
        embed_u8 out[32] = {0u};
        EMBED_CALL(memor.set, MemoriaCfg, .dst = counter, .val = 0xAB, .bytes = EMBED_SIZEOF(counter));
        EMBED_CALL(memor.set, MemoriaCfg, .dst = counter + 16u - widths[row], .val = 0xFF,
                   .bytes = (embed_word)widths[row]);
        from_hex(want, streams[row]);
        TEST_ASSERT_TRUE(aes_ctr.crypt(WORK, counter, widths[row], out, out, EMBED_SIZEOF(out)));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(want, out, EMBED_SIZEOF(out));
        TEST_ASSERT_EQUAL_HEX8(1u, counter[15]);
        TEST_ASSERT_EACH_EQUAL_HEX8(0u, counter + 16u - widths[row], widths[row] - 1u);
        if (widths[row] < 16u)
        {
            TEST_ASSERT_EACH_EQUAL_HEX8(0xABu, counter, 16u - widths[row]);
        }
    }
}

// SP 800-38A sec 6.5: "The sequence of counters must have the property that each block in the sequence is different
// from every other block." SP 800-38A sec B.2: "The number of blocks, n, in any message must satisfy n < 2m."
// A counter of one octet has 255 blocks at most.
void test_a_text_with_too_many_blocks_is_a_refusal(void)
{
    static embed_u8 text[4096];
    static const embed_u8 key[16] = {0u};
    embed_u8 counter[16] = {0u};
    TEST_ASSERT_TRUE(aes_ctr.key(WORK, key, EMBED_SIZEOF(key)));
    TEST_ASSERT_FALSE(aes_ctr.crypt(WORK, counter, 1u, text, text, 4081u));
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, text, EMBED_SIZEOF(text));
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, counter, EMBED_SIZEOF(counter));
    TEST_ASSERT_TRUE(aes_ctr.crypt(WORK, counter, 1u, text, text, 4080u));
    TEST_ASSERT_EQUAL_HEX8(255u, counter[15]);
    TEST_ASSERT_FALSE(aes_ctr.crypt(WORK, counter, 0u, text, text, 1u));
    TEST_ASSERT_TRUE(aes_ctr.crypt(WORK, counter, 0u, text, text, 0u));
}

// The one block of the encrypt entry is the cipher (FIPS 197 appendix B). A key of another length is a refusal.
void test_the_block_and_the_refusal(void)
{
    embed_u8 key[17] = {0u};
    embed_u8 block[16];
    embed_u8 want[16];
    from_hex(key, "2b7e151628aed2a6abf7158809cf4f3c");
    from_hex(block, "3243f6a8885a308d313198a2e0370734");
    from_hex(want, "3925841d02dc09fbdc118597196a0b32");
    TEST_ASSERT_TRUE(aes_ctr.key(WORK, key, 16u));
    aes_ctr.encrypt(WORK, block, block);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, block, EMBED_SIZEOF(want));
    TEST_ASSERT_FALSE(aes_ctr.key(WORK, key, 17u));
}
