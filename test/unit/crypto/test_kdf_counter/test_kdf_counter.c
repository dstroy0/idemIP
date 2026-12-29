// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The counter mode of SP 800-108 sec 4.1 over HMAC-SHA-256. The vectors are the counts 0, 1 and 30 of the CAVP file
// KDFCTR_gen.rsp, for a counter of 32 bits in front of the fixed input data.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/crypto/kdf/kdf_counter.h"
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
static embed_u64 g_words[(IDEMIP_KDF_COUNTER_WORK_BYTES + 7u) / 8u];
#define WORK ((embed_u8 *)(void *)g_words)

typedef struct
{
    const char *key;
    const char *fixed;
    const char *out;
} KdfVector;

static const KdfVector VECTORS[3] = {
    {"dd1d91b7d90b2bd3138533ce92b272fbf8a369316aefe242e659cc0ae238afe0",
     "01322b96b30acd197979444e468e1c5c6859bf1b1cf951b7e725303e237e46b864a145fab25e517b08f8683d0315bb2911d80a0e8aba17f3b"
     "413faac",
     "10621342bfb0fd40046c0e29f2cfdbf0"},
    {"32c4003872a146194023eac1bda74ddf2b66977dad8a554b974ca2a62f7e4f43",
     "33d8cf6d0c759fb622d867ea8cf1285de4020af81cc287addf38cc2da4643e6db3b215ad3e33bfc47877c3620e336887c3c9ad4a1c6c0476b"
     "0f90a33",
     "f593af0e1a492a7b904a2662897fa1c1"},
    {"c4bedbddb66493e7c7259a3bbbc25f8c7e0ca7fe284d92d431d9cd99a0d214ac",
     "1c69c54766791e315c2cc5c47ecd3ffab87d0d273dd920e70955814c220eacace6a5946542da3dfe24ff626b4897898cafb7db83bdff3c14f"
     "a46fd4b",
     "1da47638d6c9c4d04d74d4640bbd42ab814d9e8cc22f4326695239f96b0693f12d0dd1152cf44430"},
};

// SP 800-108 sec 4 steps 1 to 4 and SP 800-108 sec 4 steps 6 to 12 name the operands. The key is KIN, the output is
// KOUT, and the fixed input data has the label, the zero octet, the context and the length.
// SP 800-108 sec 6.7: "If key control security is a desired property, then HMAC or KMAC should be used as PRFs".
// SP 800-108 sec 4.1 steps 1 to 5. Each length up to the length of the vector gives the first octets of the same
// output.
void test_the_vectors_of_the_cavp(void)
{
    for (embed_word row = 0u; row < 3u; row++)
    {
        embed_u8 key[32];
        embed_u8 fixed[60];
        embed_u8 want[40];
        embed_u8 out[41];
        from_hex(key, VECTORS[row].key);
        from_hex(fixed, VECTORS[row].fixed);
        const embed_word whole = from_hex(want, VECTORS[row].out);
        for (embed_word len = 1u; len <= whole; len++)
        {
            EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0xEE, .bytes = EMBED_SIZEOF(out));
            TEST_ASSERT_TRUE(kdf_counter.derive(WORK, key, EMBED_SIZEOF(key), fixed, EMBED_SIZEOF(fixed), out, len));
            TEST_ASSERT_EQUAL_HEX8_ARRAY(want, out, len);
            TEST_ASSERT_EQUAL_HEX8(0xEEu, out[len]);
        }
    }
}

// SP 800-108 sec 4: "When using the counter mode, n shall not be larger than 2r-1".
// SP 800-108 sec 4.1 step 2. No octets, and more blocks than IDEMIP_KDF_COUNTER_BLOCKS_MAX.
void test_what_the_kdf_refuses(void)
{
    static const embed_u8 key[32] = {0u};
    static embed_u8 out[(IDEMIP_KDF_COUNTER_BLOCKS_MAX * IDEMIP_SHA256_LEN) + 1u];
    out[0] = 9u;
    TEST_ASSERT_FALSE(kdf_counter.derive(WORK, key, EMBED_SIZEOF(key), key, 1u, out, 0u));
    TEST_ASSERT_FALSE(kdf_counter.derive(WORK, key, EMBED_SIZEOF(key), key, 1u, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_HEX8(9u, out[0]);
    TEST_ASSERT_TRUE(kdf_counter.derive(WORK, key, EMBED_SIZEOF(key), key, 1u, out, EMBED_SIZEOF(out) - 1u));
    TEST_ASSERT_EQUAL_HEX8(0u, out[EMBED_SIZEOF(out) - 1u]);
}
