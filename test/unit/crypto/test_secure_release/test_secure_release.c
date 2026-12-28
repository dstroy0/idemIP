// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// A working set with a key in it, in a cell of a MMGR_MAXIMUM_SECURITY cellblock. The release of the cell is what takes
// the key out of the memory, and no unit of idemIP does it. The pool is storage of this program, so the octets of a
// released cell are still here to read.

#include "src/idemip_config.h"

#include "src/aes_cmac.h"
#include "src/crypto/hash/sha512.h"
#include "src/crypto/random/hmac_drbg.h"
#include "src/md5.h"
#include "src/sha1.h"
#include "src/sha256.h"

#include "support/borrows.h"
#include <unity.h>

static const embed_u8 g_secret[64] = {0x5Au, 0xC3u, 0x11u, 0x7Eu, 0x99u, 0x42u, 0x0Fu, 0xE1u};

void setUp(void)
{
    // Nothing to arrange: every case takes the cell it needs.
}
void tearDown(void)
{
    // Nothing to release: every case gives its cell back.
}

static embed_u32 octets_set(const embed_u8 *cell, embed_word bytes)
{
    embed_u32 count = 0u;
    for (embed_word at = 0u; at < bytes; at++)
    {
        count += (cell[at] != 0u) ? 1u : 0u;
    }
    return count;
}

// The cell has something of the secret before the release, or the case shows nothing. It has no octet after it.
static void released(embed_u8 *cell, embed_word bytes)
{
    TEST_ASSERT_TRUE_MESSAGE(octets_set(cell, bytes) != 0u, "the call left nothing in the cell");
    idemip_test_give(cell, idemip_test_owner_node);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, octets_set(cell, bytes), "an octet stayed in a released cell");
}

static embed_u8 *taken(embed_word bytes)
{
    return (embed_u8 *)idemip_test_take_work(bytes, idemip_test_owner_node);
}

// FIPS 198-1 sec 6: "These stored intermediate values shall be treated and protected in the same manner as secret
// keys."
// SP 800-38B sec 5.3: "Any intermediate value in the computation of the subkey, in particular, CIPHK(0b), shall also be
// secret."
void test_the_release_takes_the_key_of_a_mac(void)
{
    embed_u8 *cell = taken(IDEMIP_AES_CMAC_WORK_BYTES);
    aes_cmac.begin(cell, g_secret);
    released(cell, IDEMIP_AES_CMAC_WORK_BYTES);

    cell = taken(IDEMIP_MD5_WORK_BYTES);
    md5.hmac_begin(cell, g_secret, EMBED_SIZEOF(g_secret));
    released(cell, IDEMIP_MD5_WORK_BYTES);

    cell = taken(IDEMIP_SHA1_WORK_BYTES);
    sha1.hmac_begin(cell, g_secret, EMBED_SIZEOF(g_secret));
    released(cell, IDEMIP_SHA1_WORK_BYTES);

    cell = taken(IDEMIP_SHA256_STREAM_BYTES);
    sha256.hmac_begin(cell, g_secret, EMBED_SIZEOF(g_secret));
    released(cell, IDEMIP_SHA256_STREAM_BYTES);
#if IDEMIP_ENABLE_SHA512
    cell = taken(IDEMIP_SHA512_WORK_BYTES);
    sha512.hmac_begin(cell, g_secret, EMBED_SIZEOF(g_secret));
    released(cell, IDEMIP_SHA512_WORK_BYTES);
#endif
}

// The release is the end of an instantiation.
//
// SP 800-90A sec 9.4: "The following or an equivalent process shall be used to remove (i.e., uninstantiate) a DRBG
// instantiation".
// SP 800-90A sec 11.2: "Note that when the uninstantiate function is tested, testing shall demonstrate that the
// internal state has been zeroized."
// SP 800-90A sec 7.4 step 4; SP 800-90A sec 9.4 steps 1d and 2e.
void test_the_release_takes_the_state_of_a_generator(void)
{
#if IDEMIP_ENABLE_HMAC_DRBG
    const HmacDrbgInput input = {.entropy = g_secret, .entropy_len = 32u, .nonce = g_secret + 32, .nonce_len = 16u};
    embed_u8 out[32];
    embed_u8 *const cell = taken(IDEMIP_HMAC_DRBG_WORK_BYTES);
    hmac_drbg.begin(cell, EMBED_NULL, 0u);
    TEST_ASSERT_TRUE(hmac_drbg.instantiate(cell, &input));
    TEST_ASSERT_TRUE(hmac_drbg.generate(cell, EMBED_NULL, 0u, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL(HMAC_DRBG_SEEDED, hmac_drbg.state(cell));
    released(cell, IDEMIP_HMAC_DRBG_WORK_BYTES);
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_HMAC_DRBG is 0");
#endif
}

// The key is the first take, so it is at the start of the pool. The work of a call is at the end, above each other
// cell, and the release of that work leaves the key as it was.
void test_the_work_of_a_call_is_at_the_other_end_from_the_key(void)
{
    embed_u8 *const key = (embed_u8 *)idemip_test_take(EMBED_SIZEOF(g_secret), idemip_test_owner_node);
    embed_u8 *const other = (embed_u8 *)idemip_test_take(256u, idemip_test_owner_node);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = key, .src = g_secret, .bytes = EMBED_SIZEOF(g_secret));
    embed_u8 *const work = taken(IDEMIP_SHA256_STREAM_BYTES);
    TEST_ASSERT_TRUE(key < other);
    TEST_ASSERT_TRUE(other < work);
    TEST_ASSERT_TRUE_MESSAGE((embed_word)(work - (other + 256u)) > IDEMIP_SHA256_STREAM_BYTES,
                             "no gap is before the work");
    sha256.hmac_begin(work, key, EMBED_SIZEOF(g_secret));
    released(work, IDEMIP_SHA256_STREAM_BYTES);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_secret, key, EMBED_SIZEOF(g_secret));
    idemip_test_give(other, idemip_test_owner_node);
    released(key, EMBED_SIZEOF(g_secret));
    TEST_ASSERT_TRUE_MESSAGE(idemip_test_take(16u, idemip_test_owner_node) == key,
                             "the first take is not at the start");
    idemip_test_give(key, idemip_test_owner_node);
}
