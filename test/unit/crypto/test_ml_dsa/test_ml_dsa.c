// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// ML-DSA and HashML-DSA of FIPS 204. OpenSSL gives the keys and the signatures of the sweep. test/acvp runs each vector
// of NIST.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/common.h"
#include "src/crypto/pqc/ml_dsa.h"
#include "src/sha256.h"
#include "support/hex.h"

#include <unity.h>

#define KEY_MAX IDEMIP_ML_DSA_87_PUBLIC_LEN
#define SECRET_MAX IDEMIP_ML_DSA_87_SECRET_LEN
#define SIGNATURE_MAX IDEMIP_ML_DSA_87_SIGNATURE_LEN

// The working sets, on eight octets so their words are aligned.
static embed_u64 g_work[IDEMIP_ML_DSA_WORK_BYTES / 8u];
static embed_u64 g_sha256[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
#define WORK ((embed_u8 *)(void *)g_work)
#define SHA256 ((embed_u8 *)(void *)g_sha256)

static embed_u8 g_key[KEY_MAX];
static embed_u8 g_secret[SECRET_MAX];
static embed_u8 g_signature[SIGNATURE_MAX];
static embed_u8 g_copy[SECRET_MAX];
static embed_u8 g_seed[IDEMIP_ML_DSA_SEED_LEN];
static embed_u8 g_message[1024];
static embed_u8 g_context[256];

// The number of the next draw, and the count of the draws that are left.
static embed_u32 g_draw;
static embed_u32 g_left;

void setUp(void)
{
    g_draw = 0u;
    g_left = 0xFFFFFFFFu;
}

void tearDown(void)
{
    // No case leaves a state behind it.
}

static void fill(embed_u8 *out, embed_u32 count, embed_word len)
{
    for (embed_u32 at = 0u; at < len; at++)
    {
        out[at] = (embed_u8)((at * 5u) + (count * 31u) + ((at * count) >> 3));
    }
}

static embed_bool draw(embed_u8 *out, embed_word len)
{
    if (g_left == 0u)
    {
        return EMBED_FALSE;
    }
    g_left--;
    fill(out, g_draw, len);
    g_draw++;
    return EMBED_TRUE;
}

static void set_octets(void *at, embed_u8 value, embed_word len)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = at, .val = value, .bytes = len);
}

// The octets are all @p value.
static embed_bool all(const embed_u8 *at, embed_u8 value, embed_word len)
{
    embed_u8 differs = 0u;
    for (embed_word index = 0u; index < len; index++)
    {
        differs |= (embed_u8)(at[index] ^ value);
    }
    return (embed_bool)(differs == 0u);
}

static MlDsaMessage message_of(embed_u32 form, embed_u32 hash, embed_word len, embed_word context_len)
{
    return (MlDsaMessage){.octets = g_message,
                          .len = len,
                          .context = (context_len != 0u) ? g_context : EMBED_NULL,
                          .context_len = context_len,
                          .form = form,
                          .hash = hash};
}

typedef struct
{
    embed_u32 set;
    embed_u32 form;
    embed_u32 hash;
    embed_u32 len;
    embed_u32 context_len;
    const char *digest; ///< SHA-256 of the public key, the private key and the signature
} Row;

static const Row ROWS[] = {
    {0u, 0u, 0u, 0u, 0u, "337c3c3a7f489fd8c4555a50b9b60cbe40ececadf4ac843bd5b148236d2a3ec7"},
    {0u, 0u, 0u, 1u, 1u, "15a6797638af189fdfd9a133b0563aabc75189a068c4d5d8679f246e2be14c32"},
    {0u, 0u, 0u, 33u, 255u, "bb3b540ddb1a592771c7cc7a0711ab3277b7b7bc52f6a8ab4bf8aa62eac3be4f"},
    {0u, 0u, 0u, 700u, 0u, "114421d57efc3414a17925d738db8633e8dae3c11e6240767d0e1f003fdfbff7"},
    {0u, 1u, 1u, 40u, 0u, "9683e3f975c581bc438ecc6db93100833314aee763b7d10059e295a947227e69"},
    {0u, 1u, 2u, 41u, 1u, "7a57a9fdce9166a35bf55b5336c86ddba9fbd28bdd49d9e915ed10030cf05a8a"},
    {0u, 1u, 3u, 42u, 2u, "f4b32dabb0cf29816f4be0cae5af2e84f63963ec22ef209da18bcc5a67d5ab03"},
    {0u, 1u, 6u, 45u, 5u, "4544c33d969ebcec2f02dbf39f368e76da1cdb62745e8cce4af27c88b46f81f9"},
    {0u, 1u, 8u, 47u, 7u, "a9be712a25e04168f4de521901346aaba4baa3620df8d4cd42c800a23302b82b"},
    {0u, 1u, 9u, 48u, 8u, "1c895d785493aae9acccc7e681ba78424c3a78e593458034317533dd1aa38d7a"},
    {0u, 1u, 10u, 49u, 9u, "36a9e89dd7a3892cc05b797ecb56406dfef22b6eed0e4f23e91aef0bc9e00f1a"},
    {0u, 1u, 11u, 50u, 10u, "71b3f20855298b586a99a8fdd74cf6c7ae1f9ed212c0cf4a8c2648c2aa7ff30c"},
    {0u, 1u, 12u, 51u, 11u, "55826d596d9f9ae015cb0c642be42e27513d927765c96b6af267651e219202d8"},
    {1u, 0u, 0u, 0u, 0u, "ee9f37df5311ca81872c6b9f65b322ff6c7d52e5ebe10bde2a5caea55bfd323a"},
    {1u, 0u, 0u, 1u, 1u, "4aed15471a9dc7f902a19b586d3abef518222c1d10fe73b12810cb3d7943b472"},
    {1u, 0u, 0u, 33u, 255u, "964952515581286815440e975454b2d6a8e50b711776e6a964dc3d31a2e9a937"},
    {1u, 0u, 0u, 700u, 0u, "02916f62467a6c4d01555bb6bc9b15b9d55f71b046fb49da64e4159c6ccec15e"},
    {1u, 1u, 2u, 41u, 1u, "0e951b85cb31fd8858d26923c613add08f81da07569740796bfdac655f2bbf1e"},
    {1u, 1u, 3u, 42u, 2u, "b9c2e13f2daf91d85340a1821ed963b1f764f6f69a4402320d0be5b32c4cf7f7"},
    {1u, 1u, 9u, 48u, 8u, "e2e47c27a5297602fc53f74a76bc8ea372d3c174b07fb0ade1f8d9c8ae84493f"},
    {1u, 1u, 10u, 49u, 9u, "38c2c4d02a881570155a2de7f73c1660179b7912fe5b4ff7e6aff7f58a263c65"},
    {1u, 1u, 12u, 51u, 11u, "ce11e48613c9a21a89c5aa51e3e7a2edb1bf34ce32c66daa80f9f79148a01f7d"},
    {2u, 0u, 0u, 0u, 0u, "6f67d2d957af8ee88a60a49f0d533735d32e2fe90a983a338fa2b7099ac6bc91"},
    {2u, 0u, 0u, 1u, 1u, "6448cbdc2bb703a18adce80233720a6e7e9421411fab5630d5795fa0dd8602eb"},
    {2u, 0u, 0u, 33u, 255u, "8865a3184bdb9df9fb893727d1aa6a2ef5a93131f043bcef58ecb771f3b5a52d"},
    {2u, 0u, 0u, 700u, 0u, "02f8d8ab4e80ca35fd37b83982512e9ed0187df2c1c99fea4fd5649ac0dac19d"},
    {2u, 1u, 3u, 42u, 2u, "0f92c576ee384998681dad64c9b56b2b99705ecf25796e0d5b8a242af9831408"},
    {2u, 1u, 10u, 49u, 9u, "272ddfc2bcea4ea287019e9936a62b7fd2c8b1c74b208ac5609cbd0987f9526d"},
    {2u, 1u, 12u, 51u, 11u, "ffce5ba1d5b2522e58db2ebd836bfbfbc82428f099d82ca31e058a774b3a7b66"},
};
#define ROW_COUNT (EMBED_SIZEOF(ROWS) / EMBED_SIZEOF(ROWS[0]))

// The key pair and the signature of a row. The random octets are the draws 4 * row and 4 * row + 1.
static MlDsaMessage sign_row(embed_u32 row)
{
    const Row *const one = &ROWS[row];
    const MlDsaSizes *const sizes = ml_dsa.sizes(one->set);
    fill(g_message, (4u * row) + 2u, (embed_word)one->len);
    fill(g_context, (4u * row) + 3u, (embed_word)one->context_len);
    const MlDsaMessage message = message_of(one->form, one->hash, (embed_word)one->len, (embed_word)one->context_len);
    g_draw = 4u * row;
    TEST_ASSERT_TRUE(ml_dsa.generate(WORK, one->set, draw, g_key, g_secret, g_seed));
    TEST_ASSERT_TRUE(ml_dsa.sign(WORK, one->set, draw, g_secret, sizes->secret_len, &message, g_signature));
    return message;
}

static embed_bool verify(embed_u32 set, const MlDsaMessage *message)
{
    const MlDsaSizes *const sizes = ml_dsa.sizes(set);
    const embed_bool good =
        ml_dsa.verify(WORK, set, g_key, sizes->public_len, message, g_signature, sizes->signature_len);
    return good;
}

// FIPS 204 sec 4 has the parameter sets.
//
// FIPS 204 sec 7.5 has the transform.
//
// FIPS 204 sec 7.4 has the parts of a number.
//
// FIPS 204 sec 3.6.4: "Implementations of ML-DSA shall not use floating-point arithmetic".
//
// FIPS 204 sec 7.1 has the octets of a polynomial.
//
// FIPS 204 sec 3.7 step 1.
// FIPS 204 sec 3.7 steps 3b to 6b.
//
// FIPS 204 sec 3.7 steps 2 to 4.
// FIPS 204 sec 3.7 steps 1b to 2b.
// FIPS 204 sec 3.7 steps 7b to 8b.
//
// FIPS 204 sec 7.3 has the samples.
//
// FIPS 204 sec C: "Implementations should not bound the number of iterations in these loops or the amount of output
// that is extracted from the XOFs when executing these functions."
//
// FIPS 204 sec 6.1 has the key pair of a seed.
//
// FIPS 204 sec 5.4.1 Algorithm 4 steps 1 to 25. FIPS 204 sec 5.4.1 Algorithm 5 steps 1 to 19.
// FIPS 204 sec 7.1 Algorithm 9 steps 1 to 6. FIPS 204 sec 7.1 Algorithm 10 steps 1 to 5.
// FIPS 204 sec 7.1 Algorithm 11 steps 1 to 6. FIPS 204 sec 7.1 Algorithm 12 steps 1 to 5.
// FIPS 204 sec 7.1 Algorithm 13 steps 1 to 8. FIPS 204 sec 7.1 Algorithm 14 steps 1 to 8.
// FIPS 204 sec 7.1 Algorithm 15 steps 1 to 6. FIPS 204 sec 7.1 Algorithm 16 steps 1 to 5.
// FIPS 204 sec 7.1 Algorithm 17 steps 1 to 5. FIPS 204 sec 7.1 Algorithm 18 steps 1 to 6.
// FIPS 204 sec 7.1 Algorithm 19 steps 1 to 6. FIPS 204 sec 7.1 Algorithm 20 steps 1 to 12.
// FIPS 204 sec 7.2 Algorithm 22 steps 1 to 5. FIPS 204 sec 7.2 Algorithm 23 steps 1 to 5.
// FIPS 204 sec 7.2 Algorithm 24 steps 1 to 11. FIPS 204 sec 7.2 Algorithm 25 steps 1 to 11.
// FIPS 204 sec 7.2 Algorithm 26 steps 1 to 6. FIPS 204 sec 7.2 Algorithm 27 steps 1 to 6.
// FIPS 204 sec 7.2 Algorithm 28 steps 1 to 5. FIPS 204 sec 7.3 Algorithm 29 steps 1 to 14.
// FIPS 204 sec 7.3 Algorithm 30 steps 1 to 11. FIPS 204 sec 7.3 Algorithm 31 steps 1 to 17.
// FIPS 204 sec 7.3 Algorithm 32 steps 1 to 7. FIPS 204 sec 7.3 Algorithm 33 steps 1 to 7.
// FIPS 204 sec 7.3 Algorithm 34 steps 1 to 7. FIPS 204 sec 7.4 Algorithm 35 steps 1 to 3.
// FIPS 204 sec 7.4 Algorithm 36 steps 1 to 8. FIPS 204 sec 7.4 Algorithm 37 steps 1 to 2.
// FIPS 204 sec 7.4 Algorithm 38 steps 1 to 2. FIPS 204 sec 7.4 Algorithm 39 steps 1 to 3.
// FIPS 204 sec 7.5 Algorithm 41 steps 1 to 20. FIPS 204 sec 7.5 Algorithm 42 steps 1 to 25.
// FIPS 204 sec 7.5 Algorithm 43 steps 1 to 7. FIPS 204 sec 7.6 Algorithm 44 steps 1 to 4.
// FIPS 204 sec 7.6 Algorithm 45 steps 1 to 4. FIPS 204 sec 7.6 Algorithm 46 steps 1 to 4.
// FIPS 204 sec 7.6 Algorithm 47 steps 1 to 4. FIPS 204 sec 7.6 Algorithm 48 steps 1 to 7.
// FIPS 204 sec 7.1 Algorithm 21 steps 1 to 20. FIPS 204 sec A Algorithm 49 steps 1 to 4.
//
// FIPS 204 sec B has the powers of the root.
void test_the_keys_and_the_signatures_agree_with_openssl(void)
{
    for (embed_u32 row = 0u; row < ROW_COUNT; row++)
    {
        const MlDsaMessage message = sign_row(row);
        const MlDsaSizes *const sizes = ml_dsa.sizes(ROWS[row].set);
        embed_u8 expected[32];
        (void)from_hex(expected, ROWS[row].digest);
        sha256.begin(SHA256);
        sha256.take(SHA256, g_key, sizes->public_len);
        sha256.take(SHA256, g_secret, sizes->secret_len);
        sha256.take(SHA256, g_signature, sizes->signature_len);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(expected, sha256.finish(SHA256), 32);
        TEST_ASSERT_TRUE(verify(ROWS[row].set, &message));

        // The context, the form and each octet of the message are in the signature.
        MlDsaMessage other = message;
        other.form = message.form ^ 1u;
        other.hash = IDEMIP_PREHASH_SHA512;
        TEST_ASSERT_FALSE(verify(ROWS[row].set, &other));
        other = message;
        other.context = g_message;
        other.context_len = (embed_word)((message.context_len == 0u) ? 1u : (message.context_len - 1u));
        TEST_ASSERT_FALSE(verify(ROWS[row].set, &other));
        if (message.len != 0u)
        {
            g_message[message.len - 1u] ^= 1u;
            TEST_ASSERT_FALSE(verify(ROWS[row].set, &message));
        }
    }
}

// The seed gives the same two keys, and the private key gives its public key.
//
// FIPS 204 sec 3.6.3 step 1.
void test_a_stored_seed_gives_the_keys(void)
{
    static embed_u8 key[KEY_MAX];
    for (embed_u32 set = IDEMIP_ML_DSA_44; set <= IDEMIP_ML_DSA_87; set++)
    {
        const MlDsaSizes *const sizes = ml_dsa.sizes(set);
        g_draw = 70u + set;
        TEST_ASSERT_TRUE(ml_dsa.generate(WORK, set, draw, g_key, g_secret, g_seed));
        TEST_ASSERT_TRUE(ml_dsa.expand(WORK, set, g_seed, key, g_copy));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_key, key, sizes->public_len);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_secret, g_copy, sizes->secret_len);
        set_octets(key, 0u, EMBED_SIZEOF(key));
        TEST_ASSERT_TRUE(ml_dsa.check(WORK, set, g_secret, sizes->secret_len, key));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_key, key, sizes->public_len);

        // The seed is not necessary.
        g_draw = 70u + set;
        TEST_ASSERT_TRUE(ml_dsa.generate(WORK, set, draw, g_key, g_copy, EMBED_NULL));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_secret, g_copy, sizes->secret_len);
    }
}

// The parts of a private key of ML-DSA-44: rho, K, tr, s1, s2 and t0.
#define AT_TR 64u
#define AT_S1 128u
#define AT_S2 (AT_S1 + (4u * 96u))
#define AT_T0 (AT_S2 + (4u * 96u))

// Change one octet of the private key, and the check must refuse it. K has no other part to agree with.
void test_the_parts_of_a_private_key_must_agree(void)
{
    static const embed_u32 places[] = {0u, AT_TR, AT_S1, AT_S2, AT_T0, IDEMIP_ML_DSA_44_SECRET_LEN - 1u};
    for (embed_u32 at = 0u; at < EMBED_SIZEOF(places) / EMBED_SIZEOF(places[0]); at++)
    {
        g_draw = 90u;
        TEST_ASSERT_TRUE(ml_dsa.generate(WORK, IDEMIP_ML_DSA_44, draw, g_key, g_secret, EMBED_NULL));
        g_secret[places[at]] ^= 1u;
        set_octets(g_key, 0xA5u, EMBED_SIZEOF(g_key));
        TEST_ASSERT_FALSE(ml_dsa.check(WORK, IDEMIP_ML_DSA_44, g_secret, IDEMIP_ML_DSA_44_SECRET_LEN, g_key));
        TEST_ASSERT_TRUE(all(g_key, 0u, IDEMIP_ML_DSA_44_PUBLIC_LEN));
    }
}

// Three bits with the value 7 are the coefficient -5, and eta is 2. FIPS 204 sec 7.2 tells of such a private key.
//
// FIPS 204 sec 7.2: "skDecode should only be run on inputs that come from trusted sources." The library refuses a
// coefficient out of its range too.
void test_a_secret_coefficient_out_of_its_range_gives_no_signature(void)
{
    static const embed_u32 places[] = {AT_S1, AT_S2, AT_T0 - 1u};
    fill(g_message, 1u, 32u);
    const MlDsaMessage message = message_of(IDEMIP_ML_DSA_PURE, 0u, 32u, 0u);
    for (embed_u32 at = 0u; at < EMBED_SIZEOF(places) / EMBED_SIZEOF(places[0]); at++)
    {
        g_draw = 91u;
        TEST_ASSERT_TRUE(ml_dsa.generate(WORK, IDEMIP_ML_DSA_44, draw, g_key, g_secret, EMBED_NULL));
        g_secret[places[at]] = 0xFFu;
        set_octets(g_signature, 0xA5u, EMBED_SIZEOF(g_signature));
        TEST_ASSERT_FALSE(
            ml_dsa.sign(WORK, IDEMIP_ML_DSA_44, draw, g_secret, IDEMIP_ML_DSA_44_SECRET_LEN, &message, g_signature));
        TEST_ASSERT_TRUE(all(g_signature, 0xA5u, EMBED_SIZEOF(g_signature)));
        TEST_ASSERT_FALSE(ml_dsa.check(WORK, IDEMIP_ML_DSA_44, g_secret, IDEMIP_ML_DSA_44_SECRET_LEN, g_key));
    }
}

// Each coefficient of this t0 is 4096 or -4095. The top bit of a xorshift generator gives its sign. With this start of
// the generator each attempt has too many hints, and the masks end after 65536 of them.
//
// FIPS 204 sec 6.2: "the signing algorithm shall return a constant that represents an error and no other output,
// destroying the results of the unsuccessful signing attempts."
void test_the_attempts_end_with_no_signature(void)
{
    g_draw = 92u;
    TEST_ASSERT_TRUE(ml_dsa.generate(WORK, IDEMIP_ML_DSA_44, draw, g_key, g_secret, EMBED_NULL));
    set_octets(g_secret + AT_T0, 0u, IDEMIP_ML_DSA_44_SECRET_LEN - AT_T0);
    embed_u32 state = 141u;
    for (embed_u32 bit = 0u; bit < (IDEMIP_ML_DSA_44_SECRET_LEN - AT_T0) * 8u; bit++)
    {
        if (bit % 13u == 0u)
        {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
        }
        g_secret[AT_T0 + (bit / 8u)] |= (embed_u8)((state >> 31) << (bit % 8u));
    }
    fill(g_message, 2u, 32u);
    const MlDsaMessage message = message_of(IDEMIP_ML_DSA_PURE, 0u, 32u, 0u);
    set_octets(g_signature, 0xA5u, EMBED_SIZEOF(g_signature));
    TEST_ASSERT_FALSE(
        ml_dsa.sign(WORK, IDEMIP_ML_DSA_44, draw, g_secret, IDEMIP_ML_DSA_44_SECRET_LEN, &message, g_signature));
    TEST_ASSERT_TRUE(all(g_signature, 0u, IDEMIP_ML_DSA_44_SIGNATURE_LEN));
}

// The random octets go into the signature, and a source that has none gives no key and no signature.
//
// FIPS 204 sec 3.4: "the signer’s commitment value y must not be used to sign more than one message, and it must not be
// easily guessed by an attacker."
//
// FIPS 204 sec 3.6.1: "The seed ξ shall be a fresh (i.e., not previously used) random value generated using an approved
// RBG, as prescribed in SP 800-90A, SP 800-90B, and SP 800-90C".
//
// FIPS 204 sec 6: "should not be made available to applications, as any random values required for key generation and
// signature generation shall be generated by the cryptographic module."
//
// FIPS 204 sec 3.4: "this variant should not be used on platforms where side-channel attacks are a concern". It is the
// deterministic one, and the library does not have it.
//
// FIPS 204 sec 3.6.1: "While this value should ideally be generated by an approved RBG" and "hedged signatures should
// be used".
//
// FIPS 204 sec 5.4: "the 32-byte random value rnd shall be generated by the cryptographic module that generates the
// signature".
void test_the_random_octets(void)
{
    static embed_u8 other[SIGNATURE_MAX];
    const MlDsaMessage message = sign_row(1u);
    const MlDsaSizes *const sizes = ml_dsa.sizes(ROWS[1].set);
    TEST_ASSERT_TRUE(ml_dsa.sign(WORK, ROWS[1].set, draw, g_secret, sizes->secret_len, &message, other));
    TEST_ASSERT_FALSE(span.eq(other, g_signature, sizes->signature_len));

    g_left = 0u;
    set_octets(other, 0xA5u, EMBED_SIZEOF(other));
    TEST_ASSERT_FALSE(ml_dsa.sign(WORK, ROWS[1].set, draw, g_secret, sizes->secret_len, &message, other));
    TEST_ASSERT_TRUE(all(other, 0xA5u, EMBED_SIZEOF(other)));
    set_octets(g_key, 0xA5u, EMBED_SIZEOF(g_key));
    set_octets(g_secret, 0xA5u, EMBED_SIZEOF(g_secret));
    set_octets(g_seed, 0xA5u, EMBED_SIZEOF(g_seed));
    TEST_ASSERT_FALSE(ml_dsa.generate(WORK, ROWS[1].set, draw, g_key, g_secret, g_seed));
    TEST_ASSERT_TRUE(all(g_key, 0xA5u, EMBED_SIZEOF(g_key)));
    TEST_ASSERT_TRUE(all(g_secret, 0xA5u, EMBED_SIZEOF(g_secret)));
    TEST_ASSERT_TRUE(all(g_seed, 0xA5u, EMBED_SIZEOF(g_seed)));
}

// A signer with the representative makes the signature of the message itself.
void test_a_message_representative(void)
{
    for (embed_u32 row = 0u; row < ROW_COUNT; row++)
    {
        const MlDsaMessage message = sign_row(row);
        const embed_u32 set = ROWS[row].set;
        const MlDsaSizes *const sizes = ml_dsa.sizes(set);
        static embed_u8 other[SIGNATURE_MAX];
        embed_u8 made[IDEMIP_ML_DSA_REPRESENT_LEN];
        TEST_ASSERT_TRUE(ml_dsa.represent(WORK, set, g_key, sizes->public_len, &message, made));
        const MlDsaMessage short_form = {.octets = made,
                                         .len = EMBED_SIZEOF(made),
                                         .context = EMBED_NULL,
                                         .context_len = 0u,
                                         .form = IDEMIP_ML_DSA_REPRESENT};
        g_draw = (4u * row) + 1u;
        TEST_ASSERT_TRUE(ml_dsa.sign(WORK, set, draw, g_secret, sizes->secret_len, &short_form, other));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_signature, other, sizes->signature_len);
        TEST_ASSERT_TRUE(verify(set, &short_form));
    }
}

// The three entries with a message refuse the same ones.
static void refuse_message(embed_u32 set, const MlDsaMessage *message)
{
    const MlDsaSizes *const sizes = ml_dsa.sizes(set);
    static embed_u8 other[SIGNATURE_MAX];
    embed_u8 made[IDEMIP_ML_DSA_REPRESENT_LEN];
    set_octets(other, 0xA5u, EMBED_SIZEOF(other));
    set_octets(made, 0xA5u, EMBED_SIZEOF(made));
    TEST_ASSERT_FALSE(ml_dsa.sign(WORK, set, draw, g_secret, sizes->secret_len, message, other));
    TEST_ASSERT_TRUE(all(other, 0xA5u, EMBED_SIZEOF(other)));
    TEST_ASSERT_FALSE(verify(set, message));
    TEST_ASSERT_FALSE(ml_dsa.represent(WORK, set, g_key, sizes->public_len, message, made));
    TEST_ASSERT_TRUE(all(made, 0xA5u, EMBED_SIZEOF(made)));
}

void test_a_message_that_is_not_permitted(void)
{
    static embed_u8 long_context[256];
    (void)sign_row(0u);
    MlDsaMessage message = message_of(IDEMIP_ML_DSA_PURE, 0u, 5u, 0u);
    message.context = long_context;
    message.context_len = IDEMIP_ML_DSA_CONTEXT_MAX + 1u;
    refuse_message(IDEMIP_ML_DSA_44, &message);
    message.form = IDEMIP_ML_DSA_PREHASH;
    message.hash = IDEMIP_PREHASH_SHA512;
    refuse_message(IDEMIP_ML_DSA_44, &message);
    message = message_of(IDEMIP_ML_DSA_REPRESENT + 1u, 0u, IDEMIP_ML_DSA_REPRESENT_LEN, 0u);
    refuse_message(IDEMIP_ML_DSA_44, &message);
    message = message_of(IDEMIP_ML_DSA_REPRESENT, 0u, IDEMIP_ML_DSA_REPRESENT_LEN - 1u, 0u);
    refuse_message(IDEMIP_ML_DSA_44, &message);
    message = message_of(IDEMIP_ML_DSA_REPRESENT, 0u, IDEMIP_ML_DSA_REPRESENT_LEN, 1u);
    refuse_message(IDEMIP_ML_DSA_44, &message);
}

// A hash that is weaker than the set gives no signature. Neither does a number that is no hash.
void test_a_weak_hash(void)
{
    static const embed_u32 strengths[] = {128u, 192u, 256u};
    fill(g_message, 3u, 64u);
    for (embed_u32 set = IDEMIP_ML_DSA_44; set <= IDEMIP_ML_DSA_87; set++)
    {
        const MlDsaSizes *const sizes = ml_dsa.sizes(set);
        g_draw = 93u;
        TEST_ASSERT_TRUE(ml_dsa.generate(WORK, set, draw, g_key, g_secret, EMBED_NULL));
        for (embed_u32 hash = 0u; hash <= IDEMIP_PREHASH_SHAKE256 + 1u; hash++)
        {
            const MlDsaMessage message = message_of(IDEMIP_ML_DSA_PREHASH, hash, 64u, 0u);
            if (prehash.strength(hash) < strengths[set])
            {
                refuse_message(set, &message);
                continue;
            }
            TEST_ASSERT_TRUE(ml_dsa.sign(WORK, set, draw, g_secret, sizes->secret_len, &message, g_signature));
            TEST_ASSERT_TRUE(verify(set, &message));
        }
    }
}

// An unknown set and a length of a different set.
//
// FIPS 204 sec 3.6.2: "it shall return false whenever the lengths of either of these inputs differ from their lengths
// specified in this standard."
//
// FIPS 204 sec 6.3: "it shall return false whenever the length of either of these inputs differs from its specified
// length."
void test_an_unknown_set_and_a_wrong_length(void)
{
    const embed_u32 none = IDEMIP_ML_DSA_87 + 1u;
    embed_u8 made[IDEMIP_ML_DSA_REPRESENT_LEN];
    const MlDsaMessage message = sign_row(0u);
    const embed_u32 set = ROWS[0].set;
    const MlDsaSizes *const sizes = ml_dsa.sizes(set);
    const embed_word key_len = sizes->public_len;
    const embed_word secret_len = sizes->secret_len;
    const embed_word signature_len = sizes->signature_len;
    TEST_ASSERT_TRUE(verify(set, &message));
    TEST_ASSERT_NULL(ml_dsa.sizes(none));
    TEST_ASSERT_FALSE(ml_dsa.generate(WORK, none, draw, g_key, g_secret, g_seed));
    TEST_ASSERT_FALSE(ml_dsa.expand(WORK, none, g_seed, g_key, g_secret));
    TEST_ASSERT_FALSE(ml_dsa.check(WORK, none, g_secret, secret_len, g_key));
    TEST_ASSERT_FALSE(ml_dsa.represent(WORK, none, g_key, key_len, &message, made));
    TEST_ASSERT_FALSE(ml_dsa.sign(WORK, none, draw, g_secret, secret_len, &message, g_signature));
    TEST_ASSERT_FALSE(ml_dsa.verify(WORK, none, g_key, key_len, &message, g_signature, signature_len));
    for (embed_u32 more = 0u; more < 2u; more++)
    {
        const embed_u32 change = (more == 0u) ? 0xFFFFFFFFu : 1u; // one octet less, and one more
        TEST_ASSERT_FALSE(ml_dsa.check(WORK, set, g_secret, (embed_word)(secret_len + change), g_key));
        TEST_ASSERT_FALSE(ml_dsa.represent(WORK, set, g_key, (embed_word)(key_len + change), &message, made));
        TEST_ASSERT_FALSE(
            ml_dsa.sign(WORK, set, draw, g_secret, (embed_word)(secret_len + change), &message, g_signature));
        TEST_ASSERT_FALSE(
            ml_dsa.verify(WORK, set, g_key, (embed_word)(key_len + change), &message, g_signature, signature_len));
        TEST_ASSERT_FALSE(
            ml_dsa.verify(WORK, set, g_key, key_len, &message, g_signature, (embed_word)(signature_len + change)));
    }
    TEST_ASSERT_TRUE(verify(set, &message));
}

// One octet that changes in each part of the signature, in the public key and in the message.
//
// FIPS 204 sec 6.3: "hash it; this should match".
void test_a_changed_signature(void)
{
    const MlDsaMessage message = sign_row(1u);
    for (embed_u32 at = 0u; at < IDEMIP_ML_DSA_44_SIGNATURE_LEN; at += 13u)
    {
        g_signature[at] ^= 0x10u;
        TEST_ASSERT_FALSE(verify(IDEMIP_ML_DSA_44, &message));
        g_signature[at] ^= 0x10u;
    }
    for (embed_u32 at = 0u; at < IDEMIP_ML_DSA_44_PUBLIC_LEN; at += 67u)
    {
        g_key[at] ^= 0x10u;
        TEST_ASSERT_FALSE(verify(IDEMIP_ML_DSA_44, &message));
        g_key[at] ^= 0x10u;
    }
    TEST_ASSERT_TRUE(verify(IDEMIP_ML_DSA_44, &message));
}

// The first coefficient of the response becomes gamma1, which is out of the range.
void test_a_response_out_of_its_range(void)
{
    const MlDsaMessage message = sign_row(1u);
    set_octets(g_signature + 32u, 0u, 3u);
    TEST_ASSERT_FALSE(verify(IDEMIP_ML_DSA_44, &message));
}

// The places of the hints of ML-DSA-44, and behind them the end of each row.
#define AT_LIST (32u + (4u * 576u))
#define AT_ENDS (AT_LIST + 80u)

// FIPS 204 sec 7.1: "y[Index] says which coefficient in h[i] should be 1".
void test_a_list_of_hints_that_is_malformed(void)
{
    const MlDsaMessage message = sign_row(1u);
    embed_u8 *const list = g_signature + AT_LIST;
    embed_u8 *const ends = g_signature + AT_ENDS;
    TEST_ASSERT_TRUE(ends[0] > 1u && ends[3] < 79u);

    // The end of a row in front of the end of the row before it, and an end that is more than omega.
    const embed_u8 second = ends[1];
    ends[1] = (embed_u8)(ends[0] - 1u);
    TEST_ASSERT_FALSE(verify(IDEMIP_ML_DSA_44, &message));
    ends[1] = second;
    const embed_u8 last = ends[3];
    ends[3] = 81u;
    TEST_ASSERT_FALSE(verify(IDEMIP_ML_DSA_44, &message));
    ends[3] = last;

    // One place two times, and two places in the wrong order.
    const embed_u8 first = list[0];
    list[0] = list[1];
    TEST_ASSERT_FALSE(verify(IDEMIP_ML_DSA_44, &message));
    list[1] = first;
    TEST_ASSERT_FALSE(verify(IDEMIP_ML_DSA_44, &message));
    list[1] = list[0];
    list[0] = first;
    TEST_ASSERT_TRUE(verify(IDEMIP_ML_DSA_44, &message));

    // An octet behind the last place. The signature agrees in each other part.
    list[79] = 1u;
    TEST_ASSERT_FALSE(verify(IDEMIP_ML_DSA_44, &message));
    list[79] = 0u;
    TEST_ASSERT_TRUE(verify(IDEMIP_ML_DSA_44, &message));
}

// The key and the response have zeros alone, and thus each low part is 0. A hint there takes 1 from the high part, and
// 0 goes to 43. Python gives the hash of these high parts.
//
// FIPS 204 sec 7.4 Algorithm 40 steps 1 to 5.
void test_a_hint_on_a_low_part_of_zero(void)
{
    static const char TEXT[] = "a hint on zero";
    // Explicit cast reads the characters of the text as octets
    const MlDsaMessage message = {
        .octets = (const embed_u8 *)TEXT, .len = EMBED_SIZEOF(TEXT) - 1u, .form = IDEMIP_ML_DSA_PURE};
    set_octets(g_key, 0u, EMBED_SIZEOF(g_key));
    set_octets(g_signature, 0u, EMBED_SIZEOF(g_signature));
    from_hex(g_signature, "29b75b8191e545e121d25a6143657c418aec053171ba12059d6c6ae8387daffa");
    // A field of 18 bits has 2^17 less the coefficient.
    for (embed_word field = 0u; field < 4u * 256u; field++)
    {
        const embed_word bit = (embed_word)((field * 18u) + 17u);
        g_signature[32u + (bit / 8u)] |= (embed_u8)(1u << (bit % 8u));
    }
    g_signature[AT_LIST] = 5u;
    set_octets(g_signature + AT_ENDS, 1u, 4u);
    TEST_ASSERT_TRUE(verify(IDEMIP_ML_DSA_44, &message));

    // With no hint the high part stays 0, and the hash is a different one.
    g_signature[AT_LIST] = 0u;
    set_octets(g_signature + AT_ENDS, 0u, 4u);
    TEST_ASSERT_FALSE(verify(IDEMIP_ML_DSA_44, &message));
}
