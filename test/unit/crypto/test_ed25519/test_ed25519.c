// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Ed25519, RFC 8032 sec 5.1. The vectors are those of sec 7.1, and OpenSSL gives the values of the sweep.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/crypto/asymmetric/ed25519.h"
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

static embed_u64 g_hash_words[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
#define HASH ((embed_u8 *)(void *)g_hash_words)

// The working set, on eight octets so its words are aligned.
static embed_u64 g_words[(IDEMIP_ED25519_WORK_BYTES + 7u) / 8u];
#define WORK ((embed_u8 *)(void *)g_words)

static void fill(embed_u8 *out, embed_word len, embed_u32 step, embed_u32 start)
{
    for (embed_word at = 0u; at < len; at++)
    {
        out[at] = (embed_u8)((at * step) + start);
    }
}

// The private key, the public key, the message and the signature.
static const char *const VECTORS[5][4] = {
    {"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe246"
     "55141438e7a100b"},
    {"4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb"
     "00d291612bb0c00"},
    {"c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc"
     "027beceea1ec40a"},
    {"f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5",
     "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
     "08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98fa6e264bf09efe12ee50f8f54e9f77b1e355f6c50544e23fb"
     "1433ddf73be84d879de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d658675fc6ea534e0810a4432826bf58c94"
     "1efb65d57a338bbd2e26640f89ffbc1a858efcb8550ee3a5e1998bd177e93a7363c344fe6b199ee5d02e82d522c4feba15452f80288a821a5"
     "79116ec6dad2b3b310da903401aa62100ab5d1a36553e06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbefefd7"
     "5499da96bd68a8a97b928a8bbc103b6621fcde2beca1231d206be6cd9ec7aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8a"
     "c70bdcb7ed185ce81bd84359d44254d95629e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2d17ba70eb6248e594e1a2297acbbb39d502f1a"
     "8c6eb6f1ce22b3de1a1f40cc24554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f27088d78b7e883c8759d2c4f5c"
     "65adb7553878ad575f9fad878e80a0c9ba63bcbcc2732e69485bbc9c90bfbd62481d9089beccf80cfe2df16a2cf65bd92dd597b0707e0917a"
     "f48bbb75fed413d238f5555a7a569d80c3414a8d0859dc65a46128bab27af87a71314f318c782b23ebfe808b82b0ce26401d2e22f04d83d12"
     "55dc51addd3b75a2b1ae0784504df543af8969be3ea7082ff7fc9888c144da2af58429ec96031dbcad3dad9af0dcbaaaf268cb8fcffead94f"
     "3c7ca495e056a9b47acdb751fb73e666c6c655ade8297297d07ad1ba5e43f1bca32301651339e22904cc8c42f58c30c04aafdb038dda0847d"
     "d988dcda6f3bfd15c4b4c4525004aa06eeff8ca61783aacec57fb3d1f92b0fe2fd1a85f6724517b65e614ad6808d6f6ee34dff7310fdc82ae"
     "bfd904b01e1dc54b2927094b2db68d6f903b68401adebf5a7e08d78ff4ef5d63653a65040cf9bfd4aca7984a74d37145986780fc0b16ac451"
     "649de6188a7dbdf191f64b5fc5e2ab47b57f7f7276cd419c17a3ca8e1b939ae49e488acba6b965610b5480109c8b17b80e1b7b750dfc7598d"
     "5d5011fd2dcc5600a32ef5b52a1ecc820e308aa342721aac0943bf6686b64b2579376504ccc493d97e6aed3fb0f9cd71a43dd497f01f17c0e"
     "2cb3797aa2a2f256656168e6c496afc5fb93246f6b1116398a346f1a641f3b041e989f7914f90cc2c7fff357876e506b50d334ba77c225bc3"
     "07ba537152f3f1610e4eafe595f6d9d90d11faa933a15ef1369546868a7f3a45a96768d40fd9d03412c091c6315cf4fde7cb68606937380db"
     "2eaaa707b4c4185c32eddcdd306705e4dc1ffc872eeee475a64dfac86aba41c0618983f8741c5ef68d3a101e8a3b8cac60c905c15fc910840"
     "b94c00a0b9d0",
     "0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6a"
     "c00a9704a188a03"},
    {"833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
     "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
     "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2"
     "a9ac94fa54ca49f",
     "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad"
     "9bef1177331a704"},
};
// Octets that are no point, RFC 8032 sec 5.1.3.
static const char *const NO_POINT[5] = {
    "0200000000000000000000000000000000000000000000000000000000000000", // a number that no point has
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p, which is 0 again
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // the largest number
    "0100000000000000000000000000000000000000000000000000000000000080", // x = 0 with the sign 1
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", // x = 0 with the sign 1, for y = p - 1
};
// RFC 8032 sec 5.1, the number L.
static const char ORDER[] = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010";
static const embed_u8 SWEEP[32] = {
    0x47, 0x55, 0x7d, 0x42, 0x96, 0xf6, 0xaa, 0x3e, 0x50, 0x57, 0xba, 0x09, 0xde, 0xde, 0x4a, 0x72,
    0x22, 0xca, 0x14, 0x1a, 0x10, 0x3f, 0x21, 0x6d, 0xbb, 0xec, 0xcf, 0xfd, 0x8e, 0x3c, 0x75, 0x3e,
};

// RFC 8032 sec 5.1.5, sec 5.1.6 and sec 5.1.7, with the vectors of sec 7.1.
//
// RFC 8032 sec 5.1: "The context (if present at all) MUST be empty." The vectors have no context.
//
// FIPS 186-5 sec A.2.3 steps 2b to 5b. FIPS 186-5 sec 7.6 steps 1b to 6b. FIPS 186-5 sec 7.7 steps 1b to 3b.
//
// FIPS 186-5 sec 7.1: "For Ed25519, SHA-512 shall be used." FIPS 186-5 sec 7.2 has the octets of a point, and FIPS
// 186-5 sec 7.4 has the lengths.
//
// FIPS 186-5 sec A.2: "Generation of the public-private key pair (d, Q) for EdDSA shall be done as described by the
// method in A.2.3." FIPS 186-5 sec A.2.3 step 1. FIPS 186-5 sec A.2.3 step 3.
//
// FIPS 186-5 sec 7.6 steps 1 to 3.
//
// FIPS 186-5 sec 7.7 steps 1 to 3.
//
// FIPS 186-5 sec 7.1: "H shall be one of the following".
void test_the_vectors_of_rfc_8032(void)
{
    for (embed_word row = 0u; row < 5u; row++)
    {
        static embed_u8 message[1024];
        embed_u8 seed[32];
        embed_u8 key[32];
        embed_u8 want[64];
        embed_u8 out[64];
        from_hex(seed, VECTORS[row][0]);
        from_hex(key, VECTORS[row][1]);
        from_hex(want, VECTORS[row][3]);
        const embed_word len = from_hex(message, VECTORS[row][2]);
        ed25519.public_key(WORK, seed, out);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(key, out, EMBED_SIZEOF(key));
        ed25519.sign(WORK, seed, message, len, out);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(want, out, EMBED_SIZEOF(want));
        TEST_ASSERT_TRUE(ed25519.verify(WORK, key, message, len, want));
    }
}

void test_the_values_of_openssl(void)
{
    sha256.begin(HASH);
    for (embed_u32 len = 0u; len < 150u; len++)
    {
        embed_u8 message[150];
        embed_u8 seed[32];
        embed_u8 key[32];
        embed_u8 sig[64];
        fill(seed, EMBED_SIZEOF(seed), 7u, len);
        fill(message, (embed_word)len, 31u, len);
        ed25519.public_key(WORK, seed, key);
        ed25519.sign(WORK, seed, message, (embed_word)len, sig);
        sha256.take(HASH, key, EMBED_SIZEOF(key));
        sha256.take(HASH, sig, EMBED_SIZEOF(sig));
        TEST_ASSERT_TRUE(ed25519.verify(WORK, key, message, (embed_word)len, sig));
        message[len / 2u] ^= 1u;
        TEST_ASSERT_EQUAL(len == 0u, ed25519.verify(WORK, key, message, (embed_word)len, sig));
    }
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SWEEP, sha256.finish(HASH), EMBED_SIZEOF(SWEEP));
}

// RFC 8032 sec 5.1.7 step 1. Each bit of the signature and of the public key.
void test_a_signature_that_is_not_right(void)
{
    embed_u8 seed[32];
    embed_u8 key[32];
    embed_u8 sig[64];
    fill(seed, EMBED_SIZEOF(seed), 7u, 1u);
    ed25519.public_key(WORK, seed, key);
    ed25519.sign(WORK, seed, seed, EMBED_SIZEOF(seed), sig);
    for (embed_u32 bit = 0u; bit < 512u; bit++)
    {
        sig[bit / 8u] ^= (embed_u8)(1u << (bit % 8u));
        TEST_ASSERT_FALSE(ed25519.verify(WORK, key, seed, EMBED_SIZEOF(seed), sig));
        sig[bit / 8u] ^= (embed_u8)(1u << (bit % 8u));
    }
    for (embed_u32 bit = 0u; bit < 256u; bit++)
    {
        key[bit / 8u] ^= (embed_u8)(1u << (bit % 8u));
        TEST_ASSERT_FALSE(ed25519.verify(WORK, key, seed, EMBED_SIZEOF(seed), sig));
        key[bit / 8u] ^= (embed_u8)(1u << (bit % 8u));
    }
    TEST_ASSERT_TRUE(ed25519.verify(WORK, key, seed, EMBED_SIZEOF(seed), sig));
}

// RFC 8032 sec 5.1.7 step 1: the number S is less than L. The number S + L gives the same point, so the entry must look
// at the range.
void test_a_number_s_that_is_not_in_its_range(void)
{
    embed_u8 seed[32];
    embed_u8 key[32];
    embed_u8 sig[64];
    embed_u8 order[32];
    fill(seed, EMBED_SIZEOF(seed), 7u, 1u);
    from_hex(order, ORDER);
    ed25519.public_key(WORK, seed, key);
    ed25519.sign(WORK, seed, seed, EMBED_SIZEOF(seed), sig);
    embed_u32 carry = 0u;
    for (embed_u32 at = 0u; at < 32u; at++)
    {
        carry += (embed_u32)sig[32u + at] + order[at];
        sig[32u + at] = (embed_u8)carry;
        carry >>= 8;
    }
    TEST_ASSERT_EQUAL_UINT32(0u, carry);
    TEST_ASSERT_FALSE(ed25519.verify(WORK, key, seed, EMBED_SIZEOF(seed), sig));
    EMBED_CALL(proxim.read, ProximusCfg, .dst = sig + 32, .at = order, .size = EMBED_SIZEOF(order));
    TEST_ASSERT_FALSE(ed25519.verify(WORK, key, seed, EMBED_SIZEOF(seed), sig));
}

// FIPS 186-5 sec 7.3 steps 1 to 3.
//
// RFC 8032 sec 5.1.3 steps 1, 3 and 4. The signature is one that a public key of 0 gives for each message: R is the
// neutral point and S is 0.
void test_a_public_key_that_is_no_point(void)
{
    embed_u8 key[32] = {1u};
    embed_u8 sig[64] = {1u};
    TEST_ASSERT_TRUE(ed25519.verify(WORK, key, key, EMBED_SIZEOF(key), sig));
    for (embed_word row = 0u; row < EMBED_SIZEOF(NO_POINT) / EMBED_SIZEOF(NO_POINT[0]); row++)
    {
        from_hex(key, NO_POINT[row]);
        TEST_ASSERT_FALSE(ed25519.verify(WORK, key, key, EMBED_SIZEOF(key), sig));
    }
}
