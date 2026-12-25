// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The points of the curve P-256. The values come from the affine formulas on plain integers in a second program. Each
// pair of the scalars goes through the double multiplication, also with the base point two times, so equal points and
// opposite points get to the formulas.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/crypto/asymmetric/p256.h"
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

static uint64_t g_hash_words[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
#define HASH ((uint8_t *)(void *)g_hash_words)

static const char *const POINT = "04b0a1f58fe3e991c56fb54053ded00cba1f1caef91b1009f2b37dcf58bca519359d240905a3e6eb0b75b"
                                 "b669c3a2238d24487258e4dca0196ca1917a60ab603fc";
static const char *const SCALARS[18] = {
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000001",
    "0000000000000000000000000000000000000000000000000000000000000002",
    "0000000000000000000000000000000000000000000000000000000000000003",
    "0000000000000000000000000000000000000000000000000000000000000004",
    "000000000000000000000000000000000000000000000000000000000000000f",
    "0000000000000000000000000000000000000000000000000000000000000010",
    "8000000000000000000000000000000000000000000000000000000000000000",
    "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550",
    "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "5555555555555555555555555555555555555555555555555555555555555555",
    "aacdabbb49c9c6072c54a01283037cadfde8ec5e3e1544596ebbec4cc598e827",
    "d2aeeaf914c7d3fd9a1ac067541b8ee6f0969fe15284b2bf8e56916a518a4444",
    "f09b30460cce5b3445fff12fb4d7a20d294b97d08e7981664997082c8b7e20bf",
    "fde9c7e9675be2b6da6f2974beeb65d108c25300fecf0c9277eeb71d894a472b",
    "d7a7836fcaf25f54c66f555c240a97759009eb69b50f9ca5376f3052c49915f5",
    "5e0466a76c3472ad2271615630ce9ba502f93eb042e9c091a7d0ba3f0605fca2",
};
static const uint8_t SWEEP[32] = {
    0xb9, 0xd3, 0x21, 0x1c, 0x9b, 0x44, 0x6c, 0x8d, 0x58, 0xcf, 0xd2, 0xf5, 0x87, 0x26, 0x98, 0x6f,
    0x14, 0x53, 0xb4, 0x65, 0x34, 0x0e, 0x83, 0xc9, 0xf9, 0x57, 0x75, 0x0e, 0xa4, 0xbe, 0x35, 0x3b,
};

static P256Work g_set;

// The octets of the point, or zeros for the identity.
static void take(void)
{
    uint8_t out[IDEMIP_P256_PUBLIC_LEN] = {0u};
    uint32_t x[IDEMIP_P256_WORDS];
    uint32_t y[IDEMIP_P256_WORDS];
    const uint32_t identity = idemip_modn_zero(g_set.point.z, IDEMIP_P256_WORDS);
    TEST_ASSERT_EQUAL_UINT32(identity ^ 1u, idemip_p256_affine(&g_set, x, y));
    if (identity == 0u)
    {
        out[0] = 4u;
        idemip_modn_write(out + 1, 32u, x);
        idemip_modn_write(out + 33, 32u, y);
    }
    sha256.take(HASH, out, sizeof out);
}

static void load(uint32_t *out, size_t row)
{
    uint8_t in[32];
    from_hex(in, SCALARS[row]);
    idemip_modn_read(out, IDEMIP_P256_WORDS, in, sizeof in);
}

// FIPS 186-5 sec 3.1: "the intended signatory shall first obtain appropriate domain parameters" and "shall obtain
// assurance of the validity of those domain parameters". The parameters are constants of the library, and a key can
// have no others.
//
// FIPS 186-5 sec 3.3: "the verifier shall also obtain the domain parameters".
//
// FIPS 186-5 sec 6.1.2: "Each key pair shall be correctly associated with one specific set of domain parameters" and
// "The domain parameters shall be protected from unauthorized modification".
//
// FIPS 186-5 sec 6.2.2 steps 1 to 3. FIPS 186-5 sec 6.2.2: "The validity of the domain parameters shall be assured" and
// "Each key pair shall be associated with the domain parameters under which the key pair was generated" and "A key pair
// shall only be used to generate and verify signatures using the domain parameters associated with that key pair."
//
// FIPS 186-5 sec 6.4.2: "the validity of the domain parameters shall be assured prior to the verification and
// validation of a digital signature".
//
// FIPS 186-5 sec A.2: "G, n, h) shall have been obtained as specified in Section 3.1."
//
// RFC 5903 sec 3.1: "IKE and IKEv2 implementations SHOULD support an ECP group with the following characteristics."
void test_the_multiplications_give_the_points_of_the_affine_formulas(void)
{
    uint8_t key[IDEMIP_P256_PUBLIC_LEN];
    from_hex(key, POINT);
    sha256.begin(HASH);
    for (size_t row = 0u; row < sizeof SCALARS / sizeof SCALARS[0]; row++)
    {
        uint32_t left[IDEMIP_P256_WORDS];
        uint32_t right[IDEMIP_P256_WORDS];
        load(left, row);
        TEST_ASSERT_EQUAL_UINT32(1u, idemip_p256_read(&g_set, key));
        idemip_p256_mul(&g_set, left);
        take();
        for (size_t other = 0u; other < sizeof SCALARS / sizeof SCALARS[0]; other++)
        {
            load(right, other);
            TEST_ASSERT_EQUAL_UINT32(1u, idemip_p256_read(&g_set, key));
            idemip_p256_mul_two(&g_set, left, right);
            take();
            idemip_p256_base(&g_set);
            idemip_p256_mul_two(&g_set, left, right);
            take();
        }
    }
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SWEEP, sha256.finish(HASH), sizeof SWEEP);
}

// FIPS 186-5 sec 6: "Care must be taken to protect implementations against attacks, such as side-channel attacks or
// fault attacks". A point with another number is no point of the curve, and the return tells it.
//
// RFC 6979 sec 4: "implementations SHOULD use defensive measures to avoid leaking the private key through a side
// channel."
void test_a_point_with_a_fault_is_no_point_of_the_curve(void)
{
    uint8_t key[IDEMIP_P256_PUBLIC_LEN];
    uint32_t x[IDEMIP_P256_WORDS];
    uint32_t y[IDEMIP_P256_WORDS];
    from_hex(key, POINT);
    TEST_ASSERT_EQUAL_UINT32(1u, idemip_p256_read(&g_set, key));
    TEST_ASSERT_EQUAL_UINT32(1u, idemip_p256_affine(&g_set, x, y));
    g_set.point.y[0] ^= 1u;
    TEST_ASSERT_EQUAL_UINT32(0u, idemip_p256_affine(&g_set, x, y));
}
