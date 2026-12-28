// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The time of the cryptography does not depend on a key or on a message. Each case marks its key and its message as
// secret with support/secret.h, and compares the result with a published value. In the build of IDEMIP_CONSTANT_TIME a
// branch or an address that a secret decides stops the suite. test/constant_time/leak.c proves that the build sees one.
//
// The length of a key and of a message is no secret. MemorySanitizer does not see the time of one instruction, such as
// a multiplication or a division that takes longer for some operands.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/aes_cmac.h"
#include "src/crypto/aead/aes_ccm.h"
#include "src/crypto/aead/aes_gcm.h"
#include "src/crypto/aead/chacha20_poly1305_ssh.h"
#include "src/crypto/asymmetric/dh_group14.h"
#include "src/crypto/asymmetric/ecdh_p256.h"
#include "src/crypto/asymmetric/ecdsa_p256.h"
#include "src/crypto/asymmetric/ed25519.h"
#include "src/crypto/asymmetric/rsa.h"
#include "src/crypto/asymmetric/x25519.h"
#include "src/crypto/cipher/aes_ctr.h"
#include "src/crypto/hash/md4.h"
#include "src/crypto/hash/sha3.h"
#include "src/crypto/hash/sha512.h"
#include "src/crypto/kdf/hkdf.h"
#include "src/crypto/kdf/kdf_counter.h"
#include "src/crypto/pqc/ml_dsa.h"
#include "src/crypto/pqc/ml_kem.h"
#include "src/crypto/pqc/slh_dsa.h"
#include "src/crypto/pqc/sntrup761.h"
#include "src/crypto/random/chacha20_rng.h"
#include "src/crypto/random/hmac_drbg.h"
#include "src/md5.h"
#include "src/sha1.h"
#include "src/sha256.h"

#include "support/hex.h"
#include "support/rfc4231.h"
#include "support/secret.h"
#include <unity.h>

#define SECRET_MAX 256u
#define SET_BYTES 1024u

static embed_u8 g_key[SECRET_MAX];
static embed_u8 g_text[SECRET_MAX];
static embed_u64 g_set[SET_BYTES / 8u];
#define SET ((embed_u8 *)(void *)g_set)

void setUp(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_key, .val = 0, .bytes = EMBED_SIZEOF(g_key));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_text, .val = 0, .bytes = EMBED_SIZEOF(g_text));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_set, .val = 0, .bytes = EMBED_SIZEOF(g_set));
}

void tearDown(void)
{
    // Nothing to release: this suite holds no allocation, only file-scope storage.
}

// A secret copy of a public vector, which keeps no mark on the vector itself.
static const embed_u8 *secret(embed_u8 *copy, const embed_u8 *from, embed_word len)
{
    TEST_ASSERT_TRUE(len <= SECRET_MAX);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = copy, .src = from, .bytes = len);
    secret_mark(copy, len);
    return copy;
}

// The result came from the secret, and it is the published value.
static void expect(const embed_u8 *want, const embed_u8 *got, embed_word len)
{
    TEST_ASSERT_TRUE_MESSAGE(secret_reached(got, len), "the mark of the secret did not reach the result");
    secret_reveal(got, len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, got, len);
}

static const embed_u8 HMAC_TEXT[] = "what do ya want for nothing?";
#define HMAC_TEXT_LEN (EMBED_SIZEOF(HMAC_TEXT) - 1u)
#if IDEMIP_ENABLE_SHA3 || IDEMIP_ENABLE_MD4
static const embed_u8 ABC[3] = {'a', 'b', 'c'};
#endif

// FIPS 197 sec 6.4: "Protecting implementations of the AES algorithm against implementation attacks where applicable
// should be considered." The vectors are those of RFC 4493 sec 4 for 40 and 64 octets, so both subkeys have a case.
void test_the_time_of_aes_cmac_shows_no_secret(void)
{
    static const embed_u8 key[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                                     0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
    static const embed_u8 text[64] = {
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
        0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
        0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11, 0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef,
        0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17, 0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10,
    };
    static const embed_u8 mac40[16] = {0xdf, 0xa6, 0x67, 0x47, 0xde, 0x9a, 0xe6, 0x30,
                                       0x30, 0xca, 0x32, 0x61, 0x14, 0x97, 0xc8, 0x27};
    static const embed_u8 mac64[16] = {0x51, 0xf0, 0xbe, 0xbf, 0x7e, 0x3b, 0x9d, 0x92,
                                       0xfc, 0x49, 0x74, 0x17, 0x79, 0x36, 0x3c, 0xfe};
    aes_cmac.begin(SET, secret(g_key, key, EMBED_SIZEOF(key)));
    aes_cmac.take(SET, secret(g_text, text, EMBED_SIZEOF(text)), 40u);
    expect(mac40, aes_cmac.finish(SET), EMBED_SIZEOF(mac40));
    aes_cmac.begin(SET, g_key);
    aes_cmac.take(SET, g_text, 64u);
    expect(mac64, aes_cmac.finish(SET), EMBED_SIZEOF(mac64));
}

#if IDEMIP_ENABLE_AES_CTR || IDEMIP_ENABLE_AES_GCM || IDEMIP_ENABLE_AES_CCM || IDEMIP_ENABLE_CHACHA20_POLY1305 ||      \
    IDEMIP_ENABLE_HKDF || IDEMIP_ENABLE_KDF_COUNTER || IDEMIP_ENABLE_X25519 || IDEMIP_ENABLE_ED25519
// The octets of a text as a secret.
static embed_word secret_hex(embed_u8 *copy, const char *hex)
{
    const embed_word len = from_hex(copy, hex);
    secret_mark(copy, len);
    return len;
}

static void expect_hex(const char *want, const embed_u8 *got, embed_word len)
{
    embed_u8 octets[SECRET_MAX];
    TEST_ASSERT_EQUAL_UINT(len, from_hex(octets, want));
    expect(octets, got, len);
}
#endif

// SP 800-38A sec F.5.1 and sec F.5.5, the first two blocks of the counter mode with the key of each length.
void test_the_time_of_aes_ctr_shows_no_secret(void)
{
#if IDEMIP_ENABLE_AES_CTR
    static const char *const keys[2] = {"2b7e151628aed2a6abf7158809cf4f3c",
                                        "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"};
    static const char *const sealed[2] = {"874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff",
                                          "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5"};
    for (embed_word row = 0u; row < 2u; row++)
    {
        embed_u8 counter[16];
        from_hex(counter, "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        TEST_ASSERT_TRUE(aes_ctr.key(SET, g_key, secret_hex(g_key, keys[row])));
        const embed_word len = secret_hex(g_text, "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        TEST_ASSERT_TRUE(aes_ctr.crypt(SET, counter, 16u, g_text, g_text, len));
        expect_hex(sealed[row], g_text, len);
    }
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_AES_CTR is 0");
#endif
}

#if IDEMIP_ENABLE_AES_GCM || IDEMIP_ENABLE_AES_CCM
// One record with its key, its associated data and its text as secrets. The seal gives the published value, and the
// open gives the text back. A wrong tag gives a refusal, and only the verdict comes out.
static void expect_record(const AeadNs *mode, const char *key, const char *nonce_text, const char *aad_text,
                          const char *plain, const char *sealed, const char *tag_text)
{
    embed_u8 nonce[13];
    embed_u8 aad[20];
    embed_u8 tag[IDEMIP_AEAD_TAG_LEN];
    TEST_ASSERT_TRUE(mode->key(SET, g_key, secret_hex(g_key, key)));
    const embed_word len = secret_hex(g_text, plain);
    const AeadRecord record = {.nonce = nonce,
                               .nonce_len = from_hex(nonce, nonce_text),
                               .aad = aad,
                               .aad_len = secret_hex(aad, aad_text),
                               .in = g_text,
                               .len = len,
                               .out = g_text};
    TEST_ASSERT_TRUE(mode->seal(SET, &record, tag));
    expect_hex(sealed, g_text, len);
    expect_hex(tag_text, tag, EMBED_SIZEOF(tag));
    TEST_ASSERT_TRUE(mode->open(SET, &record, tag));
    expect_hex(plain, g_text, len);
    tag[15] ^= 1u;
    TEST_ASSERT_FALSE(mode->open(SET, &record, tag));
}
#endif

// The vector of the GCM specification for a key of 256 bits with 60 octets of text and 20 of associated data.
void test_the_time_of_aes_gcm_shows_no_secret(void)
{
#if IDEMIP_ENABLE_AES_GCM
    expect_record(&aes_gcm, "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
                  "cafebabefacedbaddecaf888", "feedfacedeadbeeffeedfacedeadbeefabaddad2",
                  "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                  "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
                  "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
                  "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
                  "76fc6ece0f4e1768cddf8853bb2d551b");
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_AES_GCM is 0");
#endif
}

// The same vector, opened in parts. SP 800-38D sec 7.2 steps 1 to 8.
void test_the_time_of_aes_gcm_in_parts_shows_no_secret(void)
{
#if IDEMIP_ENABLE_AES_GCM
    embed_u8 nonce[12];
    embed_u8 aad[20];
    embed_u8 tag[IDEMIP_AEAD_TAG_LEN];
    const embed_word key_len = secret_hex(g_key, "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
    TEST_ASSERT_TRUE(aes_gcm.key(SET, g_key, key_len));
    AeadRecord record = {.nonce = nonce, .aad = aad};
    record.nonce_len = from_hex(nonce, "cafebabefacedbaddecaf888");
    record.aad_len = secret_hex(aad, "feedfacedeadbeeffeedfacedeadbeefabaddad2");
    for (embed_word wrong = 0u; wrong < 2u; wrong++)
    {
        const embed_word len = secret_hex(g_text, "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
                                                  "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662");
        secret_hex(tag, "76fc6ece0f4e1768cddf8853bb2d551b");
        tag[0] ^= (embed_u8)wrong;
        TEST_ASSERT_TRUE(aes_gcm_parts.begin(SET, &record));
        TEST_ASSERT_TRUE(aes_gcm_parts.take(SET, g_text, 32u));
        TEST_ASSERT_TRUE(aes_gcm_parts.take(SET, g_text + 32, (embed_word)(len - 32u)));
        TEST_ASSERT_EQUAL(wrong == 0u, aes_gcm_parts.check(SET, tag));
        TEST_ASSERT_EQUAL(wrong == 0u, aes_gcm_parts.part(SET, g_text, g_text, 32u));
        TEST_ASSERT_EQUAL(wrong == 0u, aes_gcm_parts.part(SET, g_text + 32, g_text + 32, (embed_word)(len - 32u)));
        expect_hex(wrong == 0u ? "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                                 "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
                               : "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
                                 "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
                   g_text, len);
    }
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_AES_GCM is 0");
#endif
}

// SP 800-38C sec C.3, with the tag of 128 bits.
void test_the_time_of_aes_ccm_shows_no_secret(void)
{
#if IDEMIP_ENABLE_AES_CCM
    expect_record(&aes_ccm, "404142434445464748494a4b4c4d4e4f", "101112131415161718191a1b",
                  "000102030405060708090a0b0c0d0e0f10111213", "202122232425262728292a2b2c2d2e2f3031323334353637",
                  "e3b201a9f5b71a7a9b1ceaeccd97e70b6176aad9a4428aa5", "c87ae488918de93f17dd3e4934347f44");
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_AES_CCM is 0");
#endif
}

// RFC 8439 sec A.1 test vector 1, the first block of the key stream for a key of zeros.
void test_the_time_of_chacha20_shows_no_secret(void)
{
#if IDEMIP_ENABLE_CHACHA20_POLY1305
    static const embed_u8 nonce[IDEMIP_CHACHA20_NONCE_LEN] = {0u};
    secret_mark(g_key, IDEMIP_CHACHA20_KEY_LEN);
    secret_mark(g_text, IDEMIP_CHACHA20_BLOCK);
    TEST_ASSERT_TRUE(chacha20.key(SET, g_key, nonce, EMBED_SIZEOF(nonce)));
    TEST_ASSERT_TRUE(chacha20.crypt(SET, 0u, g_text, g_text, IDEMIP_CHACHA20_BLOCK));
    expect_hex("76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7"
               "da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586",
               g_text, IDEMIP_CHACHA20_BLOCK);
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_CHACHA20_POLY1305 is 0");
#endif
}

// RFC 8439 sec 2.5.2.
void test_the_time_of_poly1305_shows_no_secret(void)
{
#if IDEMIP_ENABLE_CHACHA20_POLY1305
    TEST_ASSERT_EQUAL_UINT(IDEMIP_POLY1305_KEY_LEN,
                           secret_hex(g_key, "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"));
    poly1305.begin(SET, g_key);
    poly1305.take(SET, g_text,
                  secret_hex(g_text, "43727970746f6772617068696320466f72756d2052657365617263682047726f7570"));
    expect_hex("a8061dc1305136c6c22b8baf0c0127a9", poly1305.finish(SET), IDEMIP_POLY1305_LEN);
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_CHACHA20_POLY1305 is 0");
#endif
}

// A packet of OpenSSH, with its length field. The open gives the text of the seal, and only the verdict and the length
// come out.
void test_the_time_of_an_openssh_packet_shows_no_secret(void)
{
#if IDEMIP_ENABLE_CHACHA20_POLY1305
    static const embed_u8 packet[24] = {0u, 0u, 0u, 20u, 1u, 2u, 3u};
    embed_u8 sealed[EMBED_SIZEOF(packet) + IDEMIP_POLY1305_LEN];
    secret_mark(g_key, IDEMIP_CHACHA20_POLY1305_SSH_KEY_LEN);
    chacha20_poly1305_ssh.seal(SET, g_key, 7u, secret(g_text, packet, EMBED_SIZEOF(packet)), sealed,
                               EMBED_SIZEOF(packet));
    TEST_ASSERT_TRUE(secret_reached(sealed, EMBED_SIZEOF(sealed)));
    secret_reveal(sealed, EMBED_SIZEOF(sealed));
    const embed_u32 length = chacha20_poly1305_ssh.length(SET, g_key, 7u, sealed);
    secret_reveal(&length, EMBED_SIZEOF(length));
    TEST_ASSERT_EQUAL_UINT32(20u, length);
    TEST_ASSERT_TRUE(chacha20_poly1305_ssh.open(SET, g_key, 7u, sealed, g_text, EMBED_SIZEOF(packet)));
    expect(packet, g_text, EMBED_SIZEOF(packet));
    sealed[0] ^= 1u;
    TEST_ASSERT_FALSE(chacha20_poly1305_ssh.open(SET, g_key, 7u, sealed, g_text, EMBED_SIZEOF(packet)));
    for (embed_word wrong = 0u; wrong < 2u; wrong++)
    {
        sealed[0] ^= 1u;
        chacha20_poly1305_ssh.begin(SET, g_key, 7u, sealed);
        TEST_ASSERT_TRUE(chacha20_poly1305_ssh.take(SET, sealed + 4, EMBED_SIZEOF(packet) - 4u));
        TEST_ASSERT_EQUAL(wrong == 0u, chacha20_poly1305_ssh.check(SET, sealed + EMBED_SIZEOF(packet)));
        TEST_ASSERT_EQUAL(wrong == 0u, chacha20_poly1305_ssh.part(SET, sealed + 4, g_text, EMBED_SIZEOF(packet) - 4u));
        if (wrong == 0u)
        {
            expect(packet + 4, g_text, EMBED_SIZEOF(packet) - 4u);
        }
        // a refusal writes nothing, so the text of the first turn stays
        TEST_ASSERT_EQUAL_HEX8_ARRAY(packet + 4, g_text, EMBED_SIZEOF(packet) - 4u);
    }
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_CHACHA20_POLY1305 is 0");
#endif
}

// RFC 5869 sec A.1.
void test_the_time_of_hkdf_shows_no_secret(void)
{
#if IDEMIP_ENABLE_HKDF
    embed_u8 salt[13];
    embed_u8 info[10];
    embed_u8 prk[IDEMIP_SHA256_LEN];
    embed_u8 okm[42];
    const embed_word salt_len = from_hex(salt, "000102030405060708090a0b0c");
    const embed_word info_len = from_hex(info, "f0f1f2f3f4f5f6f7f8f9");
    const embed_word len = secret_hex(g_key, "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    TEST_ASSERT_TRUE(hkdf.extract(SET, EMBED_SIZEOF(prk), salt, salt_len, g_key, len, prk));
    TEST_ASSERT_TRUE(hkdf.expand(SET, EMBED_SIZEOF(prk), prk, info, info_len, okm, EMBED_SIZEOF(okm)));
    expect_hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5", prk, EMBED_SIZEOF(prk));
    expect_hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", okm,
               EMBED_SIZEOF(okm));
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_HKDF is 0");
#endif
}

// SP 800-108 sec 4.1. The first block is the HMAC of the counter 1 and the fixed input data.
void test_the_time_of_the_counter_kdf_shows_no_secret(void)
{
#if IDEMIP_ENABLE_KDF_COUNTER
    static const embed_u8 text[7] = {0u, 0u, 0u, 1u, 'k', 'd', 'f'};
    embed_u8 want[IDEMIP_SHA256_LEN];
    embed_u8 out[IDEMIP_SHA256_LEN];
    sha256.hmac_begin(SET, g_key, 32u);
    sha256.take(SET, text, EMBED_SIZEOF(text));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = want, .src = sha256.hmac_finish(SET), .bytes = EMBED_SIZEOF(want));
    secret_mark(g_key, 32u);
    TEST_ASSERT_TRUE(kdf_counter.derive(SET, g_key, 32u, text + 4, 3u, out, EMBED_SIZEOF(out)));
    expect(want, out, EMBED_SIZEOF(out));
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_KDF_COUNTER is 0");
#endif
}

#if IDEMIP_ENABLE_HMAC_DRBG || IDEMIP_ENABLE_CHACHA20_RNG || IDEMIP_ENABLE_RSA || IDEMIP_ENABLE_ECDH_P256 ||           \
    IDEMIP_ENABLE_ML_KEM || IDEMIP_ENABLE_ML_DSA || IDEMIP_ENABLE_SLH_DSA || IDEMIP_ENABLE_SNTRUP761
static embed_u32 g_noise;
static embed_bool g_noise_secret;

// An xorshift generator in place of the noise and of the platform. Its octets have the mark where the case wants it.
static embed_bool noise(embed_u8 *out, embed_word len)
{
    for (embed_word at = 0u; at < len; at++)
    {
        g_noise ^= g_noise << 13;
        g_noise ^= g_noise >> 17;
        g_noise ^= g_noise << 5;
        out[at] = (embed_u8)(g_noise >> 24);
    }
    if (g_noise_secret)
    {
        secret_mark(out, len);
    }
    return EMBED_TRUE;
}

static void noise_begin(embed_bool is_secret)
{
    g_noise = 0x9E3779B9u;
    g_noise_secret = is_secret;
}
#endif

// SP 800-90A sec 7.1: "The entropy input and the seed shall be kept secret." The noise is a secret from the source on.
// The two health tests and the generator give the octets that public noise gives.
void test_the_time_of_the_drbg_shows_no_secret(void)
{
#if IDEMIP_ENABLE_HMAC_DRBG
    static embed_u64 drbg[(IDEMIP_HMAC_DRBG_WORK_BYTES + 7u) / 8u];
    embed_u8 *const work = (embed_u8 *)(void *)drbg;
    embed_u8 want[100];
    embed_u8 out[100];
    noise_begin(EMBED_FALSE);
    entropy_source.begin(SET, noise);
    hmac_drbg.begin(work, EMBED_NULL, 0u);
    TEST_ASSERT_TRUE(hmac_drbg.draw(work, SET, want, EMBED_SIZEOF(want)));
    noise_begin(EMBED_TRUE);
    entropy_source.begin(SET, noise);
    hmac_drbg.begin(work, EMBED_NULL, 0u);
    TEST_ASSERT_TRUE(hmac_drbg.draw(work, SET, out, EMBED_SIZEOF(out)));
    expect(want, out, EMBED_SIZEOF(out));
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_HMAC_DRBG is 0");
#endif
}

// The key of the platform is a secret, and the octets of the first and of the second call come from it.
void test_the_time_of_the_chacha20_generator_shows_no_secret(void)
{
#if IDEMIP_ENABLE_CHACHA20_RNG
    embed_u8 want[2][70];
    embed_u8 out[2][70];
    noise_begin(EMBED_FALSE);
    chacha20_rng.begin(SET, noise);
    TEST_ASSERT_TRUE(chacha20_rng.fill(SET, want[0], EMBED_SIZEOF(want[0])));
    TEST_ASSERT_TRUE(chacha20_rng.fill(SET, want[1], EMBED_SIZEOF(want[1])));
    noise_begin(EMBED_TRUE);
    chacha20_rng.begin(SET, noise);
    TEST_ASSERT_TRUE(chacha20_rng.fill(SET, out[0], EMBED_SIZEOF(out[0])));
    TEST_ASSERT_TRUE(chacha20_rng.fill(SET, out[1], EMBED_SIZEOF(out[1])));
    expect(want[0], out[0], EMBED_SIZEOF(out[0]));
    expect(want[1], out[1], EMBED_SIZEOF(out[1]));
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_CHACHA20_RNG is 0");
#endif
}

// RFC 7748 sec 5.2, the first vector, and sec 6.1, the public key of Alice. The number of the other side is public.
void test_the_time_of_x25519_shows_no_secret(void)
{
#if IDEMIP_ENABLE_X25519
    embed_u8 point[IDEMIP_X25519_LEN];
    embed_u8 out[IDEMIP_X25519_LEN];
    from_hex(point, "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    (void)secret_hex(g_key, "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    TEST_ASSERT_TRUE(x25519.shared(SET, g_key, point, out));
    expect_hex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552", out, EMBED_SIZEOF(out));
    (void)secret_hex(g_key, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    x25519.public_key(SET, g_key, out);
    expect_hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", out, EMBED_SIZEOF(out));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = point, .val = 0, .bytes = EMBED_SIZEOF(point));
    TEST_ASSERT_FALSE(x25519.shared(SET, g_key, point, out));
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_X25519 is 0");
#endif
}

// FIPS 186-5 sec 7.1: "Care must be taken to protect implementations against attacks, such as side-channel attacks and
// fault attacks".
//
// RFC 8032 sec 7.1 TEST 2. The seed and the message are secrets.
void test_the_time_of_an_ed25519_signature_shows_no_secret(void)
{
#if IDEMIP_ENABLE_ED25519
    static embed_u64 words[(IDEMIP_ED25519_WORK_BYTES + 7u) / 8u];
    embed_u8 *const work = (embed_u8 *)(void *)words;
    embed_u8 out[64];
    (void)secret_hex(g_key, "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    ed25519.public_key(work, g_key, out);
    expect_hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", out, IDEMIP_ED25519_KEY_LEN);
    ed25519.sign(work, g_key, g_text, secret_hex(g_text, "72"), out);
    expect_hex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
               "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
               out, EMBED_SIZEOF(out));
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_ED25519 is 0");
#endif
}

// RFC 4253 sec 8. The secret number gives the same numbers with the mark and with no mark.
void test_the_time_of_dh_group14_shows_no_secret(void)
{
#if IDEMIP_ENABLE_DH_GROUP14
    static embed_u64 words[(IDEMIP_DH_GROUP14_WORK_BYTES + 7u) / 8u];
    static embed_u8 want[2][IDEMIP_DH_GROUP14_LEN];
    static embed_u8 out[IDEMIP_DH_GROUP14_LEN];
    embed_u8 *const work = (embed_u8 *)(void *)words;
    for (embed_word at = 0u; at < 32u; at++)
    {
        g_key[at] = (embed_u8)((at * 7u) + 1u);
    }
    TEST_ASSERT_TRUE(dh_group14.public_key(work, g_key, 32u, want[0]));
    TEST_ASSERT_TRUE(dh_group14.shared(work, g_key, 32u, want[0], want[1]));
    secret_mark(g_key, 32u);
    TEST_ASSERT_TRUE(dh_group14.public_key(work, g_key, 32u, out));
    expect(want[0], out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(dh_group14.shared(work, g_key, 32u, want[0], out));
    expect(want[1], out, EMBED_SIZEOF(out));
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_DH_GROUP14 is 0");
#endif
}

// The key pair comes from the noise, and the common number of the key pair with its own point is the other result.
void test_the_time_of_ecdh_p256_shows_no_secret(void)
{
#if IDEMIP_ENABLE_ECDH_P256
    static embed_u64 words[(IDEMIP_ECDH_P256_WORK_BYTES + 7u) / 8u];
    embed_u8 *const work = (embed_u8 *)(void *)words;
    embed_u8 want[2][IDEMIP_P256_PUBLIC_LEN];
    embed_u8 out[IDEMIP_P256_PUBLIC_LEN];
    noise_begin(EMBED_FALSE);
    TEST_ASSERT_TRUE(ecdh_p256.generate(work, noise, g_key, want[0]));
    TEST_ASSERT_TRUE(ecdh_p256.shared(work, g_key, want[0], want[1]));
    noise_begin(EMBED_TRUE);
    TEST_ASSERT_TRUE(ecdh_p256.generate(work, noise, g_key, out));
    expect(want[0] + 1, out + 1, 64u);
    TEST_ASSERT_TRUE(ecdh_p256.public_key(work, g_key, out));
    expect(want[0] + 1, out + 1, 64u);
    TEST_ASSERT_TRUE(ecdh_p256.shared(work, g_key, want[0], out));
    expect(want[1], out, IDEMIP_ECDH_P256_LEN);
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_ECDH_P256 is 0");
#endif
}

// RFC 6979 sec 4: "implementations SHOULD use defensive measures to avoid leaking the private key through a side
// channel."
//
// RFC 6979 sec A.2.5, SHA-256 and the message "sample".
void test_the_time_of_an_ecdsa_signature_shows_no_secret(void)
{
#if IDEMIP_ENABLE_ECDSA_P256
    static embed_u64 words[(IDEMIP_ECDSA_P256_WORK_BYTES + 7u) / 8u];
    embed_u8 *const work = (embed_u8 *)(void *)words;
    embed_u8 out[64];
    (void)secret_hex(g_key, "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
    TEST_ASSERT_TRUE(ecdsa_p256.sign(work, g_key, g_text, secret_hex(g_text, "73616d706c65"), out));
    expect_hex("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
               "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
               out, EMBED_SIZEOF(out));
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_ECDSA_P256 is 0");
#endif
}

// The first key of test_rsa. The private exponent, the message and the salt are secrets, and the modulus is public.
void test_the_time_of_an_rsa_signature_shows_no_secret(void)
{
#if IDEMIP_ENABLE_RSA
    static embed_u64 words[(IDEMIP_RSA_SIGN_BYTES + 7u) / 8u];
    static embed_u8 want[2][256];
    static embed_u8 out[256];
    embed_u8 *const work = (embed_u8 *)(void *)words;
    embed_u8 modulus[256];
    from_hex(modulus,
             "e193a065280fdb665d2d24d09284c1c3755b9929d952e98c24531c1978bc4102323e6f6d14c0a74e22833002e584da4453ef"
             "a212772abe782ae3ac97ec466825cf60303ef31ab48682e3cd625eae3dcf475319cc10f1f3e76ee474a8bfef5568643f08f9"
             "d690308b5894db1f2c734090e0c82cd9aea7fd60a3827e7beaa8268d02a8cf79381138460f7098ae3bc65eaf4757aac4983e"
             "dee0753238eb2d388fb6f3a264a17f550ab6d9d58372695af969345cebfa1dcc0f2235f0220a6ea6d58ae497dcd76bc24985"
             "f8a7c4991c9a88c176f7e106d6d9fe634338e10168e71baea3af6824bd936155215a1952cfa367d8156a355a7ed2184d2000"
             "507dd58b216f");
    from_hex(g_key,
             "2df904c4e8f3c65ea7d9b5f98e0ae16480ec009c9f4e7f0b9131a0f5edfdcbeff32677560f572e21c5f5df988f8752667f86"
             "c48ca7ddbdc0c6d8ecc96f9d6fc758eabd1a6f383f97746091f09ce43cf39c112b1e444bd34e14f3197574dc8597076b335c"
             "9ba67a4643f0de718d8115a51132aab5589ba30f8973646cc3c7ae4747cfc2a6e5e44bdcc663436c60b0ef29b3e03b736abc"
             "e75328a2714e375162b8fd00909e745416ade1d9b8f8983bb0b23336bcf9baaa8831e8ac37cc8c9cd772fdfe2e805bb90344"
             "74b1f528618ce72964ae027ff2b38d8b17e63f44aea277ce97b1314c377ad62ca1f267ff57d27fc2418a6786f5b677297d8f"
             "0a5c89328961");
    const RsaKey key = {.modulus = modulus, .modulus_len = 256u, .exponent = g_key, .exponent_len = 256u};
    const RsaMessage message = {.text = g_text, .len = 20u, .digest = IDEMIP_SHA256_LEN};
    noise_begin(EMBED_FALSE);
    TEST_ASSERT_TRUE(rsa.pkcs1_sign(work, &key, &message, want[0]));
    TEST_ASSERT_TRUE(rsa.pss_sign(work, &key, &message, noise, want[1]));
    noise_begin(EMBED_TRUE);
    secret_mark(g_key, 256u);
    secret_mark(g_text, message.len);
    TEST_ASSERT_TRUE(rsa.pkcs1_sign(work, &key, &message, out));
    expect(want[0], out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(rsa.pss_sign(work, &key, &message, noise, out));
    expect(want[1], out, EMBED_SIZEOF(out));
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_RSA is 0");
#endif
}

// FIPS 203: a key pair, a secret for it, and the two results of the decapsulation. The public key in the private key is
// no secret. The time does not show which ciphertext was not good.
void test_the_time_of_ml_kem_shows_no_secret(void)
{
#if IDEMIP_ENABLE_ML_KEM
    static embed_u64 words[(IDEMIP_ML_KEM_WORK_BYTES + 7u) / 8u];
    static embed_u8 key[2][IDEMIP_ML_KEM_PUBLIC_LEN];
    static embed_u8 pair[2][IDEMIP_ML_KEM_SECRET_LEN];
    static embed_u8 cipher[2][IDEMIP_ML_KEM_CIPHER_LEN];
    static embed_u8 room[IDEMIP_ML_KEM_CHECK_BYTES];
    embed_u8 *const work = (embed_u8 *)(void *)words;
    const embed_word own = IDEMIP_ML_KEM_SECRET_LEN - IDEMIP_ML_KEM_PUBLIC_LEN - 64u;
    embed_u8 want[IDEMIP_ML_KEM_SHARED_LEN];
    embed_u8 out[IDEMIP_ML_KEM_SHARED_LEN];
    noise_begin(EMBED_FALSE);
    TEST_ASSERT_TRUE(ml_kem.generate(work, noise, key[0], pair[0]));
    TEST_ASSERT_TRUE(ml_kem.encaps(work, noise, key[0], EMBED_SIZEOF(key[0]), cipher[0], want));
    noise_begin(EMBED_TRUE);
    TEST_ASSERT_TRUE(ml_kem.generate(work, noise, key[1], pair[1]));
    expect(key[0], key[1], EMBED_SIZEOF(key[0]));
    secret_reveal(pair[1] + own, IDEMIP_ML_KEM_PUBLIC_LEN + 32u);
    TEST_ASSERT_TRUE(ml_kem.encaps(work, noise, key[1], EMBED_SIZEOF(key[1]), cipher[1], out));
    expect(cipher[0], cipher[1], EMBED_SIZEOF(cipher[0]));
    expect(want, out, EMBED_SIZEOF(want));
    TEST_ASSERT_TRUE(ml_kem.decaps(work, pair[1], EMBED_SIZEOF(pair[1]), cipher[1], EMBED_SIZEOF(cipher[1]), out));
    expect(want, out, EMBED_SIZEOF(want));
    TEST_ASSERT_TRUE(ml_kem.check(work, noise, key[1], EMBED_SIZEOF(key[1]), pair[1], EMBED_SIZEOF(pair[1]), room));
    cipher[1][0] ^= 1u;
    TEST_ASSERT_TRUE(ml_kem.decaps(work, pair[0], EMBED_SIZEOF(pair[0]), cipher[1], EMBED_SIZEOF(cipher[1]), want));
    TEST_ASSERT_TRUE(ml_kem.decaps(work, pair[1], EMBED_SIZEOF(pair[1]), cipher[1], EMBED_SIZEOF(cipher[1]), out));
    expect(want, out, EMBED_SIZEOF(want));
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_ML_KEM is 0");
#endif
}

// A key pair, a secret for it, and the two results of the decapsulation. The public key in the private key is no
// secret.
void test_the_time_of_sntrup761_shows_no_secret(void)
{
#if IDEMIP_ENABLE_SNTRUP761
    static embed_u64 words[(IDEMIP_SNTRUP761_WORK_BYTES + 7u) / 8u];
    static embed_u8 key[2][IDEMIP_SNTRUP761_PUBLIC_LEN];
    static embed_u8 pair[2][IDEMIP_SNTRUP761_SECRET_LEN];
    static embed_u8 cipher[2][IDEMIP_SNTRUP761_CIPHER_LEN];
    embed_u8 *const work = (embed_u8 *)(void *)words;
    embed_u8 want[IDEMIP_SNTRUP761_SHARED_LEN];
    embed_u8 out[IDEMIP_SNTRUP761_SHARED_LEN];
    noise_begin(EMBED_FALSE);
    TEST_ASSERT_TRUE(sntrup761.generate(work, noise, key[0], pair[0]));
    TEST_ASSERT_TRUE(sntrup761.encaps(work, noise, key[0], EMBED_SIZEOF(key[0]), cipher[0], want));
    noise_begin(EMBED_TRUE);
    TEST_ASSERT_TRUE(sntrup761.generate(work, noise, key[1], pair[1]));
    expect(key[0], key[1], EMBED_SIZEOF(key[0]));
    // Two small polynomials of 191 octets are in front of the public key.
    secret_reveal(pair[1] + 382u, IDEMIP_SNTRUP761_PUBLIC_LEN);
    TEST_ASSERT_TRUE(sntrup761.encaps(work, noise, key[1], EMBED_SIZEOF(key[1]), cipher[1], out));
    expect(cipher[0], cipher[1], EMBED_SIZEOF(cipher[0]));
    expect(want, out, EMBED_SIZEOF(want));
    TEST_ASSERT_TRUE(sntrup761.decaps(work, pair[1], EMBED_SIZEOF(pair[1]), cipher[1], EMBED_SIZEOF(cipher[1]), out));
    expect(want, out, EMBED_SIZEOF(want));
    cipher[1][0] ^= 1u;
    TEST_ASSERT_TRUE(sntrup761.decaps(work, pair[0], EMBED_SIZEOF(pair[0]), cipher[1], EMBED_SIZEOF(cipher[1]), want));
    TEST_ASSERT_TRUE(sntrup761.decaps(work, pair[1], EMBED_SIZEOF(pair[1]), cipher[1], EMBED_SIZEOF(cipher[1]), out));
    expect(want, out, EMBED_SIZEOF(want));
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_SNTRUP761 is 0");
#endif
}

// FIPS 204: a key pair, its check and a signature, for the two sizes of a secret coefficient. The time shows the count
// of the attempts, and the signature has the last one alone.
void test_the_time_of_an_ml_dsa_signature_shows_no_secret(void)
{
#if IDEMIP_ENABLE_ML_DSA
    static embed_u64 words[(IDEMIP_ML_DSA_WORK_BYTES + 7u) / 8u];
    static embed_u8 key[2][IDEMIP_ML_DSA_65_PUBLIC_LEN];
    static embed_u8 pair[2][IDEMIP_ML_DSA_65_SECRET_LEN];
    static embed_u8 signature[2][IDEMIP_ML_DSA_65_SIGNATURE_LEN];
    embed_u8 *const work = (embed_u8 *)(void *)words;
    const MlDsaMessage message = {.octets = g_text, .len = 32u, .form = IDEMIP_ML_DSA_PURE};
    for (embed_u32 set = IDEMIP_ML_DSA_44; set <= IDEMIP_ML_DSA_65; set++)
    {
        const MlDsaSizes *const sizes = ml_dsa.sizes(set);
        secret_reveal(g_text, 32u);
        noise_begin(EMBED_FALSE);
        TEST_ASSERT_TRUE(ml_dsa.generate(work, set, noise, key[0], pair[0], EMBED_NULL));
        TEST_ASSERT_TRUE(ml_dsa.sign(work, set, noise, pair[0], sizes->secret_len, &message, signature[0]));
        noise_begin(EMBED_TRUE);
        secret_mark(g_text, 32u);
        TEST_ASSERT_TRUE(ml_dsa.generate(work, set, noise, key[1], pair[1], EMBED_NULL));
        expect(key[0], key[1], sizes->public_len);
        TEST_ASSERT_TRUE(ml_dsa.sign(work, set, noise, pair[1], sizes->secret_len, &message, signature[1]));
        expect(signature[0], signature[1], sizes->signature_len);
        TEST_ASSERT_TRUE(ml_dsa.check(work, set, pair[1], sizes->secret_len, key[1]));
        expect(key[0], key[1], sizes->public_len);
    }
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_ML_DSA is 0");
#endif
}

// FIPS 205: a key pair, its check and a signature, for the two families of hashes. The digest and the roots are public,
// because a verification makes them from the signature.
void test_the_time_of_an_slh_dsa_signature_shows_no_secret(void)
{
#if IDEMIP_ENABLE_SLH_DSA
    static const embed_u32 sets[2] = {IDEMIP_SLH_DSA_SHA2_128F, IDEMIP_SLH_DSA_SHAKE_128F};
    static embed_u64 words[(IDEMIP_SLH_DSA_WORK_BYTES + 7u) / 8u];
    static embed_u8 signature[2][17088];
    embed_u8 *const work = (embed_u8 *)(void *)words;
    const SlhDsaMessage message = {.octets = g_text, .len = 32u, .form = IDEMIP_SLH_DSA_PURE};
    for (embed_u32 row = 0u; row < 2u; row++)
    {
        const SlhDsaSizes *const sizes = slh_dsa.sizes(sets[row]);
        embed_u8 key[2][32];
        embed_u8 pair[2][64];
        TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(signature[0]), sizes->signature_len);
        secret_reveal(g_text, 32u);
        noise_begin(EMBED_FALSE);
        TEST_ASSERT_TRUE(slh_dsa.generate(work, sets[row], noise, key[0], pair[0]));
        TEST_ASSERT_TRUE(slh_dsa.sign(work, sets[row], noise, pair[0], EMBED_SIZEOF(pair[0]), &message, signature[0]));
        noise_begin(EMBED_TRUE);
        secret_mark(g_text, 32u);
        TEST_ASSERT_TRUE(slh_dsa.generate(work, sets[row], noise, key[1], pair[1]));
        expect(key[0], key[1], EMBED_SIZEOF(key[0]));
        TEST_ASSERT_TRUE(slh_dsa.sign(work, sets[row], noise, pair[1], EMBED_SIZEOF(pair[1]), &message, signature[1]));
        expect(signature[0], signature[1], EMBED_SIZEOF(signature[0]));
        TEST_ASSERT_TRUE(slh_dsa.check(work, sets[row], pair[1], EMBED_SIZEOF(pair[1])));
    }
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_SLH_DSA is 0");
#endif
}

// RFC 2202 sec 2, test case 2 of HMAC-MD5.
void test_the_time_of_hmac_md5_shows_no_secret(void)
{
    static const embed_u8 mac[IDEMIP_MD5_LEN] = {0x75, 0x0c, 0x78, 0x3e, 0x6a, 0xb0, 0xb5, 0x03,
                                                 0xea, 0xa8, 0x6e, 0x31, 0x0a, 0x5d, 0xb7, 0x38};
    md5.hmac_begin(SET, secret(g_key, HMAC2_KEY, EMBED_SIZEOF(HMAC2_KEY)), EMBED_SIZEOF(HMAC2_KEY));
    md5.take(SET, secret(g_text, HMAC_TEXT, HMAC_TEXT_LEN), HMAC_TEXT_LEN);
    expect(mac, md5.hmac_finish(SET), EMBED_SIZEOF(mac));
}

// RFC 2202 sec 3, test case 2 of HMAC-SHA-1.
void test_the_time_of_hmac_sha1_shows_no_secret(void)
{
    static const embed_u8 mac[IDEMIP_SHA1_LEN] = {0xef, 0xfc, 0xdf, 0x6a, 0xe5, 0xeb, 0x2f, 0xa2, 0xd2, 0x74,
                                                  0x16, 0xd5, 0xf1, 0x84, 0xdf, 0x9c, 0x25, 0x9a, 0x7c, 0x79};
    sha1.hmac_begin(SET, secret(g_key, HMAC2_KEY, EMBED_SIZEOF(HMAC2_KEY)), EMBED_SIZEOF(HMAC2_KEY));
    sha1.take(SET, secret(g_text, HMAC_TEXT, HMAC_TEXT_LEN), HMAC_TEXT_LEN);
    expect(mac, sha1.hmac_finish(SET), EMBED_SIZEOF(mac));
}

// The cases of RFC 4231, which include a key longer than the block of each hash.
void test_the_time_of_hmac_sha2_shows_no_secret(void)
{
    for (embed_word i = 0u; i < EMBED_SIZEOF(HMAC_CASES) / EMBED_SIZEOF(HMAC_CASES[0]); i++)
    {
        const HmacCase *const one = &HMAC_CASES[i];
        const embed_u8 *const key = secret(g_key, one->key, one->key_len);
        const embed_u8 *const text = secret(g_text, one->text, one->text_len);
        sha256.hmac_begin(SET, key, one->key_len);
        sha256.take(SET, text, one->text_len);
        expect(one->mac_sha256, sha256.hmac_finish(SET), one->cut ? one->cut : IDEMIP_SHA256_LEN);
#if IDEMIP_ENABLE_SHA512
        sha512.hmac_begin384(SET, key, one->key_len);
        sha512.take(SET, text, one->text_len);
        expect(one->mac_sha384, sha512.hmac_finish(SET), one->cut ? one->cut : IDEMIP_SHA384_LEN);
        sha512.hmac_begin(SET, key, one->key_len);
        sha512.take(SET, text, one->text_len);
        expect(one->mac_sha512, sha512.hmac_finish(SET), one->cut ? one->cut : IDEMIP_SHA512_LEN);
#endif
    }
}

// SHA3-256 of "abc", from the example values of NIST, and the first 32 octets of SHAKE128 of the same message.
void test_the_time_of_the_sponge_shows_no_secret(void)
{
#if IDEMIP_ENABLE_SHA3
    static const embed_u8 digest[IDEMIP_SHA3_256_LEN] = {
        0x3a, 0x98, 0x5d, 0xa7, 0x4f, 0xe2, 0x25, 0xb2, 0x04, 0x5c, 0x17, 0x2d, 0x6b, 0xd3, 0x90, 0xbd,
        0x85, 0x5f, 0x08, 0x6e, 0x3e, 0x9d, 0x52, 0x5b, 0x46, 0xbf, 0xe2, 0x45, 0x11, 0x43, 0x15, 0x32,
    };
    static const embed_u8 output[32] = {
        0x58, 0x81, 0x09, 0x2d, 0xd8, 0x18, 0xbf, 0x5c, 0xf8, 0xa3, 0xdd, 0xb7, 0x93, 0xfb, 0xcb, 0xa7,
        0x40, 0x97, 0xd5, 0xc5, 0x26, 0xa6, 0xd3, 0x5f, 0x97, 0xb8, 0x33, 0x51, 0x94, 0x0f, 0x2c, 0xc8,
    };
    embed_u8 out[32];
    const embed_u8 *const text = secret(g_text, ABC, EMBED_SIZEOF(ABC));
    TEST_ASSERT_TRUE(sha3.digest(SET, text, EMBED_SIZEOF(ABC), out, EMBED_SIZEOF(digest)));
    expect(digest, out, EMBED_SIZEOF(digest));
    TEST_ASSERT_TRUE(sha3.xof(SET, IDEMIP_SHAKE128_RATE, text, EMBED_SIZEOF(ABC), out, EMBED_SIZEOF(out)));
    expect(output, out, EMBED_SIZEOF(output));
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_SHA3 is 0");
#endif
}

// RFC 1320 Appendix A.5: "MD4 (\"abc\") = a448017aaf21d8525fc10ae87aa6729d".
void test_the_time_of_md4_shows_no_secret(void)
{
#if IDEMIP_ENABLE_MD4
    static const embed_u8 digest[IDEMIP_MD4_LEN] = {0xa4, 0x48, 0x01, 0x7a, 0xaf, 0x21, 0xd8, 0x52,
                                                    0x5f, 0xc1, 0x0a, 0xe8, 0x7a, 0xa6, 0x72, 0x9d};
    md4.begin(SET);
    md4.take(SET, secret(g_text, ABC, EMBED_SIZEOF(ABC)), EMBED_SIZEOF(ABC));
    expect(digest, md4.finish(SET), EMBED_SIZEOF(digest));
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_MD4 is 0");
#endif
}

// TCP-AO and TCP Fast Open compare a MAC with span.eq. The time does not show which octet differs, and only the verdict
// comes out. The lengths put a part of the MAC in whole words and a part behind them.
void test_the_time_of_a_compare_shows_no_secret(void)
{
    for (embed_word len = 1u; len <= 20u; len++)
    {
        for (embed_word at = 0u; at <= len; at++)
        {
            setUp();
            // The place len is past the span, so the two spans are equal there.
            g_text[at] = 0x80u;
            secret_mark(g_key, EMBED_SIZEOF(g_key));
            secret_mark(g_text, EMBED_SIZEOF(g_text));
            embed_bool same = span.eq(g_key, g_text, len);
            TEST_ASSERT_TRUE(secret_reached(&same, EMBED_SIZEOF(same)));
            secret_reveal(&same, EMBED_SIZEOF(same));
            TEST_ASSERT_EQUAL_INT((at == len) ? EMBED_TRUE : EMBED_FALSE, same);
        }
    }
}
