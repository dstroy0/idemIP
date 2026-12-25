// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Diffie-Hellman in group 14, RFC 3526 sec 3. The prime comes from the text of the RFC and plain integers give the
// numbers.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/crypto/asymmetric/dh_group14.h"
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

// The working set, on eight octets so its words are aligned.
static uint64_t g_words[(IDEMIP_DH_GROUP14_WORK_BYTES + 7u) / 8u];
#define WORK ((uint8_t *)(void *)g_words)

#define LEN IDEMIP_DH_GROUP14_LEN

typedef struct
{
    const char *secret;
    const char *peer;
    const char *public_hash;
    const char *shared_hash;
} Row;

static const Row ROWS[6] = {
    {"3c2ebbce86f0ce2ea6ec39c1c15521b1b3dca50a9daa37e51b591d77",
     "54eb0d9a259bb2712a272ba4c80ac390a726347c3ec267840feec52597d23e34d6300f1f38e3bdc31544772dc2b8921362fc"
     "a871444e41244c8a720ab2acafbe5632bd12fbeeaf2ef24472b7cb502bdcae7df2a5e20bc1ab32e2695bb8ab079ee91a5490"
     "8c50b4f46a07afe38697ac5076d2d2f9070a6c9c8aaba9486f0b67b597e52ce7ebe957d308f2d09b4f39e1ad7ec296be5cdd"
     "6ba1292d7c4feec6477606ff32b1c69c94ad12cd2059af7524b39ca1180dea9bde64dddf685132325b0e08e5d078c9c92afb"
     "e49cfcbcd54447aab44fea2033524777407abed0ebcace15525c619cb66935c2ed11a105ea473c0bf172f7a53325f4949dce"
     "6aefd58fc8d2",
     "9fe95b821846987b12cefaa433ab471df80da9aea3799cc6692a08cc2f013291",
     "ce41e4dfbe6f7142c365c524355f3681e85293baf5a94142d3792489b734d71b"},
    {"0793dbcae8af30f7c70b53bf64d0b50f658c6762df7142dcaf29e6f877744cca",
     "9fbbb8aa77ba2b6180c4d8f4c07022e9b8e82a5682e6269c6f1475c2e5dc02a8e2bbee0e65aaf6d2d9e84499b47a50457499"
     "d8d4e72f2a5c8f0308992a0a167d9026fb70ad5e95645ba25b76e0418f1986c11fd2f7e7ea99a17072d527f02acef22d5416"
     "80b55ae60909a3c456abf1c8b8991b3873cad77a82a49ebcd12e73b816acdd823e829ba435ea0c84e4e593afc5ca0479ff02"
     "efc251320d025d503c2b696383d43029c841223d96f5d28104200c507e6802f5d1c133c25a4f0cc5f569e4aec5fbc6d6d783"
     "188704d51c002d4cbf03805381a63b88d82feee4ca42ec295d5edebe1a9d33aa3828253d67437f2a67e282c17f19b0b1e139"
     "776df537ecb6",
     "5d257ea19ff7df92d9f8ee6d37d36bddda353a70ddc1dd9e32aedd02e4288cd2",
     "cf295453213faec1aa4fbc518a0818fc5d0c765695047f12777b1dc6bdbed8ec"},
    {"0a8e831e467c0714a9fbd797aa59c1698d242349293a9acc2652f8ff842a2f9da1b4ba07a1fa7d4a",
     "8250de0cc681a18cf713f86e9f82629f2637cba911482308cd9ca1639b6d9f1ac886e32e453a69adb98e45b4341588042df0"
     "982f8fa0ee32462e9c574f36d1d8d62be617d0cfdf2058080423678dc99e164f8535c3cc876ea129d30711de3ed2c8ecee2e"
     "bc98613345c8a12cb44f7bd974dfc383d3d462887cb953331dd26c6961125ae9f175cd594b15eb07964b1a73dd14f8bd37c0"
     "ed47802080e0ba0f70a5efdbee2bfa85b6fc4c0bd96a424a5cca70aeab62b011e72abb7ccbfdcfa3a6801810372c263677c1"
     "cdc2bbc8ffa1b453c263f274f4b4c9e6ea77d997d1308c6c8ee53d1dbae8314713bea67a76dc3c0cd26a9b2e7774d53b0fb9"
     "3d1633fb6eb2",
     "233102b0783dab720d9ebea062e6e5866c403e94da79f5c265674482ee3ca2ed",
     "90f108c89688ecfb8fa32444d0188917d1fc6e20459c17adb2731ee5ad589077"},
    {"1d21745962fe005b88ebf5e62b1a7ae1af748c55f9493d417afdf2606cd92a4017cdc79a960066c386988190afaaa7131d26"
     "e31369703feebd8700eb29663157072ad68b1e47921f47d9e8754754665a16ebc80fffcd88b9d170d65a1f05f4d11a38b927"
     "412ecd08801f772d4804ef24cc5994d07c17d84637db29829fc6245573dda73245552a83319f69e3ac18900483872e757c93"
     "a36cdff27e9fbf3ba33a183c74e2dd66a3582e62fe865d3ffd11a23c1698a32dc48296ce3859942af46d1c8d5358e2db0c01"
     "afd798c2a40f9ca3df62692c182a3add9b872a76e57b37e7704b3d09ef2eab42fd8cfe3395522f9a67574c0261c2df96fa5e"
     "2d63daa4ed3e",
     "10082354811efd8055418fb69911d0d904d065504f94bb8a49a99d7834c9edd3a940274005b67ae63f30ab2d9585a6ccd16c"
     "968ce4d01fa7acd7a7dd9269d65a9c3d9030996ab9d342e7a64bda284a97906e5507e7810d8f222f2ff315e2c3146516c54d"
     "28d8b6e05ec430f1c75c4d90997c27a38bcb35fe11fb944d9e3f74dcfd11bd4129866ddd178a15a5c186be2657893cf1c822"
     "2187220c62b347547aab101a53a597927d7e609ece4e0cdba8f416802d114cf27d7815fe85a787d48edc7c578887f7c9fd5a"
     "ee5a440f8da6093f25a18f78db0624deb03451ac6e53e20757682defe59bba71c45921a14becd698f37b29a75429bc5c1df8"
     "f4a713e24c4e",
     "7388462c642394b8908cc65f21743a4b51f6679fa88a8940f017fbdc06f97c7f",
     "4fe56e0b984b79ab65a2b5fe4292fd83aaec796e784f437329a2c8b866c50e61"},
    {"7fffffffffffffffe487ed5110b4611a62633145c06e0e68948127044533e63a0105df531d89cd9128a5043cc71a026ef7ca"
     "8cd9e69d218d98158536f92f8a1ba7f09ab6b6a8e122f242dabb312f3f637a262174d31bf6b585ffae5b7a035bf6f71c35fd"
     "ad44cfd2d74f9208be258ff324943328f6722d9ee1003e5c50b1df82cc6d241b0e2ae9cd348b1fd47e9267afc1b2ae91ee51"
     "d6cb0e3179ab1042a95dcf6a9483b84b4b36b3861aa7255e4c0278ba3604650c10be19482f23171b671df1cf3b960c074301"
     "cd93c1d17603d147dae2aef837a62964ef15e5fb4aac0b8c1ccaa4be754ab5728ae9130c4c7d02880ab9472d455655347fff"
     "fffffffffffe",
     "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef95"
     "19b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb"
     "5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3"
     "ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3be39e772c180e8603"
     "9b2783a2ec07a28fb5c55df06f4c52c9de2bcbf6955817183995497cea956ae515d2261898fa051015728e5a8aacaa68ffff"
     "fffffffffffd",
     "4d987ee54d9c337e56917e55a615d765cbace6135567310e73be858c4e618744",
     "4d987ee54d9c337e56917e55a615d765cbace6135567310e73be858c4e618744"},
    {"0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
     "000000000002",
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
     "000000000002",
     "f28df1a76e0150b22b6a770bc3e555ddbf3145ec80adb4244a1c094a109c1c08",
     "f28df1a76e0150b22b6a770bc3e555ddbf3145ec80adb4244a1c094a109c1c08"},
};
static const char *const PRIME =
    "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef95"
    "19b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb"
    "5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3"
    "ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3be39e772c180e8603"
    "9b2783a2ec07a28fb5c55df06f4c52c9de2bcbf6955817183995497cea956ae515d2261898fa051015728e5a8aacaa68ffff"
    "ffffffffffff";
static const char *const HALF =
    "7fffffffffffffffe487ed5110b4611a62633145c06e0e68948127044533e63a0105df531d89cd9128a5043cc71a026ef7ca"
    "8cd9e69d218d98158536f92f8a1ba7f09ab6b6a8e122f242dabb312f3f637a262174d31bf6b585ffae5b7a035bf6f71c35fd"
    "ad44cfd2d74f9208be258ff324943328f6722d9ee1003e5c50b1df82cc6d241b0e2ae9cd348b1fd47e9267afc1b2ae91ee51"
    "d6cb0e3179ab1042a95dcf6a9483b84b4b36b3861aa7255e4c0278ba3604650c10be19482f23171b671df1cf3b960c074301"
    "cd93c1d17603d147dae2aef837a62964ef15e5fb4aac0b8c1ccaa4be754ab5728ae9130c4c7d02880ab9472d455655347fff"
    "ffffffffffff";

static void same_hash(const char *want_hex, const uint8_t *number)
{
    uint8_t want[32];
    from_hex(want, want_hex);
    sha256.begin(HASH);
    sha256.take(HASH, number, LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, sha256.finish(HASH), sizeof want);
}

// The number of the hex digits, with @p change added to it.
static void number(uint8_t *out, const char *hex, int change)
{
    from_hex(out, hex);
    int carry = change;
    for (size_t at = LEN; carry != 0; at--)
    {
        carry += out[at - 1u];
        out[at - 1u] = (uint8_t)(carry & 0xFF);
        carry = (carry - (carry & 0xFF)) / 256;
    }
}

// RFC 3526 sec 3: "The generator is: 2." RFC 4253 sec 8 has the two numbers of an exchange.
void test_the_public_number_and_the_shared_secret(void)
{
    for (size_t at = 0u; at < sizeof ROWS / sizeof ROWS[0]; at++)
    {
        uint8_t secret[LEN];
        uint8_t peer[LEN];
        uint8_t out[LEN];
        const size_t len = from_hex(secret, ROWS[at].secret);
        from_hex(peer, ROWS[at].peer);
        TEST_ASSERT_TRUE(dh_group14.public_key(WORK, secret, len, out));
        same_hash(ROWS[at].public_hash, out);
        TEST_ASSERT_TRUE(dh_group14.shared(WORK, secret, len, peer, out));
        same_hash(ROWS[at].shared_hash, out);
    }
}

// RFC 8268 sec 4: "DH Public Key values MUST be checked and both conditions: 1 < e < p-1 1 < f < p-1 MUST be true."
// "Values not within these bounds MUST NOT be sent or accepted by either side." "If either one of these conditions is
// violated, then the key exchange fails."
void test_a_public_number_out_of_its_range_is_refused(void)
{
    static const uint8_t secret[IDEMIP_DH_GROUP14_SECRET_MIN] = {0x12u, 0x34u, 0x56u, 0x78u};
    uint8_t peer[LEN] = {0u};
    uint8_t out[LEN];
    TEST_ASSERT_FALSE(dh_group14.shared(WORK, secret, sizeof secret, peer, out));
    peer[LEN - 1u] = 1u;
    TEST_ASSERT_FALSE(dh_group14.shared(WORK, secret, sizeof secret, peer, out));
    peer[LEN - 1u] = 2u;
    TEST_ASSERT_TRUE(dh_group14.shared(WORK, secret, sizeof secret, peer, out));
    for (int change = -1; change <= 1; change++)
    {
        number(peer, PRIME, change);
        TEST_ASSERT_FALSE(dh_group14.shared(WORK, secret, sizeof secret, peer, out));
    }
    number(peer, PRIME, -2);
    TEST_ASSERT_TRUE(dh_group14.shared(WORK, secret, sizeof secret, peer, out));
}

// RFC 4253 sec 8 has 1 < x < q.
void test_a_secret_number_out_of_its_range_is_refused(void)
{
    uint8_t secret[LEN + 1u] = {0u};
    uint8_t peer[LEN] = {0u};
    uint8_t out[LEN];
    peer[LEN - 1u] = 2u;
    TEST_ASSERT_FALSE(dh_group14.public_key(WORK, secret, 0u, out));
    TEST_ASSERT_FALSE(dh_group14.public_key(WORK, secret, LEN, out));
    TEST_ASSERT_FALSE(dh_group14.shared(WORK, secret, LEN, peer, out));
    secret[LEN - 1u] = 1u;
    TEST_ASSERT_FALSE(dh_group14.public_key(WORK, secret, LEN, out));
    secret[LEN - 1u] = 2u;
    TEST_ASSERT_TRUE(dh_group14.public_key(WORK, secret, LEN, out));
    TEST_ASSERT_FALSE(dh_group14.public_key(WORK, secret, LEN + 1u, out));
    TEST_ASSERT_FALSE(dh_group14.shared(WORK, secret, LEN + 1u, peer, out));
    number(secret, HALF, -1);
    TEST_ASSERT_TRUE(dh_group14.public_key(WORK, secret, LEN, out));
    number(secret, HALF, 0);
    TEST_ASSERT_FALSE(dh_group14.public_key(WORK, secret, LEN, out));
    number(secret, HALF, 1);
    TEST_ASSERT_FALSE(dh_group14.public_key(WORK, secret, LEN, out));
}

// RFC 3526 sec 1: "The exponent size used in the Diffie-Hellman must be selected so that it matches other parts of the
// system."
void test_a_secret_number_with_few_bits_is_refused(void)
{
    uint8_t secret[IDEMIP_DH_GROUP14_SECRET_MIN];
    uint8_t peer[LEN] = {0u};
    uint8_t out[LEN];
    peer[LEN - 1u] = 2u;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = secret, .val = 0x5A, .bytes = sizeof secret);
    TEST_ASSERT_FALSE(dh_group14.public_key(WORK, secret, sizeof secret - 1u, out));
    TEST_ASSERT_FALSE(dh_group14.shared(WORK, secret, sizeof secret - 1u, peer, out));
    TEST_ASSERT_TRUE(dh_group14.public_key(WORK, secret, sizeof secret, out));
    TEST_ASSERT_TRUE(dh_group14.shared(WORK, secret, sizeof secret, peer, out));
}

void test_the_wipe_leaves_zeros(void)
{
    static const uint8_t secret[IDEMIP_DH_GROUP14_SECRET_MIN] = {0x12u, 0x34u};
    uint8_t out[LEN];
    TEST_ASSERT_TRUE(dh_group14.public_key(WORK, secret, sizeof secret, out));
    dh_group14.wipe(WORK);
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, WORK, IDEMIP_DH_GROUP14_WORK_BYTES);
}
