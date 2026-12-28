// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// SLH-DSA and HashSLH-DSA of FIPS 205. OpenSSL gives the keys and the signatures of the sweep. test/acvp runs the
// vectors of NIST for each parameter set.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/common.h"
#include "src/crypto/pqc/slh_dsa.h"
#include "src/sha256.h"
#include "support/hex.h"

#include <unity.h>

// The working sets, on eight octets so their words are aligned.
static embed_u64 g_work[IDEMIP_SLH_DSA_WORK_BYTES / 8u];
static embed_u64 g_sha256[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
#define WORK ((embed_u8 *)(void *)g_work)
#define SHA256 ((embed_u8 *)(void *)g_sha256)

static embed_u8 g_key[IDEMIP_SLH_DSA_PUBLIC_MAX];
static embed_u8 g_secret[IDEMIP_SLH_DSA_SECRET_MAX];
static embed_u8 g_signature[IDEMIP_SLH_DSA_SIGNATURE_MAX];
static embed_u8 g_other[IDEMIP_SLH_DSA_SIGNATURE_MAX];
static embed_u8 g_message[512];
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

// SHA-256 of the two keys and of @p signature_len octets of the signature.
static void expect(const char *digest, const SlhDsaSizes *sizes, embed_word signature_len)
{
    embed_u8 expected[32];
    (void)from_hex(expected, digest);
    sha256.begin(SHA256);
    sha256.take(SHA256, g_key, sizes->public_len);
    sha256.take(SHA256, g_secret, sizes->secret_len);
    sha256.take(SHA256, g_signature, signature_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected, sha256.finish(SHA256), 32);
}

static const char *const KEYS[IDEMIP_SLH_DSA_SETS] = {
    "da4b97a6d272c8bfc458fc7fc5e9a768c338c1805733c5a77e3af8ee590e2e0f",
    "6334a300f594ee8b3c076bb0fbf746791c9cdb10a1d4708977385fc3f9b64c40",
    "b43694651218e91e29a6088f7824fa7f688082614ba0381e557e5e501e66b9d3",
    "e92f508458d2f318c349c84f22058de2ba42e7f1e30431f5d66c3fda156fc2dd",
    "94d311bbf4589b9379d2d7f49f05af3f7345238f990b9f2f4c77e3f23514f377",
    "90c15f3780515a6e9514b3bcfe9dd38f5e9c6aa31d8b203fd71287412647bdf9",
    "6dd3e83d1356a9c4d945da0413baba3067305499fc53e22a4ee6809c6d0b4aea",
    "0bc17ab5797dcd3ed3fbc7e470d5924a39fe5af74ef06ab407505184d511abf4",
    "0840dab140bc5b2ce26ba3c75a2300006f14cf45ccf306c4de5cb1893bda4040",
    "5412d4ea6d267d96619cbe37f1a0bb70d442fd00447fa433705f3ffc71dd05ab",
    "d5e9f4c881a34b932eef829b7907130b1542d18e811e562f14616d1bad5c7bd5",
    "08d26aef6d6f53bb106c0310eddb959cdf0504bf197bb63f04f85f1a72f18b8a",
};

// The keys of each set. The check takes a good private key, and it refuses one with a change in each of the three parts
// that make the root, and in the root. The sets with the letter s take 64 times as long, so two of them are here, and
// test/acvp has all of them.
//
// FIPS 205 sec 4.2 has the types of an address.
//
// FIPS 205 sec 4.3 has the parts of an address.
//
// FIPS 205 sec 5.1: "The type in the address ADRS must be set to WOTS_HASH, and the layer address, tree address, and
// key pair address must encode the address of the WOTS+ public key to be generated."
//
// FIPS 205 sec 6.1: "The address ADRS must have the layer address and tree address set to the XMSS tree within which
// the node is being computed." "The target node height and index must satisfy".
//
// FIPS 205 sec 8.2: "The address ADRS must have the layer address set to zero (since the XMSS tree that signs a FORS
// key is always at layer 0)". "The target node height and index must satisfy".
//
// FIPS 205 sec 3.1: "the owner of the private key shall check that the private key is 4n bytes in length and shall use
// SK.seed and PK.seed to recompute PK.root and compare the newly generated value with the value in the private key
// currently held."
void test_the_keys(void)
{
    for (embed_u32 set = 0u; set < IDEMIP_SLH_DSA_SETS; set++)
    {
        const SlhDsaSizes *const sizes = slh_dsa.sizes(set);
        const embed_u32 len = sizes->public_len / 2u;
        const embed_bool slow = (embed_bool)((set & 1u) == 0u);
        if (slow && set != IDEMIP_SLH_DSA_SHA2_128S && set != IDEMIP_SLH_DSA_SHAKE_256S)
        {
            continue;
        }
        g_draw = 3u * set;
        TEST_ASSERT_TRUE(slh_dsa.generate(WORK, set, draw, g_key, g_secret));
        expect(KEYS[set], sizes, 0u);
        TEST_ASSERT_EQUAL_UINT16(4u * len, sizes->secret_len);
        if (slow)
        {
            continue;
        }
        TEST_ASSERT_TRUE(slh_dsa.check(WORK, set, g_secret, sizes->secret_len));
        const embed_u32 places[] = {0u, 2u * len, (4u * len) - 1u};
        for (embed_u32 at = 0u; at < EMBED_SIZEOF(places) / EMBED_SIZEOF(places[0]); at++)
        {
            g_secret[places[at]] ^= 1u;
            TEST_ASSERT_FALSE(slh_dsa.check(WORK, set, g_secret, sizes->secret_len));
            g_secret[places[at]] ^= 1u;
        }
    }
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
    {1u, 0u, 0u, 0u, 0u, "c9d5914d146843ae9eda611f2d5d0b1c4cd031f072c8cad802dc75b0290e533f"},
    {1u, 0u, 0u, 333u, 255u, "e8def7b0bb4a2f397cff042d55581374cfd14ae6aaeda93ccce3eb59a854d9d5"},
    {1u, 1u, 1u, 60u, 7u, "c28c98f7cba367653e0645db4a1581d2a508e8febd73cb7668182a246d529016"},
    {3u, 0u, 0u, 333u, 255u, "725ef67762d989eb09d446e5d45b567489351f0024befa7554da37604f5f6436"},
    {3u, 1u, 9u, 60u, 7u, "63311e62c76e94c4677d0bf2710858c996c64bba66dc35ed79e4c7873ee722ea"},
    {5u, 0u, 0u, 333u, 255u, "0553d64654f4247021fc75cab7576d0e0a0d9ac8699e7b4110a62c42a434f7f5"},
    {5u, 1u, 3u, 60u, 7u, "76a5125ed5673e3e99aa6d700984c5fe848056c12905ad327aa0feda3c7661a3"},
    {7u, 0u, 0u, 0u, 0u, "e2eb257ac994944732cc39bdc044add5adebdba7f2af7ac4057771791a5b3a1c"},
    {7u, 0u, 0u, 333u, 255u, "d9ac53d7c388d7840404bd8fffd2ca53f3c6e9e2e2c47bb9f6f1085c0bb374c0"},
    {7u, 1u, 1u, 60u, 7u, "77dbee12aac1f63e145e3f92c3f2adec9e86d96805c97c9e7afcfcd9beb072bc"},
    {9u, 0u, 0u, 333u, 255u, "e408fec6d22c7b87366954983d267af67297f736c12fa5e05b5ba9cf0b903f87"},
    {9u, 1u, 9u, 60u, 7u, "3319da10fbc731eca91d6314aa28a58d8d8fc2fb73642c0bd2f3272418341d31"},
    {11u, 0u, 0u, 333u, 255u, "b14fed9611fbe1e22c87c8ea875c2b535d592cf822937e3783d9785610dd6bf4"},
    {11u, 1u, 12u, 60u, 7u, "84c728793f50475715847c4c3decaf5f6cae004ee503e6e2d96842bb0a87a2b3"},
};
#define ROW_COUNT (EMBED_SIZEOF(ROWS) / EMBED_SIZEOF(ROWS[0]))

// The key pair and the signature of a row. The draws of a row start at 6 * row.
static SlhDsaMessage sign_row(embed_u32 row)
{
    const Row *const one = &ROWS[row];
    const SlhDsaSizes *const sizes = slh_dsa.sizes(one->set);
    fill(g_message, (6u * row) + 4u, (embed_word)one->len);
    fill(g_context, (6u * row) + 5u, (embed_word)one->context_len);
    const SlhDsaMessage message = {.octets = g_message,
                                   .len = (embed_u16)one->len,
                                   .context = (one->context_len != 0u) ? g_context : EMBED_NULL,
                                   .context_len = (embed_u16)one->context_len,
                                   .form = one->form,
                                   .hash = one->hash};
    g_draw = 6u * row;
    TEST_ASSERT_TRUE(slh_dsa.generate(WORK, one->set, draw, g_key, g_secret));
    TEST_ASSERT_TRUE(slh_dsa.sign(WORK, one->set, draw, g_secret, sizes->secret_len, &message, g_signature));
    return message;
}

static embed_bool verify(embed_u32 set, const SlhDsaMessage *message)
{
    const SlhDsaSizes *const sizes = slh_dsa.sizes(set);
    const embed_bool good =
        slh_dsa.verify(WORK, set, g_key, sizes->public_len, message, g_signature, sizes->signature_len);
    return good;
}

// FIPS 205 sec 4.1 has the functions of the scheme.
//
// FIPS 205 sec 11: "For the SHAKE parameter sets, the functions shall be instantiated as specified in Section 11.1."
//
// FIPS 205 sec 11: "the functions shall be instantiated as specified in Section 11.2.1 if n = 16 and shall be
// instantiated as specified in Section 11.2.2 if n = 24 or n = 32."
//
// FIPS 205 sec 11.1: "shall be instantiated as follows for the SLH-DSA-SHAKE-128s".
//
// FIPS 205 sec 11.2.1: "shall be instantiated as follows for the SLH-DSA-SHA2-128s".
//
// FIPS 205 sec 4.4: "X must be at least ⌈out_len ⋅ b/8⌉ bytes in length."
//
// FIPS 205 sec 3.1: "Implementations of SLH-DSA shall not use floating-point arithmetic".
//
// FIPS 205 sec 5: "The type in ADRS must be set to WOTS_HASH, and the layer address, tree address, key pair address,
// and chain address must be set to the address of the chain being computed."
//
// FIPS 205 sec 5.2: "The type in the address ADRS must be set to WOTS_HASH, and the layer address, tree address, and
// key pair address must encode the address of the WOTS+ key that is used to sign the message."
//
// FIPS 205 sec 3.2: "cryptographic modules should not make interfaces to these components available to applications."
//
// FIPS 205 sec 5.3: "The type of the address ADRS must be set to WOTS_HASH, and the layer address, tree address, and
// key pair address must encode the address of the WOTS+ key that was used to sign the message."
//
// FIPS 205 sec 8.1: "The type in the address ADRS must be set to FORS_TREE, and the tree address and key pair address
// must be set to the index of the WOTS+ key within the XMSS tree that signs the FORS key." "The layer address must be
// set to zero."
//
// FIPS 205 sec 6.1: "The address ADRS must have the layer address and tree address set to the XMSS tree within which
// the node is being computed." "The target node height and index must satisfy".
//
// FIPS 205 sec 8.2: "The address ADRS must have the layer address set to zero (since the XMSS tree that signs a FORS
// key is always at layer 0)". "The target node height and index must satisfy".
//
// FIPS 205 sec 6.3: "The address ADRS must be set to the layer address and tree address of the XMSS key that was used
// to sign the message, and the index idx must be the index of the WOTS+ key within the XMSS tree that was used to sign
// the message."
//
// FIPS 205 sec 8.3: "The address ADRS must have the layer address set to zero".
//
// FIPS 205 sec 8.4: "The address ADRS must have the layer address set to zero".
//
// FIPS 205 sec 7.1 has the signature of the layers.
//
// FIPS 205 sec 6.2: "The address ADRS must have the layer address and tree address set to the XMSS key that is being
// used to sign the message, and the index idx must be the index of the WOTS+ key within the XMSS tree that will be used
// to sign the message."
//
// FIPS 205 sec 7.2 has the check of the layers.
//
// FIPS 205 sec 10.2.2 has the hash in front of a signature.
//
// FIPS 205 sec 11.2.2: "shall be instantiated as follows for the SLH-DSA-SHA2-192s".
//
// FIPS 205 sec 9.3 selects the tree and the key pair too.
//
// FIPS 205 sec 4.4 Algorithm 2 steps 1 to 5. FIPS 205 sec 4.4 Algorithm 3 steps 1 to 6.
// FIPS 205 sec 4.4 Algorithm 4 steps 1 to 13. FIPS 205 sec 5 Algorithm 5 steps 1 to 6.
// FIPS 205 sec 5.1 Algorithm 6 steps 1 to 14. FIPS 205 sec 5.2 Algorithm 7 steps 1 to 17.
// FIPS 205 sec 5.3 Algorithm 8 steps 1 to 16. FIPS 205 sec 6.1 Algorithm 9 steps 1 to 13.
// FIPS 205 sec 6.2 Algorithm 10 steps 1 to 9. FIPS 205 sec 6.3 Algorithm 11 steps 1 to 19.
// FIPS 205 sec 7.1 Algorithm 12 steps 1 to 17. FIPS 205 sec 7.2 Algorithm 13 steps 1 to 17.
// FIPS 205 sec 8.1 Algorithm 14 steps 1 to 5. FIPS 205 sec 8.2 Algorithm 15 steps 1 to 13.
// FIPS 205 sec 8.3 Algorithm 16 steps 1 to 11. FIPS 205 sec 8.4 Algorithm 17 steps 1 to 25.
void test_the_signatures_agree_with_openssl(void)
{
    for (embed_u32 row = 0u; row < ROW_COUNT; row++)
    {
        const SlhDsaMessage message = sign_row(row);
        const embed_u32 set = ROWS[row].set;
        const SlhDsaSizes *const sizes = slh_dsa.sizes(set);
        expect(ROWS[row].digest, sizes, sizes->signature_len);
        TEST_ASSERT_TRUE(verify(set, &message));

        // The context, the form and each octet of the message are in the signature.
        SlhDsaMessage other = message;
        other.form = message.form ^ 1u;
        other.hash = IDEMIP_PREHASH_SHA512;
        TEST_ASSERT_FALSE(verify(set, &other));
        other = message;
        other.context = g_message;
        other.context_len = (embed_word)((message.context_len == 0u) ? 1u : (message.context_len - 1u));
        TEST_ASSERT_FALSE(verify(set, &other));
        if (message.len != 0u)
        {
            g_message[message.len - 1u] ^= 1u;
            TEST_ASSERT_FALSE(verify(set, &message));
        }
    }
}

// One octet that changes in each part of the signature and in each part of the public key.
void test_a_changed_signature(void)
{
    const SlhDsaMessage message = sign_row(9u);
    const embed_u32 set = ROWS[9].set;
    const SlhDsaSizes *const sizes = slh_dsa.sizes(set);
    TEST_ASSERT_TRUE(sizes->signature_len != 0u);
    for (embed_u32 at = 0u; at < sizes->signature_len; at += 1201u)
    {
        g_signature[at] ^= 0x10u;
        TEST_ASSERT_FALSE(verify(set, &message));
        g_signature[at] ^= 0x10u;
    }
    g_signature[sizes->signature_len - 1u] ^= 1u;
    TEST_ASSERT_FALSE(verify(set, &message));
    g_signature[sizes->signature_len - 1u] ^= 1u;
    for (embed_u32 at = 0u; at < sizes->public_len; at += 7u)
    {
        g_key[at] ^= 0x10u;
        TEST_ASSERT_FALSE(verify(set, &message));
        g_key[at] ^= 0x10u;
    }
    TEST_ASSERT_TRUE(verify(set, &message));
}

// The random octets go into the signature, and a source that has none gives no key and no signature.
//
// FIPS 205 sec 3.1: "each of these values shall be a fresh (i.e., not previously used) random value generated using an
// approved random bit generator (RBG), as prescribed in SP 800-90A, SP 800-90B, and SP 800-90C"
//
// FIPS 205 sec 9: "should not be made available to applications, as any random values required for key generation and
// signature generation shall be generated by the cryptographic module."
//
// FIPS 205 sec 9.1: "PK.seed shall be generated using an approved random bit generator". "Both SK.seed and SK.prf shall
// be generated using an approved random bit generator".
//
// FIPS 205 sec 10.1: "PK.seed, SK.seed, and SK.prf shall be generated using an approved random bit generator".
//
// FIPS 205 sec 9.1: "whose keys should only be used for the generation and verification of hedged and deterministic
// SLH-DSA digital signatures, respectively." The library has the hedged ones alone.
//
// FIPS 205 sec 9.2: "The hedged variant is the default and should be used on platforms where side-channel attacks are a
// concern." "addrnd shall be an n-byte random value." "While addrnd should ideally be generated by an approved random
// bit generator".
//
// FIPS 205 sec 3.2: "Care must be taken to protect implementations against attacks, such as side-channel attacks or
// fault attacks".
//
// FIPS 205 sec 10: "that should be provided for use by applications."
//
// FIPS 205 sec 10.2: "the n-byte random value addrnd shall be generated by the cryptographic module that runs
// slh_sign_internal."
void test_the_random_octets(void)
{
    const SlhDsaMessage message = sign_row(9u);
    const embed_u32 set = ROWS[9].set;
    const SlhDsaSizes *const sizes = slh_dsa.sizes(set);
    TEST_ASSERT_TRUE(slh_dsa.sign(WORK, set, draw, g_secret, sizes->secret_len, &message, g_other));
    TEST_ASSERT_FALSE(span.eq(g_other, g_signature, sizes->signature_len));

    g_left = 0u;
    set_octets(g_other, 0xA5u, EMBED_SIZEOF(g_other));
    TEST_ASSERT_FALSE(slh_dsa.sign(WORK, set, draw, g_secret, sizes->secret_len, &message, g_other));
    TEST_ASSERT_TRUE(all(g_other, 0xA5u, EMBED_SIZEOF(g_other)));
    set_octets(g_key, 0xA5u, EMBED_SIZEOF(g_key));
    set_octets(g_secret, 0xA5u, EMBED_SIZEOF(g_secret));
    for (embed_u32 count = 0u; count < 3u; count++)
    {
        g_left = count;
        TEST_ASSERT_FALSE(slh_dsa.generate(WORK, set, draw, g_key, g_secret));
        TEST_ASSERT_TRUE(all(g_key, 0xA5u, EMBED_SIZEOF(g_key)));
        TEST_ASSERT_TRUE(all(g_secret, 0xA5u, EMBED_SIZEOF(g_secret)));
    }
}

static void refuse_message(embed_u32 set, const SlhDsaMessage *message)
{
    const SlhDsaSizes *const sizes = slh_dsa.sizes(set);
    set_octets(g_other, 0xA5u, EMBED_SIZEOF(g_other));
    TEST_ASSERT_FALSE(slh_dsa.sign(WORK, set, draw, g_secret, sizes->secret_len, message, g_other));
    TEST_ASSERT_TRUE(all(g_other, 0xA5u, EMBED_SIZEOF(g_other)));
    TEST_ASSERT_FALSE(verify(set, message));
}

// An unknown form, a context that is too long, a hash that is weaker than the set, and a number that is no hash.
void test_a_message_that_is_not_permitted(void)
{
    static const embed_u32 sets[] = {IDEMIP_SLH_DSA_SHAKE_128F, IDEMIP_SLH_DSA_SHAKE_192F, IDEMIP_SLH_DSA_SHAKE_256F};
    for (embed_u32 at = 0u; at < EMBED_SIZEOF(sets) / EMBED_SIZEOF(sets[0]); at++)
    {
        const embed_u32 set = sets[at];
        TEST_ASSERT_TRUE(slh_dsa.generate(WORK, set, draw, g_key, g_secret));
        SlhDsaMessage message = {.octets = g_message, .len = 9u, .context = g_context, .context_len = 256u};
        refuse_message(set, &message);
        message.context_len = 0u;
        message.form = IDEMIP_SLH_DSA_PREHASH + 1u;
        refuse_message(set, &message);
        message.form = IDEMIP_SLH_DSA_PREHASH;
        for (embed_u32 hash = 0u; hash <= IDEMIP_PREHASH_SHAKE256 + 1u; hash++)
        {
            message.hash = hash;
            if (prehash.strength(hash) < 128u + (64u * at))
            {
                refuse_message(set, &message);
            }
        }
    }
}

// An unknown set and a length of a different set.
//
// FIPS 205 sec 3.1: "implementations shall verify that the public key is 2n bytes in length."
void test_an_unknown_set_and_a_wrong_length(void)
{
    const embed_u32 none = IDEMIP_SLH_DSA_SETS;
    const SlhDsaMessage message = sign_row(9u);
    const embed_u32 set = ROWS[9].set;
    const SlhDsaSizes *const sizes = slh_dsa.sizes(set);
    const embed_word key_len = sizes->public_len;
    const embed_word secret_len = sizes->secret_len;
    const embed_word signature_len = sizes->signature_len;
    TEST_ASSERT_NULL(slh_dsa.sizes(none));
    TEST_ASSERT_FALSE(slh_dsa.generate(WORK, none, draw, g_key, g_secret));
    TEST_ASSERT_FALSE(slh_dsa.check(WORK, none, g_secret, secret_len));
    TEST_ASSERT_FALSE(slh_dsa.sign(WORK, none, draw, g_secret, secret_len, &message, g_signature));
    TEST_ASSERT_FALSE(slh_dsa.verify(WORK, none, g_key, key_len, &message, g_signature, signature_len));
    for (embed_u32 more = 0u; more < 2u; more++)
    {
        const embed_u32 change = (more == 0u) ? 0xFFFFFFFFu : 1u; // one octet less, and one more
        TEST_ASSERT_FALSE(slh_dsa.check(WORK, set, g_secret, (embed_word)(secret_len + change)));
        TEST_ASSERT_FALSE(
            slh_dsa.sign(WORK, set, draw, g_secret, (embed_word)(secret_len + change), &message, g_signature));
        TEST_ASSERT_FALSE(
            slh_dsa.verify(WORK, set, g_key, (embed_word)(key_len + change), &message, g_signature, signature_len));
        TEST_ASSERT_FALSE(
            slh_dsa.verify(WORK, set, g_key, key_len, &message, g_signature, (embed_word)(signature_len + change)));
    }
    TEST_ASSERT_TRUE(verify(set, &message));
}

// The largest sizes are those of the sets.
void test_the_largest_sizes(void)
{
    SlhDsaSizes most = {0u, 0u, 0u};
    for (embed_u32 set = 0u; set < IDEMIP_SLH_DSA_SETS; set++)
    {
        const SlhDsaSizes *const sizes = slh_dsa.sizes(set);
        most.public_len = (sizes->public_len > most.public_len) ? sizes->public_len : most.public_len;
        most.secret_len = (sizes->secret_len > most.secret_len) ? sizes->secret_len : most.secret_len;
        most.signature_len = (sizes->signature_len > most.signature_len) ? sizes->signature_len : most.signature_len;
    }
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_SLH_DSA_PUBLIC_MAX, most.public_len);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_SLH_DSA_SECRET_MAX, most.secret_len);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_SLH_DSA_SIGNATURE_MAX, most.signature_len);
}
