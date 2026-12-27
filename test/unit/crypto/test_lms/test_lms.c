// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The verifier of LMS and HSS. The known answers are of the two RFCs and of NIST. A small signer in this file makes a
// signature for each type.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/crypto/hash/sha3.h"
#include "src/crypto/pqc/lms.h"
#include "src/sha256.h"
#include "support/fill_bytes.h"
#include "support/hex.h"
#include "unit/crypto/test_lms/lms_cases.h"

#include <unity.h>

// The working sets, on eight octets so their words are aligned.
static embed_u64 g_work[IDEMIP_LMS_WORK_BYTES / 8u];
static embed_u64 g_hash[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
#define WORK ((embed_u8 *)(void *)g_work)
#define HASH ((embed_u8 *)(void *)g_hash)
#define COUNT(table_) (EMBED_SIZEOF(table_) / EMBED_SIZEOF((table_)[0]))

// One key, one message and one signature that a test can change. A signature of HSS here has 9,496 octets at most.
static embed_u8 g_key[80];
static embed_u8 g_message[8192];
static embed_u8 g_signature[12288];
static embed_word g_key_len;
static embed_word g_message_len;
static embed_word g_signature_len;

void setUp(void)
{
    // Each case makes its own state.
}

void tearDown(void)
{
    // No case leaves a state behind it.
}

// The octets of a text in parts. The return is their number.
static embed_word from_parts(embed_u8 *out, const char *const *parts)
{
    embed_word len = 0u;
    for (embed_word part = 0u; parts[part] != EMBED_NULL; part++)
    {
        len += from_hex(out + len, parts[part]);
    }
    return len;
}

static void load(const LmsCase *row)
{
    g_key_len = from_parts(g_key, row->key);
    g_message_len = from_parts(g_message, row->message);
    g_signature_len = from_parts(g_signature, row->signature);
}

static embed_bool verify(void)
{
    return lms.verify(WORK, g_key, g_key_len, g_message, g_message_len, g_signature, g_signature_len);
}

static embed_bool verify_hss(void)
{
    return lms.verify_hss(WORK, g_key, g_key_len, g_message, g_message_len, g_signature, g_signature_len);
}

static void put32(embed_u8 *at, embed_u32 value)
{
    at[0] = (embed_u8)(value >> 24);
    at[1] = (embed_u8)(value >> 16);
    at[2] = (embed_u8)(value >> 8);
    at[3] = (embed_u8)value;
}

// RFC 8554 Appendix F and RFC 9858 Appendix A.
void test_the_signatures_of_the_documents(void)
{
    for (embed_word row = 0u; row < COUNT(HSS_CASES); row++)
    {
        load(&HSS_CASES[row]);
        TEST_ASSERT_TRUE_MESSAGE(verify_hss(), HSS_CASES[row].name);
    }
}

void test_the_signatures_of_nist(void)
{
    for (embed_word row = 0u; row < COUNT(LMS_CASES); row++)
    {
        load(&LMS_CASES[row]);
        TEST_ASSERT_EQUAL_MESSAGE(LMS_CASES[row].valid, verify(), LMS_CASES[row].name);
    }
}

// --- a signer for the test ----------------------------------------------------

// RFC 8554 sec 4.1 Table 1 and sec 5.1 Table 2, and RFC 9858 sec 3 and sec 4.
typedef struct
{
    embed_u32 type;
    embed_bool shake;
    embed_u32 size;
    embed_u32 bits;
    embed_u32 chains;
    embed_u32 shift;
} Once;
static const Once ONCE[] = {
    {1u, EMBED_FALSE, 32u, 1u, 265u, 7u}, {2u, EMBED_FALSE, 32u, 2u, 133u, 6u}, {3u, EMBED_FALSE, 32u, 4u, 67u, 4u},
    {4u, EMBED_FALSE, 32u, 8u, 34u, 0u},  {5u, EMBED_FALSE, 24u, 1u, 200u, 8u}, {6u, EMBED_FALSE, 24u, 2u, 101u, 6u},
    {7u, EMBED_FALSE, 24u, 4u, 51u, 4u},  {8u, EMBED_FALSE, 24u, 8u, 26u, 0u},  {9u, EMBED_TRUE, 32u, 1u, 265u, 7u},
    {10u, EMBED_TRUE, 32u, 2u, 133u, 6u}, {11u, EMBED_TRUE, 32u, 4u, 67u, 4u},  {12u, EMBED_TRUE, 32u, 8u, 34u, 0u},
    {13u, EMBED_TRUE, 24u, 1u, 200u, 8u}, {14u, EMBED_TRUE, 24u, 2u, 101u, 6u}, {15u, EMBED_TRUE, 24u, 4u, 51u, 4u},
    {16u, EMBED_TRUE, 24u, 8u, 26u, 0u},
};
typedef struct
{
    embed_u32 type;
    embed_bool shake;
    embed_u32 size;
    embed_u32 height;
} Tree;
static const Tree TREES[] = {
    {5u, EMBED_FALSE, 32u, 5u},   {6u, EMBED_FALSE, 32u, 10u},  {7u, EMBED_FALSE, 32u, 15u},
    {8u, EMBED_FALSE, 32u, 20u},  {9u, EMBED_FALSE, 32u, 25u},  {10u, EMBED_FALSE, 24u, 5u},
    {11u, EMBED_FALSE, 24u, 10u}, {12u, EMBED_FALSE, 24u, 15u}, {13u, EMBED_FALSE, 24u, 20u},
    {14u, EMBED_FALSE, 24u, 25u}, {15u, EMBED_TRUE, 32u, 5u},   {16u, EMBED_TRUE, 32u, 10u},
    {17u, EMBED_TRUE, 32u, 15u},  {18u, EMBED_TRUE, 32u, 20u},  {19u, EMBED_TRUE, 32u, 25u},
    {20u, EMBED_TRUE, 24u, 5u},   {21u, EMBED_TRUE, 24u, 10u},  {22u, EMBED_TRUE, 24u, 15u},
    {23u, EMBED_TRUE, 24u, 20u},  {24u, EMBED_TRUE, 24u, 25u},
};

static embed_u8 g_input[12000];

// The hash of the first @p len octets of the input.
static void hash_input(const Once *once, embed_word len, embed_u8 *out)
{
    if (once->shake)
    {
        TEST_ASSERT_TRUE(sha3.xof(HASH, IDEMIP_SHAKE256_RATE, g_input, (embed_word)len, out, (embed_word)once->size));
        return;
    }
    sha256.begin(HASH);
    sha256.take(HASH, g_input, len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = sha256.finish(HASH), .size = (embed_word)once->size);
}

static void put(embed_u8 *out, const embed_u8 *in, embed_word len)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = in, .size = len);
}

// The input starts with the name, a number of 4 octets and a number of 2 octets.
static void head(const embed_u8 *name, embed_u32 number, embed_u32 domain)
{
    put(g_input, name, 16u);
    put32(g_input + 16u, number);
    g_input[20] = (embed_u8)(domain >> 8);
    g_input[21] = (embed_u8)domain;
}

// Steps of one chain.
static void chain(const Once *once, const embed_u8 *name, embed_u32 leaf, embed_u32 index, embed_u32 from, embed_u32 to,
                  embed_u8 *value)
{
    for (embed_u32 step = from; step < to; step++)
    {
        head(name, leaf, index);
        g_input[22] = (embed_u8)step;
        put(g_input + 23u, value, (embed_word)once->size);
        hash_input(once, (embed_word)(23u + once->size), value);
    }
}

// Make a key and a signature of the message for the two types. The path has free values, and the root comes from them,
// so a tree of each height is as fast as a small one.
static void sign(const Once *once, const Tree *tree, embed_u32 leaf)
{
    static embed_u8 ends[265u * 32u];
    const embed_u32 size = once->size;
    const embed_u32 last = (1u << once->bits) - 1u;
    embed_u8 digest[34];
    embed_u8 node[32];
    put32(g_key, tree->type);
    put32(g_key + 4u, once->type);
    embed_u8 *const name = g_key + 8u;
    for (embed_u32 at = 0u; at < 16u; at++)
    {
        name[at] = (embed_u8)((at * 13u) + once->type);
    }
    put32(g_signature, leaf);
    put32(g_signature + 4u, once->type);
    embed_u8 *const random = g_signature + 8u;
    embed_u8 *const values = random + size;
    for (embed_u32 at = 0u; at < (size * (once->chains + 1u)); at++)
    {
        random[at] = (embed_u8)((at * 29u) + (at >> 5) + leaf);
    }
    head(name, leaf, 0x8181u);
    put(g_input + 22u, random, (embed_word)size);
    put(g_input + 22u + size, g_message, g_message_len);
    hash_input(once, (embed_word)(22u + size + g_message_len), digest);
    embed_u32 sum = 0u;
    for (embed_u32 bit = 0u; bit < (8u * size); bit += once->bits)
    {
        sum += last - ((digest[bit / 8u] >> (8u - once->bits - (bit % 8u))) & last);
    }
    sum <<= once->shift;
    digest[size] = (embed_u8)(sum >> 8);
    digest[size + 1u] = (embed_u8)sum;
    for (embed_u32 index = 0u; index < once->chains; index++)
    {
        const embed_u32 bit = index * once->bits;
        const embed_u32 digit = (digest[bit / 8u] >> (8u - once->bits - (bit % 8u))) & last;
        embed_u8 *const value = values + (index * size);
        chain(once, name, leaf, index, 0u, digit, value);
        put(ends + (index * size), value, (embed_word)size);
        chain(once, name, leaf, index, digit, last, ends + (index * size));
    }
    head(name, leaf, 0x8080u);
    put(g_input + 22u, ends, (embed_word)(once->chains * size));
    hash_input(once, (embed_word)(22u + (once->chains * size)), node);
    embed_u8 *path = values + (once->chains * size);
    put32(path, tree->type);
    path += 4u;
    embed_u32 number = (1u << tree->height) + leaf;
    head(name, number, 0x8282u);
    put(g_input + 22u, node, (embed_word)size);
    hash_input(once, (embed_word)(22u + size), node);
    for (; number > 1u; number >>= 1)
    {
        for (embed_u32 at = 0u; at < size; at++)
        {
            path[at] = (embed_u8)((number * 7u) + at);
        }
        head(name, number >> 1, 0x8383u);
        put(g_input + 22u + (((number & 1u) != 0u) ? size : 0u), node, (embed_word)size);
        put(g_input + 22u + (((number & 1u) != 0u) ? 0u : size), path, (embed_word)size);
        hash_input(once, (embed_word)(22u + (2u * size)), node);
        path += size;
    }
    put(g_key + 24u, node, (embed_word)size);
    g_key_len = (embed_word)((embed_word)24u + size);
    g_signature_len = (embed_word)(path - g_signature);
}

// Each type of LM-OTS with each type of LMS. The two must have one hash function.
//
// NIST SP 800-208 sec 2.3 has the four functions.
//
// RFC 8554 sec 3.1.3: "If i is larger than the number of w-bit values in S, then coef(S, i, w) is undefined, and an
// attempt to compute that value MUST raise an error."
//
// RFC 8554 sec 5.1: "these two hash functions SHOULD be the same".
//
// NIST SP 800-208 sec 4: "the hash function used for the LMS system shall be the same as the hash function used in the
// LM-OTS keys."
//
// NIST SP 800-208 sec 4: "The height of the tree (h) shall be 5, 10, 15, 20, or 25."
//
// NIST SP 800-208 sec 4.1: "When generating LMS or HSS key pairs using SHA-256, the LMS and LM-OTS parameter sets shall
// be selected from the following two tables".
//
// NIST SP 800-208 sec 4.2: "When generating LMS or HSS key pairs using SHA-256/192, the LMS and LM-OTS parameter sets
// shall be selected from the following two tables."
//
// NIST SP 800-208 sec 4.3: "When generating LMS or HSS key pairs using SHAKE256/256, the LMS and LM-OTS parameter sets
// shall be selected from the following two tables."
//
// NIST SP 800-208 sec 4.4: "When generating LMS or HSS key pairs using SHAKE256/192, the LMS and LM-OTS parameter sets
// shall be selected from the following two tables."
//
// NIST SP 800-208 sec 8.2: "Cryptographic modules that implement LMS signature verification shall support at least one
// of the LM-OTS parameter sets in Section 4."
//
// NIST SP 800-208 sec 8.2: "the cryptographic module shall support at least one LMS parameter set from Section 4 that
// uses the same hash function as the LM-OTS parameter set."
void test_each_type(void)
{
    g_message_len = 40u;
    for (embed_u32 at = 0u; at < g_message_len; at++)
    {
        g_message[at] = (embed_u8)(at * 3u);
    }
    for (embed_word row = 0u; row < COUNT(ONCE); row++)
    {
        const Once *const once = &ONCE[row];
        for (embed_word column = 0u; column < COUNT(TREES); column++)
        {
            const Tree *const tree = &TREES[column];
            sign(once, tree, (1u << tree->height) - 1u - (embed_u32)(row % 3u));
            const embed_bool same = (embed_bool)(once->shake == tree->shake && once->size == tree->size);
            TEST_ASSERT_EQUAL(same, verify());
            if (same)
            {
                g_signature[g_signature_len - 1u] ^= 1u;
                TEST_ASSERT_FALSE(verify());
            }
        }
    }
}

// The last leaf is there, and the one behind it is not.
void test_a_leaf_behind_the_tree(void)
{
    g_message_len = 0u;
    for (embed_word column = 0u; column < 5u; column++)
    {
        const Tree *const tree = &TREES[column];
        sign(&ONCE[3], tree, 0u);
        TEST_ASSERT_TRUE(verify());
        put32(g_signature, 1u << tree->height);
        TEST_ASSERT_FALSE(verify());
        put32(g_signature, 0xFFFFFFFFu);
        TEST_ASSERT_FALSE(verify());
    }
}

// --- changes of a good signature ------------------------------------------------

// Each part of an LMS signature: the leaf, the type, the random octets, a chain, the tree type and the path.
void test_a_changed_signature(void)
{
    for (embed_word row = 0u; row < COUNT(HSS_CASES); row++)
    {
        load(&HSS_CASES[row]);
        const embed_word places[] = {3u,
                                     7u,
                                     11u,
                                     12u,
                                     44u,
                                     (embed_u16)((embed_u16)g_signature_len - 30u),
                                     (embed_u16)((embed_u16)g_signature_len - 1u)};
        for (embed_word at = 0u; at < COUNT(places); at++)
        {
            g_signature[places[at]] ^= 1u;
            TEST_ASSERT_FALSE_MESSAGE(verify_hss(), HSS_CASES[row].name);
            g_signature[places[at]] ^= 1u;
        }
        TEST_ASSERT_TRUE(verify_hss());
    }
    // The tree type stands behind the one-time signature.
    sign(&ONCE[3], &TREES[0], 9u);
    TEST_ASSERT_TRUE(verify());
    g_signature[8u + (35u * 32u) + 3u] = 6u;
    TEST_ASSERT_FALSE(verify());
}

void test_a_changed_message_or_key(void)
{
    for (embed_word row = 0u; row < COUNT(HSS_CASES); row++)
    {
        load(&HSS_CASES[row]);
        g_message[g_message_len - 1u] ^= 0x80u;
        TEST_ASSERT_FALSE_MESSAGE(verify_hss(), HSS_CASES[row].name);
        g_message[g_message_len - 1u] ^= 0x80u;
        g_message_len--;
        TEST_ASSERT_FALSE_MESSAGE(verify_hss(), HSS_CASES[row].name);
        g_message_len++;
        // The levels, the types, the name and the root.
        for (embed_word at = 3u; at < g_key_len; at += 4u)
        {
            g_key[at] ^= 1u;
            TEST_ASSERT_FALSE_MESSAGE(verify_hss(), HSS_CASES[row].name);
            g_key[at] ^= 1u;
        }
        TEST_ASSERT_TRUE(verify_hss());
    }
}

void test_a_wrong_length(void)
{
    for (embed_word row = 0u; row < COUNT(HSS_CASES); row++)
    {
        load(&HSS_CASES[row]);
        const embed_word signature_len = g_signature_len;
        const embed_word key_len = g_key_len;
        const embed_word lengths[] = {
            0u, 3u, 4u, 12u, signature_len / 2u, (embed_u16)((embed_u16)signature_len - 1u), signature_len + 1u};
        for (embed_word at = 0u; at < COUNT(lengths); at++)
        {
            g_signature_len = lengths[at];
            TEST_ASSERT_FALSE_MESSAGE(verify_hss(), HSS_CASES[row].name);
        }
        g_signature_len = signature_len;
        for (g_key_len = 0u; g_key_len < (key_len + 3u); g_key_len++)
        {
            TEST_ASSERT_EQUAL_MESSAGE(g_key_len == key_len, verify_hss(), HSS_CASES[row].name);
        }
    }
    load(&LMS_CASES[0]);
    g_signature_len--;
    TEST_ASSERT_FALSE(verify());
    g_key_len = 7u;
    TEST_ASSERT_FALSE(verify());
}

// A cut at the key of the next level: the signature of the first level is there, and the key is not.
void test_a_signature_that_ends_in_the_next_key(void)
{
    load(&HSS_CASES[0]);
    // The first level has a one-time signature of 4 + 32 * 68 octets, in a tree of the height 5.
    const embed_word first = 4u + 4u + (4u + (32u * 68u)) + 4u + (32u * 5u);
    for (embed_word len = first - 1u; len < (first + 57u); len += 14u)
    {
        g_signature_len = len;
        TEST_ASSERT_FALSE(verify_hss());
    }
}

// RFC 8554 sec 9: "A verifier MUST check each of these typecodes, and a verification operation on a signature with an
// unknown type, or a type that does not correspond to the type within the public key, MUST return INVALID."
void test_unknown_types(void)
{
    static const embed_u32 TREE_TYPES[] = {0u, 1u, 4u, 25u, 0xFFu, 0xFFFFFFFFu};
    static const embed_u32 ONCE_TYPES[] = {0u, 17u, 0xFFu, 0xFFFFFFFFu};
    load(&LMS_CASES[0]);
    TEST_ASSERT_TRUE(verify());
    for (embed_word at = 0u; at < COUNT(TREE_TYPES); at++)
    {
        load(&LMS_CASES[0]);
        put32(g_key, TREE_TYPES[at]);
        TEST_ASSERT_FALSE(verify());
    }
    for (embed_word at = 0u; at < COUNT(ONCE_TYPES); at++)
    {
        load(&LMS_CASES[0]);
        put32(g_key + 4u, ONCE_TYPES[at]);
        put32(g_signature + 4u, ONCE_TYPES[at]);
        TEST_ASSERT_FALSE(verify());
    }
}

// The key has one one-time type, and the signature has a different one of the same hash function.
//
// NIST SP 800-208 sec 4: "each LM-OTS key in the system shall use the same parameter set".
void test_a_one_time_type_that_the_key_does_not_have(void)
{
    g_message_len = 20u;
    for (embed_word row = 0u; row < COUNT(ONCE); row++)
    {
        const Once *const once = &ONCE[row];
        sign(once, &TREES[row / 4u * 5u], 3u);
        TEST_ASSERT_TRUE(verify());
        for (embed_u32 other = 0u; other < 4u; other++)
        {
            const embed_u32 type = (embed_u32)((row / 4u) * 4u) + other + 1u;
            put32(g_key + 4u, type);
            TEST_ASSERT_EQUAL(type == once->type, verify());
        }
    }
}

// --- the levels of HSS ---------------------------------------------------------

// Put @p levels levels together. Each level has its own one-time type, and the last one signs the message. The
// signer works from the last level to the first one, because each level signs the key below it.
static void sign_levels(embed_u32 levels, const Once *const *once, const Tree *tree)
{
    static embed_u8 whole[EMBED_SIZEOF(g_signature)];
    static embed_u8 message[EMBED_SIZEOF(g_message)];
    const embed_word message_len = g_message_len;
    embed_word start = EMBED_SIZEOF(whole);
    put(message, g_message, message_len);
    for (embed_u32 level = levels; level > 0u; level--)
    {
        sign(once[level - 1u], &tree[(once[level - 1u]->type - 1u) / 4u * 5u], level);
        start -= g_signature_len;
        put(whole + start, g_signature, g_signature_len);
        if (level > 1u)
        {
            start -= g_key_len;
            put(whole + start, g_key, g_key_len);
            put(g_message, g_key, g_key_len);
            g_message_len = g_key_len;
        }
    }
    put32(g_signature, levels - 1u);
    g_signature_len = 4u + (EMBED_SIZEOF(whole) - start);
    put(g_signature + 4u, whole + start, EMBED_SIZEOF(whole) - start);
    embed_u8 key[56];
    put(key, g_key, g_key_len);
    put32(g_key, levels);
    put(g_key + 4u, key, g_key_len);
    g_key_len += 4u;
    put(g_message, message, message_len);
    g_message_len = message_len;
}

// RFC 8554 sec 6: "all implementations MUST support HSS in order to maximize interoperability."
void test_each_count_of_levels(void)
{
    const Once *const once[9] = {&ONCE[3], &ONCE[3], &ONCE[2], &ONCE[3], &ONCE[3],
                                 &ONCE[3], &ONCE[3], &ONCE[3], &ONCE[3]};
    g_message_len = 20u;
    for (embed_u32 levels = 1u; levels < 9u; levels++)
    {
        sign_levels(levels, once, TREES);
        TEST_ASSERT_TRUE(verify_hss());
        put32(g_signature, levels);
        TEST_ASSERT_FALSE(verify_hss());
        put32(g_key, levels + 1u);
        TEST_ASSERT_FALSE(verify_hss());
    }
    put32(g_key, 0u);
    put32(g_signature, 0xFFFFFFFFu);
    TEST_ASSERT_FALSE(verify_hss());
}

// NIST SP 800-208 sec 4: "the hash function used for the tree at level 0 shall be used for every LMS tree at every
// other level."
void test_two_hash_functions_in_one_tree(void)
{
    const Once *const same[2] = {&ONCE[3], &ONCE[2]};
    const Once *const longer[2] = {&ONCE[3], &ONCE[11]};
    const Once *const shorter[2] = {&ONCE[3], &ONCE[7]};
    g_message_len = 20u;
    sign_levels(2u, same, TREES);
    TEST_ASSERT_TRUE(verify_hss());
    sign_levels(2u, longer, TREES);
    TEST_ASSERT_FALSE(verify_hss());
    sign_levels(2u, shorter, TREES);
    TEST_ASSERT_FALSE(verify_hss());
}

// The first level signs a key below it, and the type of that key is in no document.
void test_a_signed_key_with_an_unknown_type(void)
{
    static embed_u8 first[4096];
    embed_u8 key[56];
    fill_bytes(g_message, 0xFFu, 56u);
    g_message_len = 56u;
    sign(&ONCE[3], &TREES[0], 1u);
    TEST_ASSERT_TRUE(verify());
    put(first, g_signature, g_signature_len);
    put32(g_signature, 1u);
    put(g_signature + 4u, first, g_signature_len);
    fill_bytes(g_signature + 4u + g_signature_len, 0xFFu, 56u);
    g_signature_len += 60u;
    put(key, g_key, g_key_len);
    put32(g_key, 2u);
    put(g_key + 4u, key, g_key_len);
    g_key_len += 4u;
    TEST_ASSERT_FALSE(verify_hss());
}
