// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file slh_dsa.c
 * @brief SLH-DSA and HashSLH-DSA of FIPS 205, in the caller's working set.
 *
 * Each hash of the scheme starts with the public seed. For the SHA2 sets the seed fills one block, so the working set
 * keeps the state behind that block, and each hash starts from a copy of it.
 *
 * The values of a long hash go in one at a time, so no buffer has all of them. One walk over the leaves gives the root
 * of a tree and the path of one leaf, with one node for each height.
 */

#include "src/common.h"
#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/pqc/slh_dsa.h"
#include "src/crypto/reveal.h"

#if IDEMIP_ENABLE_SLH_DSA

#include "endian/endian.h"

EMBED_BEGIN_DECLS

#define SLH_N_MAX 32u       ///< the octets of the longest node
#define SLH_LAST_DIGIT 15u  ///< w - 1: the last step of a chain
#define SLH_SUM_DIGITS 3u   ///< len2: the digits of a checksum, FIPS 205 sec 3.1
#define SLH_DIGITS_MAX 67u  ///< the digits of the longest message, with those of its checksum
#define SLH_HEIGHT_MAX 14u  ///< the height of the highest tree
#define SLH_ADDRESS_LEN 32u ///< the octets of an address
#define SLH_SHORT_LEN 22u   ///< the octets of a compressed address

// The types of an address, FIPS 205 sec 4.2.
//
// FIPS 205 sec 4.2 has the types of an address.
#define SLH_WOTS_HASH 0u
#define SLH_WOTS_PK 1u
#define SLH_TREE 2u
#define SLH_FORS_TREE 3u
#define SLH_FORS_ROOTS 4u
#define SLH_WOTS_PRF 5u
#define SLH_FORS_PRF 6u

// The places in an address.
#define SLH_AT_TREE 4u
#define SLH_AT_TYPE 16u
#define SLH_AT_PAIR 20u
#define SLH_AT_CHAIN 24u ///< also the height of a node in a tree
#define SLH_AT_HASH 28u  ///< also the index of a node in a tree

#define SLH_NO_LEAF 0xFFFFFFFFu ///< a walk over a tree that writes no path

typedef struct
{
    SlhDsaSizes sizes;
    embed_u8 len;           ///< n: the octets of a node
    embed_u8 layers;        ///< d: the trees of a signature, one above the other
    embed_u8 tree_height;   ///< h' = h / d
    embed_u8 forest_height; ///< a: the height of a tree of the forest
    embed_u8 forest_trees;  ///< k
    embed_u8 digest_len;    ///< m: the octets of the digest of a message
} SlhSet;

// FIPS 205 sec 11 Table 2. The SHA2 sets come first, and the SHAKE sets have the same numbers.
#define SLH_SHA2_SETS 6u
static const SlhSet SLH_SETS[SLH_SHA2_SETS] = {
    {{32u, 64u, 7856u}, 16u, 7u, 9u, 12u, 14u, 30u},   {{32u, 64u, 17088u}, 16u, 22u, 3u, 6u, 33u, 34u},
    {{48u, 96u, 16224u}, 24u, 7u, 9u, 14u, 17u, 39u},  {{48u, 96u, 35664u}, 24u, 22u, 3u, 8u, 33u, 42u},
    {{64u, 128u, 29792u}, 32u, 8u, 8u, 14u, 22u, 47u}, {{64u, 128u, 49856u}, 32u, 17u, 4u, 9u, 35u, 49u},
};

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    embed_u32 seeded[IDEMIP_SHA256_STREAM_BYTES / 4u];    ///< SHA-256 behind the block with the seed
    embed_u32 seeded_wide[IDEMIP_SHA512_WORK_BYTES / 4u]; ///< SHA-512 behind the block with the seed
    embed_u32 hash[IDEMIP_SHA512_WORK_BYTES / 4u];        ///< a hash with one or two values
    embed_u32 list[IDEMIP_SHA512_WORK_BYTES / 4u];        ///< a hash with many values
    embed_u32 message[IDEMIP_SHA512_WORK_BYTES / 4u];     ///< a hash of the message
    embed_u8 address[SLH_ADDRESS_LEN];                    ///< the place of the current work
    embed_u8 other[SLH_ADDRESS_LEN];                      ///< its place with a different type
    embed_u8 node[SLH_N_MAX];                             ///< the value of a chain, or the root of a tree of the forest
    embed_u8 root[SLH_N_MAX];                             ///< what the next layer signs
    embed_u8 seeds[3u * SLH_N_MAX];                       ///< the seeds of a new key, or the random octets
    embed_u8 digest[SLH_N_MAX + (2u * SLH_N_MAX)];        ///< the digest of the message
    embed_u8 stack[(SLH_HEIGHT_MAX + 1u) * SLH_N_MAX];    ///< the nodes that have no neighbor yet
    embed_u8 heights[SLH_HEIGHT_MAX + 2u];                ///< the height of each of them
    embed_u8 before[IDEMIP_PREHASH_MAX_LEN + 1u];         ///< the hash of the message, for HashSLH-DSA
    embed_u16 digits[SLH_DIGITS_MAX + 1u];                ///< the digits of a node, or the indexes of the forest
    embed_u8 spare[12];                                   ///< makes the size a multiple of 8
} SlhWork;
EMBED_STATIC_ASSERT(EMBED_SIZEOF(SlhWork) == IDEMIP_SLH_DSA_WORK_BYTES,
                    "IDEMIP_SLH_DSA_WORK_BYTES must span the hashes, the addresses, the nodes and the digests");
EMBED_STATIC_ASSERT(IDEMIP_SHA256_STREAM_BYTES % 8u == 0u && IDEMIP_SHA512_WORK_BYTES % 8u == 0u,
                    "each hash of the working set must start on 8 octets");
EMBED_STATIC_ASSERT(IDEMIP_SHA256_STREAM_BYTES <= IDEMIP_SHA512_WORK_BYTES &&
                        IDEMIP_SHA3_WORK_BYTES <= IDEMIP_SHA512_WORK_BYTES &&
                        IDEMIP_PREHASH_WORK_BYTES <= IDEMIP_SHA512_WORK_BYTES,
                    "the place of a hash must hold the working set of each function");

#define SLH_WORK(w) ((SlhWork *)(void *)(w))
#define SLH_OCTETS(words) ((embed_u8 *)(void *)(words))

// One call: the working set, the set, and the parts of the key. A verification has no secret seed.
typedef struct
{
    SlhWork *set;
    const SlhSet *param;
    const embed_u8 *seed;   ///< PK.seed
    const embed_u8 *root;   ///< PK.root
    const embed_u8 *secret; ///< SK.seed
    embed_bool shake;       ///< EMBED_FALSE for the SHA2 sets
    embed_bool wide;        ///< EMBED_TRUE for the SHA2 sets above category 1, where long hashes are SHA-512
} SlhCall;

static void slh_copy(embed_u8 *out, const embed_u8 *in, embed_word len)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = in, .size = len);
}

// --- the addresses ----------------------------------------------------------

// FIPS 205 sec 4.3: the tree has 12 octets, and an index of a tree here has 8 octets at most.
//
// FIPS 205 sec 4.3 has the parts of an address.
//
// FIPS 205 sec 4.4 Algorithm 3 steps 1 to 6.
static void slh_address_tree(embed_u8 *address, embed_u32 layer, embed_u64 tree)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = address, .val = layer, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = address + SLH_AT_TREE, .val = 0u, .width = MMGR_ENDIAN_32);
    // Explicit casts keep the high word and the low word.
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = address + SLH_AT_TREE + 4u, .val = (embed_u32)(tree >> 32),
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = address + SLH_AT_TREE + 8u, .val = (embed_u32)tree,
               .width = MMGR_ENDIAN_32);
}

// FIPS 205 sec 4.3: a new type clears the 12 octets behind it.
static void slh_address_type(embed_u8 *address, embed_u32 type, embed_u32 pair)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = address + SLH_AT_TYPE, .val = type, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = address + SLH_AT_PAIR, .val = pair, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = address + SLH_AT_CHAIN, .val = 0u, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = address + SLH_AT_HASH, .val = 0u, .width = MMGR_ENDIAN_32);
}

// The address of the current key pair with a different type.
static embed_u8 *slh_address_other(const SlhCall *call, embed_u32 type)
{
    // Explicit cast narrows the read to its width.
    SlhWork *const set = call->set;
    slh_copy(set->other, set->address, SLH_AT_TYPE);
    slh_address_type(set->other, type,
                     (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = set->address + SLH_AT_PAIR,
                                           .width = MMGR_ENDIAN_32));
    return set->other;
}

// --- the hashes -------------------------------------------------------------

static void slh_take(const SlhCall *call, embed_u8 *hash, embed_bool wide, const embed_u8 *msg, embed_word len)
{
    if (call->shake)
    {
        (void)sha3.take(hash, msg, len);
    }
    else if (wide)
    {
        sha512.take(hash, msg, len);
    }
    else
    {
        sha256.take(hash, msg, len);
    }
}

// The first @p len octets of the hash.
static void slh_end(const SlhCall *call, embed_u8 *hash, embed_bool wide, embed_u8 *out, embed_word len)
{
    if (call->shake)
    {
        (void)sha3.close(hash);
        (void)sha3.squeeze(hash, out, len);
        return;
    }
    slh_copy(out, wide ? sha512.finish(hash) : sha256.finish(hash), len);
}

// Start a hash with no seed in front.
static void slh_plain(const SlhCall *call, embed_u8 *hash)
{
    if (call->shake)
    {
        (void)sha3.begin(hash, IDEMIP_SHAKE256_RATE, IDEMIP_SHAKE_DOMAIN);
    }
    else if (call->wide)
    {
        sha512.begin(hash);
    }
    else
    {
        sha256.begin(hash);
    }
}

// Start F, H, T or PRF: the public seed and the address.
//
// FIPS 205 sec 11.1: "shall be instantiated as follows for the SLH-DSA-SHAKE-128s, SLH-DSA-SHAKE-128f,
// SLH-DSA-SHAKE-192s, SLH-DSA-SHAKE-192f, SLH-DSA-SHAKE-256s, and SLH-DSA-SHAKE-256f parameter sets"
//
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
static void slh_begin(const SlhCall *call, embed_u8 *hash, embed_bool wide, const embed_u8 *address)
{
    SlhWork *const set = call->set;
    if (call->shake)
    {
        slh_plain(call, hash);
        (void)sha3.take(hash, call->seed, call->param->len);
        (void)sha3.take(hash, address, SLH_ADDRESS_LEN);
        return;
    }
    // FIPS 205 sec 11.2: a compressed address has the last octet of the layer, 8 octets of the tree, the last octet of
    // the type, and the 12 octets behind it.
    if (wide)
    {
        slh_copy(hash, SLH_OCTETS(set->seeded_wide), EMBED_SIZEOF(set->seeded_wide));
    }
    else
    {
        slh_copy(hash, SLH_OCTETS(set->seeded), EMBED_SIZEOF(set->seeded));
    }
    slh_take(call, hash, wide, address + 3u, 1u);
    slh_take(call, hash, wide, address + SLH_AT_TREE + 4u, 8u);
    slh_take(call, hash, wide, address + SLH_AT_PAIR - 1u, 13u);
}

// The states behind the block with the public seed.
static void slh_seed(const SlhCall *call)
{
    static const embed_u8 zeros[IDEMIP_SHA512_BLOCK] = {0u};
    const embed_word len = call->param->len;
    if (call->shake)
    {
        return;
    }
    embed_u8 *const narrow = SLH_OCTETS(call->set->seeded);
    sha256.begin(narrow);
    sha256.take(narrow, call->seed, len);
    sha256.take(narrow, zeros, IDEMIP_SHA256_BLOCK - len);
    if (call->wide)
    {
        embed_u8 *const wide = SLH_OCTETS(call->set->seeded_wide);
        sha512.begin(wide);
        sha512.take(wide, call->seed, len);
        sha512.take(wide, zeros, IDEMIP_SHA512_BLOCK - len);
    }
}

// F of one value, or PRF of the secret seed. The output can have the place of the input.
static void slh_one(const SlhCall *call, const embed_u8 *address, const embed_u8 *value, embed_u8 *out)
{
    embed_u8 *const hash = SLH_OCTETS(call->set->hash);
    slh_begin(call, hash, EMBED_FALSE, address);
    slh_take(call, hash, EMBED_FALSE, value, call->param->len);
    slh_end(call, hash, EMBED_FALSE, out, call->param->len);
}

// H of two nodes. The output can have the place of an input.
static void slh_two(const SlhCall *call, const embed_u8 *left, const embed_u8 *right, embed_u8 *out)
{
    embed_u8 *const hash = SLH_OCTETS(call->set->hash);
    slh_begin(call, hash, call->wide, call->set->address);
    slh_take(call, hash, call->wide, left, call->param->len);
    slh_take(call, hash, call->wide, right, call->param->len);
    slh_end(call, hash, call->wide, out, call->param->len);
}

// T of many values: start it, add a value, and end it.
static void slh_list_begin(const SlhCall *call, embed_u32 type)
{
    slh_begin(call, SLH_OCTETS(call->set->list), call->wide, slh_address_other(call, type));
}

static void slh_list_take(const SlhCall *call, const embed_u8 *value)
{
    slh_take(call, SLH_OCTETS(call->set->list), call->wide, value, call->param->len);
}

static void slh_list_end(const SlhCall *call, embed_u8 *out)
{
    slh_end(call, SLH_OCTETS(call->set->list), call->wide, out, call->param->len);
}

// --- the one-time signature -------------------------------------------------

// Numbers of @p bits bits from the octets, with the high bits first.
//
// FIPS 205 sec 4.4 Algorithm 4 steps 1 to 13.
//
// FIPS 205 sec 4.4: "X must be at least ⌈out_len ⋅ b/8⌉ bytes in length."
//
// FIPS 205 sec 3.1: "Implementations of SLH-DSA shall not use floating-point arithmetic".
static void slh_digits(const embed_u8 *in, embed_u32 bits, embed_u32 count, embed_u16 *out)
{
    embed_u32 hold = 0u;
    embed_u32 have = 0u;
    for (embed_u32 at = 0u; at < count; at++)
    {
        while (have < bits)
        {
            hold = (hold << 8) | *in;
            in++;
            have += 8u;
        }
        have -= bits;
        // Explicit cast narrows a number of 14 bits at most. The shift of the next octets takes the used bits out.
        out[at] = (embed_u16)((hold >> have) & ((1u << bits) - 1u));
    }
}

// The digits of the node that a layer signs, and the digits of their checksum. The return is their count.
//
// FIPS 205 sec 5.2: a person can go up a chain with no secret. The checksum goes down where a digit goes up, so its
// chains stop such a change.
static embed_u32 slh_node_digits(const SlhCall *call)
{
    embed_u16 *const digits = call->set->digits;
    const embed_u32 count = 2u * (embed_u32)call->param->len;
    slh_digits(call->set->root, 4u, count, digits);
    embed_u32 sum = 0u;
    for (embed_u32 at = 0u; at < count; at++)
    {
        sum += SLH_LAST_DIGIT - digits[at];
    }
    // Explicit casts narrow a digit of 4 bits. The sum is 960 at most.
    digits[count] = (embed_u16)(sum >> 8);
    digits[count + 1u] = (embed_u16)((sum >> 4) & 15u);
    digits[count + 2u] = (embed_u16)(sum & 15u);
    return count + SLH_SUM_DIGITS;
}

// Go along the chain @p chain from the step @p from to the step @p to.
//
// FIPS 205 sec 5 Algorithm 5 steps 1 to 6.
//
// FIPS 205 sec 5: "The type in ADRS must be set to WOTS_HASH, and the layer address, tree address, key pair address,
// and chain address must be set to the address of the chain being computed."
static void slh_chain(const SlhCall *call, embed_u32 chain, embed_u32 from, embed_u32 to, embed_u8 *value)
{
    embed_u8 *const address = call->set->address;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = address + SLH_AT_CHAIN, .val = chain, .width = MMGR_ENDIAN_32);
    for (embed_u32 step = from; step < to; step++)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = address + SLH_AT_HASH, .val = step, .width = MMGR_ENDIAN_32);
        slh_one(call, address, value, value);
    }
}

// The secret start of a chain of the current key pair.
static void slh_chain_secret(const SlhCall *call, embed_u32 chain, embed_u8 *out)
{
    embed_u8 *const address = slh_address_other(call, SLH_WOTS_PRF);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = address + SLH_AT_CHAIN, .val = chain, .width = MMGR_ENDIAN_32);
    slh_one(call, address, call->secret, out);
}

// The public key of the current key pair, which is a leaf of a tree.
//
// FIPS 205 sec 5.1 Algorithm 6 steps 1 to 14.
//
// FIPS 205 sec 5.1: "The type in the address ADRS must be set to WOTS_HASH, and the layer address, tree address, and
// key pair address must encode the address of the WOTS+ public key to be generated."
static void slh_pair_public(const SlhCall *call, embed_u8 *out)
{
    embed_u8 *const node = call->set->node;
    const embed_u32 count = (2u * (embed_u32)call->param->len) + SLH_SUM_DIGITS;
    slh_list_begin(call, SLH_WOTS_PK);
    for (embed_u32 chain = 0u; chain < count; chain++)
    {
        slh_chain_secret(call, chain, node);
        slh_chain(call, chain, 0u, SLH_LAST_DIGIT, node);
        slh_list_take(call, node);
    }
    slh_list_end(call, out);
}

// The signature of the root by the current key pair.
//
// FIPS 205 sec 5.2 Algorithm 7 steps 1 to 17.
//
// FIPS 205 sec 5.2: "The type in the address ADRS must be set to WOTS_HASH, and the layer address, tree address, and
// key pair address must encode the address of the WOTS+ key that is used to sign the message."
//
// FIPS 205 sec 3.2: "cryptographic modules should not make interfaces to these components available to applications."
static void slh_pair_sign(const SlhCall *call, embed_u8 *out)
{
    const embed_u32 count = slh_node_digits(call);
    for (embed_u32 chain = 0u; chain < count; chain++)
    {
        slh_chain_secret(call, chain, out);
        slh_chain(call, chain, 0u, call->set->digits[chain], out);
        out += call->param->len;
    }
}

// The public key of a signature of the root goes to the place of the root.
//
// FIPS 205 sec 5.3 Algorithm 8 steps 1 to 16.
//
// FIPS 205 sec 5.3: "The type of the address ADRS must be set to WOTS_HASH, and the layer address, tree address, and
// key pair address must encode the address of the WOTS+ key that was used to sign the message."
static void slh_pair_recover(const SlhCall *call, const embed_u8 *signature)
{
    embed_u8 *const node = call->set->node;
    const embed_u32 count = slh_node_digits(call);
    slh_list_begin(call, SLH_WOTS_PK);
    for (embed_u32 chain = 0u; chain < count; chain++)
    {
        slh_copy(node, signature, call->param->len);
        slh_chain(call, chain, call->set->digits[chain], SLH_LAST_DIGIT, node);
        slh_list_take(call, node);
        signature += call->param->len;
    }
    slh_list_end(call, call->set->root);
}

// --- the trees --------------------------------------------------------------

// The secret value of the leaf @p index of the forest.
//
// FIPS 205 sec 8.1 Algorithm 14 steps 1 to 5.
//
// FIPS 205 sec 8.1: "The type in the address ADRS must be set to FORS_TREE, and the tree address and key pair address
// must be set to the index of the WOTS+ key within the XMSS tree that signs the FORS key." "The layer address must be
// set to zero."
static void slh_forest_secret(const SlhCall *call, embed_u32 index, embed_u8 *out)
{
    embed_u8 *const address = slh_address_other(call, SLH_FORS_PRF);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = address + SLH_AT_HASH, .val = index, .width = MMGR_ENDIAN_32);
    slh_one(call, address, call->secret, out);
}

// The address of the node @p index at @p height. The type of a forest does not change.
static void slh_address_node(const SlhCall *call, embed_bool forest, embed_u32 height, embed_u32 index)
{
    embed_u8 *const address = call->set->address;
    if (!forest)
    {
        slh_address_type(address, SLH_TREE, 0u);
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = address + SLH_AT_CHAIN, .val = height, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = address + SLH_AT_HASH, .val = index, .width = MMGR_ENDIAN_32);
}

static void slh_leaf(const SlhCall *call, embed_bool forest, embed_u32 index, embed_u8 *out)
{
    embed_u8 *const address = call->set->address;
    if (forest)
    {
        slh_forest_secret(call, index, out);
        slh_address_node(call, forest, 0u, index);
        slh_one(call, address, out, out);
        return;
    }
    slh_address_type(address, SLH_WOTS_HASH, index);
    slh_pair_public(call, out);
}

// The root of the tree with 2^height leaves from the leaf @p first on. The path of the leaf @p wanted of the tree goes
// to @p path. The walk goes over the leaves in their order, and two nodes of one height become the node above them.
//
// FIPS 205 sec 6.1 Algorithm 9 steps 1 to 13. FIPS 205 sec 8.2 Algorithm 15 steps 1 to 13.
// FIPS 205 sec 6.2 Algorithm 10 steps 1 to 4.
//
// FIPS 205 sec 6.1: "The address ADRS must have the layer address and tree address set to the XMSS tree within which
// the node is being computed." "The target node height and index must satisfy".
//
// FIPS 205 sec 8.2: "The address ADRS must have the layer address set to zero (since the XMSS tree that signs a FORS
// key is always at layer 0)". "The target node height and index must satisfy".
static void slh_tree(const SlhCall *call, embed_bool forest, embed_u32 first, embed_u32 height, embed_u32 wanted,
                     embed_u8 *path, embed_u8 *root)
{
    SlhWork *const set = call->set;
    const embed_word len = call->param->len;
    embed_u32 depth = 0u;
    for (embed_u32 leaf = 0u; leaf < (1u << height); leaf++)
    {
        embed_u8 *node = set->stack + (depth * len);
        embed_u32 level = 0u;
        slh_leaf(call, forest, first + leaf, node);
        while (depth != 0u && set->heights[depth - 1u] == level)
        {
            // The node is the right one of two, and the left one is under it. Where the wanted leaf is below one
            // of them, the path has the other one. A walk with no wanted leaf is never below them.
            if (((wanted ^ leaf) >> level) <= 1u)
            {
                slh_copy(path + (level * len), ((wanted >> level) & 1u) != 0u ? (node - len) : node, len);
            }
            level++;
            slh_address_node(call, forest, level, (first + leaf) >> level);
            slh_two(call, node - len, node, node - len);
            node -= len;
            depth--;
        }
        // Explicit cast narrows a height that is 14 at most.
        set->heights[depth] = (embed_u8)level;
        depth++;
    }
    slh_copy(root, set->stack, len);
}

// Go up from the leaf @p leaf of a tree with its path. The root takes the place of the node.
//
// FIPS 205 sec 6.3 Algorithm 11 steps 6 to 19.
//
// FIPS 205 sec 6.3: "The address ADRS must be set to the layer address and tree address of the XMSS key that was used
// to sign the message, and the index idx must be the index of the WOTS+ key within the XMSS tree that was used to sign
// the message."
static void slh_climb(const SlhCall *call, embed_bool forest, embed_u32 first, embed_u32 leaf, embed_u32 height,
                      const embed_u8 *path, embed_u8 *node)
{
    for (embed_u32 level = 0u; level < height; level++)
    {
        const embed_bool right = (embed_bool)(((leaf >> level) & 1u) != 0u);
        slh_address_node(call, forest, level + 1u, (first + leaf) >> (level + 1u));
        slh_two(call, right ? path : node, right ? node : path, node);
        path += call->param->len;
    }
}

// --- the forest -------------------------------------------------------------

// The signature of the digest, and the public key of the forest at the place of the root. The return is the end of the
// signature.
//
// FIPS 205 sec 8.3 Algorithm 16 steps 1 to 11.
//
// FIPS 205 sec 8.3: "The address ADRS must have the layer address set to zero".
static embed_u8 *slh_forest_sign(const SlhCall *call, embed_u8 *out)
{
    SlhWork *const set = call->set;
    const SlhSet *const param = call->param;
    slh_digits(set->digest, param->forest_height, param->forest_trees, set->digits);
    slh_list_begin(call, SLH_FORS_ROOTS);
    for (embed_u32 tree = 0u; tree < param->forest_trees; tree++)
    {
        const embed_u32 first = tree << param->forest_height;
        slh_forest_secret(call, first + set->digits[tree], out);
        out += param->len;
        slh_tree(call, EMBED_TRUE, first, param->forest_height, set->digits[tree], out, set->node);
        out += (embed_word)param->forest_height * param->len;
        slh_list_take(call, set->node);
    }
    slh_list_end(call, set->root);
    idemip_reveal(set->root, EMBED_SIZEOF(set->root)); // a verification makes it from the signature
    return out;
}

// The public key of the forest from a signature of the digest, at the place of the root. The return is the end of the
// signature.
//
// FIPS 205 sec 8.4 Algorithm 17 steps 1 to 25.
//
// FIPS 205 sec 8.4: "The address ADRS must have the layer address set to zero".
static const embed_u8 *slh_forest_recover(const SlhCall *call, const embed_u8 *signature)
{
    SlhWork *const set = call->set;
    const SlhSet *const param = call->param;
    slh_digits(set->digest, param->forest_height, param->forest_trees, set->digits);
    slh_list_begin(call, SLH_FORS_ROOTS);
    for (embed_u32 tree = 0u; tree < param->forest_trees; tree++)
    {
        const embed_u32 first = tree << param->forest_height;
        slh_address_node(call, EMBED_TRUE, 0u, first + set->digits[tree]);
        slh_one(call, set->address, signature, set->node);
        signature += param->len;
        slh_climb(call, EMBED_TRUE, first, set->digits[tree], param->forest_height, signature, set->node);
        signature += (embed_word)param->forest_height * param->len;
        slh_list_take(call, set->node);
    }
    slh_list_end(call, set->root);
    return signature;
}

// --- the layers of the trees ------------------------------------------------

// The octets of a signature of one key pair.
static embed_word slh_pair_len(const SlhSet *param)
{
    // Explicit cast narrows the octets of one key pair, 2144 at most.
    return (embed_word)(((2u * (embed_word)param->len) + SLH_SUM_DIGITS) * param->len);
}

// The next tree and its leaf come from the index of the tree below.
static embed_u32 slh_next_leaf(const SlhSet *param, embed_u64 *tree)
{
    // Explicit cast narrows an index of 9 bits at most.
    const embed_u32 leaf = (embed_u32)(*tree & ((1u << param->tree_height) - 1u));
    *tree >>= param->tree_height;
    return leaf;
}

// Each layer signs the root of the layer below it, and the first one signs the public key of the forest.
//
// FIPS 205 sec 7.1 Algorithm 12 steps 1 to 17. FIPS 205 sec 6.2 Algorithm 10 steps 5 to 9.
//
// FIPS 205 sec 7.1 has the signature of the layers.
//
// FIPS 205 sec 6.2: "The address ADRS must have the layer address and tree address set to the XMSS key that is being
// used to sign the message, and the index idx must be the index of the WOTS+ key within the XMSS tree that will be used
// to sign the message."
static void slh_layers_sign(const SlhCall *call, embed_u64 tree, embed_u32 leaf, embed_u8 *out)
{
    SlhWork *const set = call->set;
    const SlhSet *const param = call->param;
    for (embed_u32 layer = 0u; layer < param->layers; layer++)
    {
        slh_address_tree(set->address, layer, tree);
        slh_address_type(set->address, SLH_WOTS_HASH, leaf);
        slh_pair_sign(call, out);
        out += slh_pair_len(param);
        slh_tree(call, EMBED_FALSE, 0u, param->tree_height, leaf, out, set->root);
        idemip_reveal(set->root, EMBED_SIZEOF(set->root)); // a verification makes it from the signature
        out += (embed_word)param->tree_height * param->len;
        leaf = slh_next_leaf(param, &tree);
    }
}

// The root of the last layer must be the public key.
//
// FIPS 205 sec 7.2 Algorithm 13 steps 1 to 17. FIPS 205 sec 6.3 Algorithm 11 steps 1 to 5.
//
// FIPS 205 sec 7.2 has the check of the layers.
static embed_bool slh_layers_verify(const SlhCall *call, embed_u64 tree, embed_u32 leaf, const embed_u8 *signature)
{
    SlhWork *const set = call->set;
    const SlhSet *const param = call->param;
    for (embed_u32 layer = 0u; layer < param->layers; layer++)
    {
        slh_address_tree(set->address, layer, tree);
        slh_address_type(set->address, SLH_WOTS_HASH, leaf);
        slh_pair_recover(call, signature);
        signature += slh_pair_len(param);
        slh_climb(call, EMBED_FALSE, 0u, leaf, param->tree_height, signature, set->root);
        signature += (embed_word)param->tree_height * param->len;
        leaf = slh_next_leaf(param, &tree);
    }
    return span.eq(set->root, call->root, param->len);
}

// --- the message ------------------------------------------------------------

// What a signature covers: the head, the context, and the message or its hash.
typedef struct
{
    embed_u8 head[2];
    const embed_u8 *context;
    embed_word context_len;
    const embed_u8 *octets;
    embed_word len;
} SlhParts;

// FIPS 205 sec 10.2.1 Algorithm 22 steps 1 to 8. FIPS 205 sec 10.2.2 Algorithm 23 steps 1 to 24.
// FIPS 205 sec 10.3 Algorithm 24 steps 1 to 4.
// FIPS 205 sec 10.3 Algorithm 25 steps 1 to 20.
//
// FIPS 205 sec 10.2.2 has the hash in front of a signature.
static embed_bool slh_parts(const SlhCall *call, const SlhDsaMessage *message, SlhParts *parts)
{
    SlhWork *const set = call->set;
    if (message->form > IDEMIP_SLH_DSA_PREHASH || message->context_len > IDEMIP_SLH_DSA_CONTEXT_MAX)
    {
        return EMBED_FALSE;
    }
    // Explicit casts narrow a form that is 1 at most and a length that is 255 at most.
    parts->head[0] = (embed_u8)message->form;
    parts->head[1] = (embed_u8)message->context_len;
    parts->context = message->context;
    parts->context_len = message->context_len;
    parts->octets = message->octets;
    parts->len = message->len;
    if (message->form == IDEMIP_SLH_DSA_PREHASH)
    {
        if (prehash.strength(message->hash) < 8u * (embed_u32)call->param->len)
        {
            return EMBED_FALSE;
        }
        parts->len = prehash.make(SLH_OCTETS(set->message), message->hash, message->octets, message->len, set->before);
        parts->octets = set->before;
    }
    return EMBED_TRUE;
}

static void slh_take_parts(const SlhCall *call, const SlhParts *parts)
{
    embed_u8 *const hash = SLH_OCTETS(call->set->message);
    slh_take(call, hash, call->wide, parts->head, EMBED_SIZEOF(parts->head));
    slh_take(call, hash, call->wide, parts->context, parts->context_len);
    slh_take(call, hash, call->wide, parts->octets, parts->len);
}

// PRF_msg: the number that makes the digest of the message random. The random octets are in the working set.
//
// FIPS 205 sec 11.2.2: "shall be instantiated as follows for the SLH-DSA-SHA2-192s, SLH-DSA-SHA2-192f,
// SLH-DSA-SHA2-256s, and SLH-DSA-SHA2-256f parameter sets"
//
// FIPS 205 sec 11.2.2: "shall be instantiated as follows for the SLH-DSA-SHA2-192s".
static void slh_randomizer(const SlhCall *call, const embed_u8 *key, const SlhParts *parts, embed_u8 *out)
{
    embed_u8 *const hash = SLH_OCTETS(call->set->message);
    const embed_word len = call->param->len;
    if (call->shake)
    {
        slh_plain(call, hash);
        slh_take(call, hash, EMBED_FALSE, key, len);
    }
    else if (call->wide)
    {
        sha512.hmac_begin(hash, key, len);
    }
    else
    {
        sha256.hmac_begin(hash, key, len);
    }
    slh_take(call, hash, call->wide, call->set->seeds, len);
    slh_take_parts(call, parts);
    if (call->shake)
    {
        slh_end(call, hash, EMBED_FALSE, out, len);
        return;
    }
    slh_copy(out, call->wide ? sha512.hmac_finish(hash) : sha256.hmac_finish(hash), len);
}

// H_msg: the digest of the message. The SHA2 sets make a digest of the parts, and MGF1 of RFC 8017 appendix B.2.1 makes
// it longer.
static void slh_message_digest(const SlhCall *call, const embed_u8 *randomizer, const SlhParts *parts)
{
    SlhWork *const set = call->set;
    embed_u8 *const hash = SLH_OCTETS(set->message);
    const SlhSet *const param = call->param;
    slh_plain(call, hash);
    slh_take(call, hash, call->wide, randomizer, param->len);
    slh_take(call, hash, call->wide, call->seed, param->len);
    slh_take(call, hash, call->wide, call->root, param->len);
    slh_take_parts(call, parts);
    if (call->shake)
    {
        slh_end(call, hash, EMBED_FALSE, set->digest, param->digest_len);
        return;
    }
    const embed_u32 block = call->wide ? IDEMIP_SHA512_LEN : IDEMIP_SHA256_LEN;
    embed_u8 *const inner = set->stack;
    // Explicit cast narrows the octets of a digest, 64 at most.
    slh_end(call, hash, call->wide, inner, (embed_word)block);
    for (embed_u32 have = 0u; have < param->digest_len; have += block)
    {
        const embed_u32 left = param->digest_len - have;
        // Explicit cast narrows a count that is 1 at most.
        const embed_u8 count[4] = {0u, 0u, 0u, (embed_u8)(have >> 5)};
        slh_plain(call, hash);
        slh_take(call, hash, call->wide, randomizer, param->len);
        slh_take(call, hash, call->wide, call->seed, param->len);
        // Explicit cast narrows the octets of a digest, 64 at most.
        slh_take(call, hash, call->wide, inner, (embed_word)block);
        slh_take(call, hash, call->wide, count, EMBED_SIZEOF(count));
        // Explicit cast narrows the octets of a digest, 64 at most.
        slh_end(call, hash, call->wide, set->digest + have, (embed_word)((left < block) ? left : block));
    }
}

// A number from octets, with the high octet first.
//
// FIPS 205 sec 4.4 Algorithm 2 steps 1 to 5.
static embed_u64 slh_number(const embed_u8 *in, embed_u32 len)
{
    return EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = in, .width = (mmgr_endian_width)(len));
}

// The tree and the key pair that the digest selects. They go to the address of the forest too.
//
// FIPS 205 sec 9.2 Algorithm 19 steps 6 to 13. FIPS 205 sec 9.3 Algorithm 20 steps 9 to 16.
//
// FIPS 205 sec 9.3 selects the tree and the key pair too.
static embed_u32 slh_select(const SlhCall *call, embed_u64 *tree)
{
    SlhWork *const set = call->set;
    const SlhSet *const param = call->param;
    const embed_u32 tree_bits = (embed_u32)param->tree_height * ((embed_u32)param->layers - 1u);
    const embed_u32 tree_len = (tree_bits + 7u) >> 3;
    const embed_u8 *const place = set->digest + ((((embed_u32)param->forest_trees * param->forest_height) + 7u) >> 3);
    // A tree has 64 bits at most, so the shift of the mask is 63 at most.
    *tree = slh_number(place, tree_len) & (0xFFFFFFFFFFFFFFFFu >> (64u - tree_bits));
    // Explicit cast narrows a number of two octets at most.
    const embed_u32 leaf = (embed_u32)slh_number(place + tree_len, ((embed_u32)param->tree_height + 7u) >> 3) &
                           ((1u << param->tree_height) - 1u);
    slh_address_tree(set->address, 0u, *tree);
    slh_address_type(set->address, SLH_FORS_TREE, leaf);
    return leaf;
}

// --- the entries ------------------------------------------------------------

static const SlhSet *slh_param(embed_u32 set)
{
    return (set < IDEMIP_SLH_DSA_SETS) ? &SLH_SETS[set % SLH_SHA2_SETS] : EMBED_NULL;
}

static SlhCall slh_call(embed_u8 *work, embed_u32 set, const embed_u8 *secret, const embed_u8 *key)
{
    const SlhSet *const param = slh_param(set);
    const embed_bool shake = (embed_bool)(set >= SLH_SHA2_SETS);
    return (SlhCall){.set = SLH_WORK(work),
                     .param = param,
                     .seed = key,
                     .root = key + param->len,
                     .secret = secret,
                     .shake = shake,
                     .wide = (embed_bool)(!shake && param->len != 16u)};
}

const SlhDsaSizes *idemip_slh_dsa_sizes(embed_u32 set)
{
    const SlhSet *const param = slh_param(set);
    return (param != EMBED_NULL) ? &param->sizes : EMBED_NULL;
}

// The root of the last tree goes to the working set.
//
// FIPS 205 sec 9.1 Algorithm 18 steps 1 to 3.
static void slh_top(const SlhCall *call)
{
    SlhWork *const set = call->set;
    slh_seed(call);
    slh_address_tree(set->address, (embed_u32)call->param->layers - 1u, 0u);
    slh_tree(call, EMBED_FALSE, 0u, call->param->tree_height, SLH_NO_LEAF, EMBED_NULL, set->root);
}

// FIPS 205 sec 10.1 Algorithm 21 steps 1 to 7. FIPS 205 sec 9.1 Algorithm 18 steps 1 to 4.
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
embed_bool idemip_slh_dsa_generate(embed_u8 *work, embed_u32 set, RandomOctets random, embed_u8 *key, embed_u8 *secret)
{
    SlhWork *const own = SLH_WORK(work);
    const SlhSet *const param = slh_param(set);
    if (param == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    const embed_word len = param->len;
    const embed_bool good =
        (embed_bool)(random(own->seeds, len) && random(own->seeds + len, len) && random(own->seeds + (2u * len), len));
    if (good)
    {
        const SlhCall call = slh_call(work, set, own->seeds, own->seeds + (2u * len));
        slh_top(&call);
        slh_copy(secret, own->seeds, 3u * len);
        slh_copy(secret + (3u * len), own->root, len);
        slh_copy(key, secret + (2u * len), 2u * len);
    }
    return good;
}

// FIPS 205 sec 3.1: "the owner of the private key shall check that the private key is 4n bytes in length and shall use
// SK.seed and PK.seed to recompute PK.root and compare the newly generated value with the value in the private key
// currently held."
embed_bool idemip_slh_dsa_check(embed_u8 *work, embed_u32 set, const embed_u8 *secret, embed_word secret_len)
{
    const SlhWork *const own = SLH_WORK(work);
    const SlhSet *const param = slh_param(set);
    if (param == EMBED_NULL || secret_len != param->sizes.secret_len)
    {
        return EMBED_FALSE;
    }
    const SlhCall call = slh_call(work, set, secret, secret + (2u * (embed_word)param->len));
    slh_top(&call);
    const embed_bool good = span.eq(own->root, call.root, param->len);
    idemip_reveal(&good, EMBED_SIZEOF(good)); // the caller gets the verdict on the key
    return good;
}

// FIPS 205 sec 10.2.1 Algorithm 22 steps 1 to 10. FIPS 205 sec 10.2.2 Algorithm 23 steps 1 to 26.
// FIPS 205 sec 9.2 Algorithm 19 steps 1 to 19.
//
// FIPS 205 sec 9.2: the hedged variant takes new random octets for each signature.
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
embed_bool idemip_slh_dsa_sign(embed_u8 *work, embed_u32 set, RandomOctets random, const embed_u8 *secret,
                               embed_word secret_len, const SlhDsaMessage *message, embed_u8 *signature)
{
    SlhWork *const own = SLH_WORK(work);
    const SlhSet *const param = slh_param(set);
    if (param == EMBED_NULL || secret_len != param->sizes.secret_len)
    {
        return EMBED_FALSE;
    }
    const embed_word len = param->len;
    const SlhCall call = slh_call(work, set, secret, secret + (2u * len));
    SlhParts parts;
    const embed_bool good = (embed_bool)(slh_parts(&call, message, &parts) && random(own->seeds, len));
    if (good)
    {
        embed_u64 tree = 0u;
        slh_seed(&call);
        slh_randomizer(&call, secret + len, &parts, signature);
        slh_message_digest(&call, signature, &parts);
        // The digest selects the keys that sign, and the signature shows them.
        idemip_reveal(own->digest, EMBED_SIZEOF(own->digest));
        const embed_u32 leaf = slh_select(&call, &tree);
        slh_layers_sign(&call, tree, leaf, slh_forest_sign(&call, signature + len));
    }
    return good;
}

// FIPS 205 sec 10.3 Algorithm 24 steps 1 to 5. FIPS 205 sec 10.3 Algorithm 25 steps 1 to 21.
// FIPS 205 sec 9.3 Algorithm 20 steps 1 to 18.
//
// FIPS 205 sec 3.1: "implementations shall verify that the public key is 2n bytes in length."
embed_bool idemip_slh_dsa_verify(embed_u8 *work, embed_u32 set, const embed_u8 *key, embed_word key_len,
                                 const SlhDsaMessage *message, const embed_u8 *signature, embed_word signature_len)
{
    const SlhSet *const param = slh_param(set);
    if (param == EMBED_NULL || key_len != param->sizes.public_len || signature_len != param->sizes.signature_len)
    {
        return EMBED_FALSE;
    }
    const SlhCall call = slh_call(work, set, EMBED_NULL, key);
    SlhParts parts;
    embed_bool good = slh_parts(&call, message, &parts);
    if (good)
    {
        embed_u64 tree = 0u;
        slh_seed(&call);
        slh_message_digest(&call, signature, &parts);
        const embed_u32 leaf = slh_select(&call, &tree);
        good = slh_layers_verify(&call, tree, leaf, slh_forest_recover(&call, signature + param->len));
    }
    return good;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_SLH_DSA
