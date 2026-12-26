// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file lms.c
 * @brief The verifier of LMS and HSS, in the caller's working set.
 *
 * One hash takes the end of each chain while a second hash makes the steps, so no buffer has all the chains.
 *
 * The type numbers come in groups, one group for each hash function. LM-OTS has four types in a group, and LMS has
 * five. The groups of the two have the same sequence, so two types with one hash function have one group.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/pqc/lms.h"

#if IDEMIP_ENABLE_LMS

#include "endian/endian.h"

EMBED_BEGIN_DECLS

#define LMS_NAME_LEN 16u  ///< the octets of the identifier I of a key
#define LMS_GROUPS 4u     ///< the count of the hash functions
#define LMS_OTS_FIRST 1u  ///< the first type of LM-OTS
#define LMS_OTS_TYPES 4u  ///< the types of LM-OTS for one hash function
#define LMS_TREE_FIRST 5u ///< the first type of LMS
#define LMS_TREE_TYPES 5u ///< the types of LMS for one hash function

// The numbers that keep the hashes apart, RFC 8554 sec 7.1.
#define LMS_PUBLIC 0x8080u
#define LMS_MESSAGE 0x8181u
#define LMS_LEAF 0x8282u
#define LMS_NODE 0x8383u

// The places in the input of a hash: I, a number of 4 octets, and a number of 2 octets. A chain step has one octet
// more, and then the value.
#define LMS_AT_NUMBER LMS_NAME_LEN
#define LMS_AT_DOMAIN (LMS_NAME_LEN + 4u)
#define LMS_AT_STEP (LMS_NAME_LEN + 6u)
#define LMS_AT_VALUE (LMS_NAME_LEN + 7u)

// The hash functions, in the sequence of the groups.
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
static const TreeHash LMS_HASHES[LMS_GROUPS] = {
    {EMBED_FALSE, 32u}, {EMBED_FALSE, 24u}, {EMBED_TRUE, 32u}, {EMBED_TRUE, 24u}};

// A type of LM-OTS: w, the count p of the chains, and the shift ls of the checksum.
typedef struct
{
    uint16_t chains;
    uint8_t bits;
    uint8_t shift;
} LmsOnce;

// RFC 8554 sec 4.1 Table 1 for 32 octets, and RFC 9858 sec 2 for 24 octets.
static const LmsOnce LMS_ONCE_32[LMS_OTS_TYPES] = {{265u, 1u, 7u}, {133u, 2u, 6u}, {67u, 4u, 4u}, {34u, 8u, 0u}};
static const LmsOnce LMS_ONCE_24[LMS_OTS_TYPES] = {{200u, 1u, 8u}, {101u, 2u, 6u}, {51u, 4u, 4u}, {26u, 8u, 0u}};

// The digits of each type are in the digest and in the two octets of its checksum.
EMBED_STATIC_ASSERT(265u <= (8u * 34u) && (133u * 2u) <= (8u * 34u) && (67u * 4u) <= (8u * 34u) &&
                        (34u * 8u) <= (8u * 34u),
                    "a digit of LMS_ONCE_32 must be in the digest or in its checksum");
EMBED_STATIC_ASSERT(200u <= (8u * 26u) && (101u * 2u) <= (8u * 26u) && (51u * 4u) <= (8u * 26u) &&
                        (26u * 8u) <= (8u * 26u),
                    "a digit of LMS_ONCE_24 must be in the digest or in its checksum");

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    uint32_t hash[IDEMIP_TREE_HASH_WORK_BYTES / 4u];   ///< a hash with one or two values
    uint32_t list[IDEMIP_TREE_HASH_WORK_BYTES / 4u];   ///< the hash with the end of each chain
    uint8_t step[LMS_AT_VALUE + IDEMIP_TREE_HASH_MAX]; ///< the input of a hash
    uint8_t digest[IDEMIP_TREE_HASH_MAX + 2u];         ///< the digest of the message, and its checksum
    uint8_t node[IDEMIP_TREE_HASH_MAX];                ///< the node on the way up the tree
    uint8_t spare[7];                                  ///< makes the size a multiple of 8
} LmsWork;
EMBED_STATIC_ASSERT(sizeof(LmsWork) == IDEMIP_LMS_WORK_BYTES,
                    "IDEMIP_LMS_WORK_BYTES must span the hashes, the input of a step, the digest and the node");

#define LMS_WORK(w) ((LmsWork *)(void *)(w))
#define LMS_OCTETS(words) ((uint8_t *)(void *)(words))

// One public key, read from its octets.
typedef struct
{
    const TreeHash *hash;
    const LmsOnce *once;
    const uint8_t *name;  ///< I
    const uint8_t *root;  ///< T[1]
    uint32_t tree_type;   ///< the type of LMS
    uint32_t once_type;   ///< the type of LM-OTS
    size_t once_len;      ///< the octets of an LM-OTS signature
    size_t signature_len; ///< the octets of an LMS signature
    uint32_t height;      ///< h: the height of the tree
} LmsKey;

static void lms_copy(uint8_t *out, const uint8_t *in, size_t len)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = in, .size = len);
}

// Read a public key of LMS. The return is EMBED_FALSE where the octets are not one.
//
// NIST SP 800-208 sec 4: "the hash function used for the LMS system shall be the same as the hash function used in the
// LM-OTS keys."
//
// RFC 8554 sec 5.1: "these two hash functions SHOULD be the same".
//
// NIST SP 800-208 sec 4: "The height of the tree (h) shall be 5, 10, 15, 20, or 25."
//
// NIST SP 800-208 sec 8.2: "the cryptographic module shall support at least one LMS parameter set from Section 4 that
// uses the same hash function as the LM-OTS parameter set."
static embed_bool lms_key(const uint8_t *key, size_t len, LmsKey *out)
{
    if (len < 8u)
    {
        return EMBED_FALSE;
    }
    // Explicit cast narrows the read to its width.
    out->tree_type = (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = key, .width = MMGR_ENDIAN_32);
    // Explicit cast narrows the read to its width.
    out->once_type = (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = key + 4u, .width = MMGR_ENDIAN_32);
    // A type below the first one wraps, and is then above the last one.
    const uint32_t tree = out->tree_type - LMS_TREE_FIRST;
    const uint32_t once = out->once_type - LMS_OTS_FIRST;
    if (tree >= (LMS_GROUPS * LMS_TREE_TYPES) || once >= (LMS_GROUPS * LMS_OTS_TYPES) ||
        (tree / LMS_TREE_TYPES) != (once / LMS_OTS_TYPES))
    {
        return EMBED_FALSE;
    }
    out->hash = &LMS_HASHES[tree / LMS_TREE_TYPES];
    const size_t size = out->hash->len;
    if (len != (8u + LMS_NAME_LEN + size))
    {
        return EMBED_FALSE;
    }
    out->once = ((size == IDEMIP_TREE_HASH_MAX) ? LMS_ONCE_32 : LMS_ONCE_24) + (once % LMS_OTS_TYPES);
    out->height = 5u * ((tree % LMS_TREE_TYPES) + 1u);
    out->name = key + 8u;
    out->root = key + 8u + LMS_NAME_LEN;
    out->once_len = 4u + (size * ((size_t)out->once->chains + 1u));
    out->signature_len = 8u + out->once_len + (size * out->height);
    return EMBED_TRUE;
}

// Start a hash with I, a number of 4 octets and a number of 2 octets.
static void lms_begin(LmsWork *set, const LmsKey *key, uint8_t *hash, uint32_t number, uint32_t domain)
{
    lms_copy(set->step, key->name, LMS_NAME_LEN);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->step + LMS_AT_NUMBER, .val = number,
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->step + LMS_AT_DOMAIN, .val = domain,
               .width = MMGR_ENDIAN_16);
    idemip_tree_hash_begin(hash, key->hash);
    idemip_tree_hash_take(hash, key->hash, set->step, LMS_AT_STEP);
}

// The power of two that a digit of @p bits bits is: 0 for 1, 1 for 2, 2 for 4 and 3 for 8.
static uint32_t lms_power(uint32_t bits)
{
    return (bits >> 1) - (bits >> 3);
}

// The digit @p index of the digest, with the high bits first.
//
// RFC 8554 sec 3.1.3: "If i is larger than the number of w-bit values in S, then coef(S, i, w) is undefined, and an
// attempt to compute that value MUST raise an error." The two asserts below the types stop such a build.
//
// A digit has 1, 2, 4 or 8 bits. Thus each one is in one octet, and the digits of an octet are 2 to the power @c each.
static uint32_t lms_digit(const uint8_t *digest, uint32_t index, uint32_t bits)
{
    const uint32_t each = 3u - lms_power(bits);
    const uint32_t last = (1u << each) - 1u;
    const uint32_t down = bits * (last - (index & last));
    return ((uint32_t)digest[index >> each] >> down) & ((1u << bits) - 1u);
}

// Hash the message, and write the checksum of the digits behind the digest.
//
// RFC 8554 sec 4.4 Algorithm 2.
static void lms_digest(LmsWork *set, const LmsKey *key, uint32_t leaf, const uint8_t *message, size_t len,
                       const uint8_t *random)
{
    uint8_t *const hash = LMS_OCTETS(set->hash);
    const uint32_t size = key->hash->len;
    lms_begin(set, key, hash, leaf, LMS_MESSAGE);
    idemip_tree_hash_take(hash, key->hash, random, size);
    idemip_tree_hash_take(hash, key->hash, message, len);
    idemip_tree_hash_end(hash, key->hash, set->digest);
    const uint32_t bits = key->once->bits;
    const uint32_t last = (1u << bits) - 1u;
    uint32_t sum = 0u;
    for (uint32_t index = 0u; index < ((8u * size) >> lms_power(bits)); index++)
    {
        sum += last - lms_digit(set->digest, index, bits);
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->digest + size, .val = sum << key->once->shift,
               .width = MMGR_ENDIAN_16);
}

// Make the one-time public key that the signature and the message give, in the place of the node.
//
// RFC 8554 sec 4.6 Algorithm 4b.
//
// NIST SP 800-208 sec 8.2: "Cryptographic modules that implement LMS signature verification shall support at least one
// of the LM-OTS parameter sets in Section 4."
static void lms_once(LmsWork *set, const LmsKey *key, uint32_t leaf, const uint8_t *message, size_t len,
                     const uint8_t *signature)
{
    uint8_t *const list = LMS_OCTETS(set->list);
    uint8_t *const hash = LMS_OCTETS(set->hash);
    uint8_t *const value = set->step + LMS_AT_VALUE;
    const uint32_t size = key->hash->len;
    const uint32_t last = (1u << key->once->bits) - 1u;
    lms_digest(set, key, leaf, message, len, signature + 4u);
    lms_begin(set, key, list, leaf, LMS_PUBLIC);
    const uint8_t *chain = signature + 4u + size;
    for (uint32_t index = 0u; index < key->once->chains; index++)
    {
        // The step has I and the leaf in front. The number of the chain has the place of the domain.
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->step + LMS_AT_DOMAIN, .val = index,
                   .width = MMGR_ENDIAN_16);
        lms_copy(value, chain, size);
        for (uint32_t at = lms_digit(set->digest, index, key->once->bits); at < last; at++)
        {
            // Explicit cast narrows a step of 254 at most.
            set->step[LMS_AT_STEP] = (uint8_t)at;
            idemip_tree_hash_begin(hash, key->hash);
            idemip_tree_hash_take(hash, key->hash, set->step, LMS_AT_VALUE + size);
            idemip_tree_hash_end(hash, key->hash, value);
        }
        idemip_tree_hash_take(list, key->hash, value, size);
        chain += size;
    }
    idemip_tree_hash_end(list, key->hash, set->node);
}

// EMBED_TRUE where the @p len octets at @p signature are a signature under the key.
//
// RFC 8554 sec 5.4.2 Algorithm 6 and Algorithm 6a.
//
// RFC 8554 sec 9: "A verifier MUST check each of these typecodes, and a verification operation on a signature with an
// unknown type, or a type that does not correspond to the type within the public key, MUST return INVALID."
//
// NIST SP 800-208 sec 4: "each LM-OTS key in the system shall use the same parameter set".
static embed_bool lms_check(LmsWork *set, const LmsKey *key, const uint8_t *message, size_t message_len,
                            const uint8_t *signature, size_t len)
{
    // Explicit cast narrows the read to its width.
    if (len != key->signature_len ||
        (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = signature + 4u, .width = MMGR_ENDIAN_32) !=
            key->once_type ||
        (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = signature + 4u + key->once_len,
                             .width = MMGR_ENDIAN_32) != key->tree_type)
    {
        return EMBED_FALSE;
    }
    // Explicit cast narrows the read to its width.
    const uint32_t leaf =
        (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = signature, .width = MMGR_ENDIAN_32);
    if ((leaf >> key->height) != 0u)
    {
        return EMBED_FALSE;
    }
    lms_once(set, key, leaf, message, message_len, signature + 4u);
    uint8_t *const hash = LMS_OCTETS(set->hash);
    const uint32_t size = key->hash->len;
    uint32_t number = (1u << key->height) + leaf;
    lms_begin(set, key, hash, number, LMS_LEAF);
    idemip_tree_hash_take(hash, key->hash, set->node, size);
    idemip_tree_hash_end(hash, key->hash, set->node);
    const uint8_t *path = signature + 8u + key->once_len;
    for (uint32_t level = 0u; level < key->height; level++)
    {
        // A node with an odd number is the right one of its pair.
        const embed_bool right = (embed_bool)((number & 1u) != 0u);
        number >>= 1;
        lms_begin(set, key, hash, number, LMS_NODE);
        idemip_tree_hash_take(hash, key->hash, right ? path : set->node, size);
        idemip_tree_hash_take(hash, key->hash, right ? set->node : path, size);
        idemip_tree_hash_end(hash, key->hash, set->node);
        path += size;
    }
    return (embed_bool)(EMBED_CALL(memor.cmp, MemoriaCfg, .src = set->node, .other = key->root, .bytes = size) == 0);
}

embed_bool idemip_lms_verify(uint8_t *work, const uint8_t *key, size_t key_len, const uint8_t *message,
                             size_t message_len, const uint8_t *signature, size_t signature_len)
{
    LmsKey own;
    if (!lms_key(key, key_len, &own))
    {
        return EMBED_FALSE;
    }
    return lms_check(LMS_WORK(work), &own, message, message_len, signature, signature_len);
}

// Each signature of a level signs the public key of the level below. The last one signs the message.
//
// RFC 8554 sec 6.3.
//
// RFC 8554 sec 6: "all implementations MUST support HSS in order to maximize interoperability."
//
// NIST SP 800-208 sec 4: "the hash function used for the tree at level 0 shall be used for every LMS tree at every
// other level."
embed_bool idemip_lms_verify_hss(uint8_t *work, const uint8_t *key, size_t key_len, const uint8_t *message,
                                 size_t message_len, const uint8_t *signature, size_t signature_len)
{
    if (key_len < 4u || signature_len < 4u)
    {
        return EMBED_FALSE;
    }
    // Explicit cast narrows the read to its width.
    const uint32_t levels = (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = key, .width = MMGR_ENDIAN_32);
    // Explicit cast narrows the read to its width.
    const uint32_t below =
        (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = signature, .width = MMGR_ENDIAN_32);
    LmsKey own;
    if (levels == 0u || levels > IDEMIP_HSS_LEVELS_MAX || below != (levels - 1u) ||
        !lms_key(key + 4u, key_len - 4u, &own))
    {
        return EMBED_FALSE;
    }
    const TreeHash *const first = own.hash;
    // The public keys of a tree have one length, because it has one hash function.
    const size_t next_len = key_len - 4u;
    const uint8_t *at = signature + 4u;
    size_t left = signature_len - 4u;
    for (uint32_t level = 0u; level < below; level++)
    {
        if (left < own.signature_len || (left - own.signature_len) < next_len)
        {
            return EMBED_FALSE;
        }
        const uint8_t *const next = at + own.signature_len;
        left -= own.signature_len + next_len;
        if (!lms_check(LMS_WORK(work), &own, next, next_len, at, own.signature_len) || !lms_key(next, next_len, &own) ||
            own.hash != first)
        {
            return EMBED_FALSE;
        }
        at = next + next_len;
    }
    return lms_check(LMS_WORK(work), &own, message, message_len, at, left);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_LMS
