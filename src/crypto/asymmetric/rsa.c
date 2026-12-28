// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file rsa.c
 * @brief The RSA signatures of RFC 8017, in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/asymmetric/rsa.h"

#if IDEMIP_ENABLE_RSA

#include "endian/endian.h"
#include "src/crypto/mix.h"
#include "src/crypto/reveal.h"

EMBED_BEGIN_DECLS

#define RSA_WORDS (IDEMIP_RSA_LEN_MAX / 4u)
#define RSA_BITS_MIN 2048u
#define RSA_INFO_LEN 19u ///< the octets of a DigestInfo in front of the digest
#define RSA_ZEROS 8u     ///< RFC 8017 sec 9.1.1, the zero octets in front of M'

EMBED_STATIC_ASSERT(IDEMIP_RSA_BITS_MAX >= RSA_BITS_MIN && RSA_WORDS <= IDEMIP_MODN_WORDS_MAX &&
                        (IDEMIP_RSA_BITS_MAX % 64u) == 0u,
                    "IDEMIP_RSA_BITS_MAX must be a multiple of 64 from 2048 to 4096");
EMBED_STATIC_ASSERT(IDEMIP_RSA_LEN_MIN >= RSA_INFO_LEN + IDEMIP_RSA_DIGEST_MAX + 11u,
                    "RFC 8017 sec 9.2 step 3: each modulus must have the octets of the longest DigestInfo");
EMBED_STATIC_ASSERT(IDEMIP_RSA_LEN_MIN >= (2u * IDEMIP_RSA_DIGEST_MAX) + 2u,
                    "RFC 8017 sec 9.1.2 step 3: each modulus must have the octets of the longest digest and salt");

// The working set. No array here has automatic storage duration, so all of it is the caller's. A verification does not
// have the last two members.
typedef struct
{
    ModnModulus modulus;
    embed_u32 hash[IDEMIP_RSA_HASH_BYTES / 4u];
    embed_u32 number[RSA_WORDS]; ///< n
    embed_u32 square[RSA_WORDS]; ///< R^2 modulo n
    embed_u32 base[RSA_WORDS];   ///< the number that goes to the power
    embed_u32 power[RSA_WORDS];  ///< the public exponent, and then the result
    embed_u32 wide[IDEMIP_MODN_WIDE(RSA_WORDS)];
    embed_u8 encoded[IDEMIP_RSA_LEN_MAX];   ///< EM
    embed_u8 expected[IDEMIP_RSA_LEN_MAX];  ///< EM', or DB
    embed_u8 digest[IDEMIP_RSA_DIGEST_MAX]; ///< the digest of the message, and then H'
    embed_u8 field[RSA_ZEROS];              ///< the zeros of M', and the counter of MGF1
    embed_u32 exponent[RSA_WORDS];          ///< d
    embed_u32 table[IDEMIP_MODN_TABLE(RSA_WORDS)];
} RsaWork;
EMBED_STATIC_ASSERT(EMBED_SIZEOF(RsaWork) == IDEMIP_RSA_SIGN_BYTES,
                    "IDEMIP_RSA_SIGN_BYTES must span the modulus, the hash, the numbers, the messages and the table");
EMBED_STATIC_ASSERT(EMBED_OFFSETOF(RsaWork, exponent) == IDEMIP_RSA_VERIFY_BYTES,
                    "IDEMIP_RSA_VERIFY_BYTES must span the members in front of the private exponent");

#define RSA_WORK(w) ((RsaWork *)(void *)(w))
#define RSA_HASH(set) ((embed_u8 *)(void *)(set)->hash)

// --- the hash of the message ------------------------------------------------

#if IDEMIP_ENABLE_SHA512

// FIPS 186-5 sec 5.1: "Approved hash functions shall be used during the generation of key pairs and digital
// signatures."
//
// FIPS 186-5 sec 5.4: "either an approved hash function or XOF (extendable-output function) shall be used" and "(c) For
// RSASSA-PKCS-v1.5, only approved hash functions shall be used."
//
// RFC 8017 sec B.1: "512/224, and SHA-512/256 are RECOMMENDED." and "are RECOMMENDED for new applications".
static embed_bool rsa_has(embed_word digest)
{
    return (embed_bool)(digest == IDEMIP_SHA256_LEN || digest == IDEMIP_SHA384_LEN || digest == IDEMIP_SHA512_LEN);
}

static void rsa_hash_begin(RsaWork *set, embed_word digest)
{
    if (digest == IDEMIP_SHA256_LEN)
    {
        sha256.begin(RSA_HASH(set));
    }
    else if (digest == IDEMIP_SHA384_LEN)
    {
        sha512.begin384(RSA_HASH(set));
    }
    else
    {
        sha512.begin(RSA_HASH(set));
    }
}

static void rsa_hash_take(RsaWork *set, embed_word digest, const embed_u8 *text, embed_word len)
{
    if (digest == IDEMIP_SHA256_LEN)
    {
        sha256.take(RSA_HASH(set), text, len);
        return;
    }
    sha512.take(RSA_HASH(set), text, len);
}

static const embed_u8 *rsa_hash_finish(RsaWork *set, embed_word digest)
{
    return (digest == IDEMIP_SHA256_LEN) ? sha256.finish(RSA_HASH(set)) : sha512.finish(RSA_HASH(set));
}

#else // SHA-256 alone

static embed_bool rsa_has(embed_word digest)
{
    return (embed_bool)(digest == IDEMIP_SHA256_LEN);
}

static void rsa_hash_begin(RsaWork *set, embed_word digest)
{
    (void)digest;
    sha256.begin(RSA_HASH(set));
}

static void rsa_hash_take(RsaWork *set, embed_word digest, const embed_u8 *text, embed_word len)
{
    (void)digest;
    sha256.take(RSA_HASH(set), text, len);
}

static const embed_u8 *rsa_hash_finish(RsaWork *set, embed_word digest)
{
    (void)digest;
    return sha256.finish(RSA_HASH(set));
}

#endif // IDEMIP_ENABLE_SHA512

// The digest of the message goes to the working set. The return is EMBED_FALSE where the build does not have the hash,
// or where the message is longer than its limit.
//
// RFC 8017 sec 9.1.2 steps 1 to 2. SHA-256 has the limit of SHA-1, 2^61 - 1 octets. SHA-384 and SHA-512 have a limit of
// 2^125 octets, which no length here gets to. RFC 8017 sec 9.2 step 1.
static embed_bool rsa_digest(RsaWork *set, const RsaMessage *message)
{
    if (!rsa_has(message->digest) ||
        (message->digest == IDEMIP_SHA256_LEN && IDEMIP_WORD_PAST_32(message->len, 0x1FFFFFFFFFFFFFFFULL)))
    {
        return EMBED_FALSE;
    }
    rsa_hash_begin(set, message->digest);
    rsa_hash_take(set, message->digest, message->text, message->len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->digest, .at = rsa_hash_finish(set, message->digest),
               .size = message->digest);
    return EMBED_TRUE;
}

// --- the key and the primitives ---------------------------------------------

// Read the modulus and the exponent of a key. The return is EMBED_FALSE for a modulus that is not valid.
//
// FIPS 186-5 sec 5.1 has a modulus of 2048 bits or more, with an even count of them. RFC 8017 sec 3.1: "In a valid RSA
// public key, the RSA modulus n is a product of u distinct odd primes", so it is odd.
static embed_bool rsa_key(RsaWork *set, const RsaKey *key, embed_u32 *exponent)
{
    if (key->modulus_len < IDEMIP_RSA_LEN_MIN || key->modulus_len > IDEMIP_RSA_LEN_MAX ||
        key->exponent_len > key->modulus_len)
    {
        return EMBED_FALSE;
    }
    // Explicit cast narrows the count of the words, which is IDEMIP_MODN_WORDS_MAX at most.
    const embed_u32 words = (embed_u32)((key->modulus_len + 3u) >> 2);
    idemip_modn_read(set->number, words, key->modulus, key->modulus_len);
    if (!idemip_modn_prepare(&set->modulus, set->number, set->square, words, set->wide))
    {
        return EMBED_FALSE;
    }
    idemip_modn_read(exponent, words, key->exponent, key->exponent_len);
    const embed_u32 bits = set->modulus.bits;
    return (embed_bool)(bits >= RSA_BITS_MIN && (bits & 1u) == 0u && ((bits + 7u) >> 3) == key->modulus_len);
}

// The bits of the word @p at of a number that are the bit @p low of the number or a higher one.
static embed_u32 rsa_from(embed_u32 at, embed_u32 low)
{
    if (at < (low >> 5))
    {
        return 0u;
    }
    return (at == (low >> 5)) ? 0xFFFFFFFFu << (low & 31u) : 0xFFFFFFFFu;
}

// 1 where the exponent is odd and from 2^low + 1 to 2^high - 1. The two limits are no secrets.
static embed_u32 rsa_exponent(const embed_u32 *exponent, embed_u32 words, embed_u32 low, embed_u32 high)
{
    embed_u32 in = 0u;
    embed_u32 above = 0u;
    for (embed_u32 at = 0u; at < words; at++)
    {
        in |= exponent[at] & rsa_from(at, low);
        above |= exponent[at] & rsa_from(at, high);
    }
    // An odd number that is not less than 2^low is not the same as 2^low.
    return exponent[0] & 1u & (idemip_modn_zero(&in, 1u) ^ 1u) & idemip_modn_zero(&above, 1u);
}

// The number of the signature goes to the power of the public exponent, and its octets go to EM.
//
// RFC 8017 sec 5.2.2 steps 1 to 3. RFC 8017 sec 8.1.2 steps 1 to 2. RFC 8017 sec 8.2.2 steps 1 to 2.
//
// FIPS 186-5 sec 5.4: "(e) The exponent e shall be an odd, positive integer such that 2". The limits are 2^16 and
// 2^256, and a modulus is more than each of them.
static embed_bool rsa_open(RsaWork *set, const RsaKey *key, const embed_u8 *sig, embed_word sig_len)
{
    if (sig_len != key->modulus_len || !rsa_key(set, key, set->power))
    {
        return EMBED_FALSE;
    }
    const ModnModulus *const modulus = &set->modulus;
    idemip_modn_read(set->base, modulus->words, sig, sig_len);
    if ((rsa_exponent(set->power, modulus->words, 16u, 256u) &
         idemip_modn_less(set->base, set->number, modulus->words)) == 0u)
    {
        return EMBED_FALSE;
    }
    idemip_modn_enter(set->base, set->base, modulus, set->wide);
    idemip_modn_public_power(set->power, set->base, key->exponent, key->exponent_len, modulus, set->wide);
    idemip_modn_leave(set->power, set->power, modulus, set->wide);
    idemip_modn_write(set->encoded, sig_len, set->power);
    return EMBED_TRUE;
}

// Read the key of a signature. The private exponent must be one that a key of FIPS 186-5 sec A.1.1 can have: more than
// 2^(bits / 2) and less than the modulus. It is the inverse of an odd number modulo an even one, so it is odd too. The
// verdict is public, because a refused key makes no signature.
static embed_bool rsa_secret(RsaWork *set, const RsaKey *key)
{
    if (!rsa_key(set, key, set->exponent))
    {
        return EMBED_FALSE;
    }
    const embed_u32 words = set->modulus.words;
    const embed_u32 good = rsa_exponent(set->exponent, words, set->modulus.bits >> 1, words << 5) &
                           idemip_modn_less(set->exponent, set->number, words);
    idemip_reveal(&good, EMBED_SIZEOF(good));
    return (embed_bool)(good != 0u);
}

// EM goes to the power of the private exponent, and its octets go to @p out. EM is less than the modulus: it is less
// than 2^(bits - 1).
//
// RFC 8017 sec 5.2.1 steps 1 to 3.
static void rsa_raise(RsaWork *set, embed_u8 *out, embed_word len)
{
    const ModnModulus *const modulus = &set->modulus;
    idemip_modn_read(set->base, modulus->words, set->encoded, len);
    idemip_modn_enter(set->base, set->base, modulus, set->wide);
    idemip_modn_power(set->power, set->base, set->exponent, modulus->words, modulus, set->table, set->wide);
    idemip_modn_leave(set->power, set->power, modulus, set->wide);
    idemip_modn_write(out, len, set->power);
}

// --- RSASSA-PKCS1-v1_5 ------------------------------------------------------

// RFC 8017 sec 9.2 note 1: the DigestInfo of SHA-256 in front of its digest. That of SHA-384 and that of SHA-512 have
// other values in three octets: the two lengths, and the last number of the object identifier.
static const embed_u8 RSA_INFO[RSA_INFO_LEN] = {0x30u, 0x31u, 0x30u, 0x0Du, 0x06u, 0x09u, 0x60u, 0x86u, 0x48u, 0x01u,
                                                0x65u, 0x03u, 0x04u, 0x02u, 0x01u, 0x05u, 0x00u, 0x04u, 0x20u};

// The encoded message of the digest, at @p out. RFC 8017 sec 9.2 steps 2 to 6. Each modulus has the octets of step 3.
//
// RFC 8017 sec B.1: "Exception: When formatting the DigestInfoValue in EMSA-PKCS1-v1_5 (see Section 9.2), the
// parameters field associated with id-sha1, id-sha224, id-sha256, id-sha384, id-sha512, id-sha512/224, and
// id-sha512/256 shall have a value of type NULL."
static void rsa_pkcs1_encode(const RsaWork *set, embed_word digest, embed_u8 *out, embed_word len)
{
    // Explicit cast narrows the pad: the modulus has more octets than the digest and its information.
    const embed_word info = (embed_word)(len - digest - RSA_INFO_LEN);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0xFF, .bytes = info);
    out[0] = 0x00u;
    out[1] = 0x01u;
    out[info - 1u] = 0x00u;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out + info, .at = RSA_INFO, .size = RSA_INFO_LEN);
    // Explicit casts narrow three values that are 0x51 at most.
    out[info + 1u] = (embed_u8)(0x11u + digest);
    out[info + 14u] = (embed_u8)((digest >> 4) - 1u);
    out[info + 18u] = (embed_u8)digest;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out + info + RSA_INFO_LEN, .at = set->digest, .size = digest);
}

// RFC 8017 sec 8.2.1 steps 1 to 3.
embed_bool idemip_rsa_pkcs1_sign(embed_u8 *work, const RsaKey *key, const RsaMessage *message, embed_u8 *out)
{
    RsaWork *const set = RSA_WORK(work);
    if (!rsa_digest(set, message))
    {
        return EMBED_FALSE;
    }
    idemip_modn_begin();
    const embed_bool good = rsa_secret(set, key);
    if (good)
    {
        rsa_pkcs1_encode(set, message->digest, set->encoded, key->modulus_len);
        rsa_raise(set, out, key->modulus_len);
    }
    idemip_modn_end();
    return good;
}

// The digest of the message and the signature opened to EM. The return is EMBED_FALSE where one of them is not valid.
static embed_bool rsa_take(RsaWork *set, const RsaKey *key, const RsaMessage *message, const embed_u8 *sig,
                           embed_word len)
{
    if (!rsa_digest(set, message))
    {
        return EMBED_FALSE;
    }
    idemip_modn_begin();
    const embed_bool open = rsa_open(set, key, sig, len);
    idemip_modn_end();
    return open;
}

// RFC 8017 sec 8.2.2 steps 1 to 4. The compare is over the full encoded messages, so no hash comes out of EM.
//
// FIPS 186-5 sec 5.4 steps 1 to 2. FIPS 186-5 sec 5.4: "the DigestInfo data structure shall be accomplished by either"
// and "Only if the extracted DigestInfo has the appropriate form shall the signature verification process continue."
// and "the following two checks shall be performed".
//
// FIPS 186-5 sec 5.4: "The algorithm identifier extracted from DigestInfo shall be examined" and "The length of the
// digest value that is extracted from DigestInfo shall be determined and verified" and "Only upon successful
// verification of both the algorithm identifier and the length of the digest value shall the extracted digest value be
// used". An identifier or a length that is not the right one makes other octets.
embed_bool idemip_rsa_pkcs1_verify(embed_u8 *work, const RsaKey *key, const RsaMessage *message, const embed_u8 *sig,
                                   embed_word sig_len)
{
    RsaWork *const set = RSA_WORK(work);
    if (!rsa_take(set, key, message, sig, sig_len))
    {
        return EMBED_FALSE;
    }
    rsa_pkcs1_encode(set, message->digest, set->expected, sig_len);
    return span.eq(set->encoded, set->expected, sig_len);
}

// --- RSASSA-PSS -------------------------------------------------------------

// The @p len octets of the mask of MGF1 over the digest at @p seed, on the octets at @p in and to @p out.
//
// RFC 8017 sec B.2.1 steps 1 to 4. A mask here has fewer octets than a modulus, so step 1 has nothing to refuse.
//
// FIPS 186-5 sec 5.4.1 permits MGF1.
//
// RFC 8017 sec 8.1: "it is RECOMMENDED that the EMSA-PSS mask generation function be based on the same hash function."
//
// RFC 8017 sec 9.1: "it is RECOMMENDED that the hash function be the same as the one that is applied to the message".
static void rsa_mask(RsaWork *set, embed_word digest, const embed_u8 *seed, const embed_u8 *in, embed_u8 *out,
                     embed_word len)
{
    embed_word done = 0u;
    embed_u32 count = 0u;
    while (done < len)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->field, .val = count, .width = MMGR_ENDIAN_32);
        rsa_hash_begin(set, digest);
        rsa_hash_take(set, digest, seed, digest);
        rsa_hash_take(set, digest, set->field, 4u);
        const embed_word left = len - done;
        const embed_word now = (left < digest) ? left : digest;
        idemip_mix(out + done, in + done, rsa_hash_finish(set, digest), now);
        done += now;
        count++;
    }
}

// The digest of M', at the return: eight zero octets, the digest of the message, and the salt.
//
// RFC 8017 sec 9.1.1 steps 5 to 6. RFC 8017 sec 9.1.2 steps 12 to 13.
static const embed_u8 *rsa_salted(RsaWork *set, embed_word digest, const embed_u8 *salt)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = set->field, .val = 0, .bytes = (embed_word)RSA_ZEROS);
    rsa_hash_begin(set, digest);
    rsa_hash_take(set, digest, set->field, RSA_ZEROS);
    rsa_hash_take(set, digest, set->digest, digest);
    rsa_hash_take(set, digest, salt, digest);
    return rsa_hash_finish(set, digest);
}

// The bits that the first octet of EM can have. EM has one bit less than the modulus, and the modulus has an even count
// of them. Thus EM has the octets of the modulus, and one to seven of its first bits are zeros.
static embed_u8 rsa_used(const RsaWork *set, embed_word len)
{
    // Explicit casts narrow a count that is 7 at most, and the promoted mask back to an octet.
    return (embed_u8)(0xFFu >> (embed_u32)(((len << 3) + 1u) - set->modulus.bits));
}

// The encoded message of the digest, with a salt from the source. The return is EMBED_FALSE where the source has none.
//
// RFC 8017 sec 9.1.1 steps 2 to 13. Each modulus has the octets of step 3.
//
// FIPS 186-5 sec 5.4: "(g) For RSASSA-PSS, the length (in bytes) of the salt (sLen) shall satisfy". The salt has the
// octets of the digest.
static embed_bool rsa_pss_encode(RsaWork *set, embed_word digest, RandomOctets random, embed_word len)
{
    // Explicit cast narrows the data block: the modulus has more octets than the digest.
    const embed_word db_len = (embed_word)(len - digest - 1u);
    embed_u8 *const db = set->expected;
    embed_u8 *const salt = db + db_len - digest;
    embed_u8 *const seed = set->encoded + db_len;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = db, .val = 0, .bytes = db_len - digest);
    db[db_len - digest - 1u] = 0x01u;
    if (!random(salt, digest))
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = seed, .at = rsa_salted(set, digest, salt), .size = digest);
    rsa_mask(set, digest, seed, db, set->encoded, db_len);
    set->encoded[0] &= rsa_used(set, len);
    set->encoded[len - 1u] = 0xBCu;
    return EMBED_TRUE;
}

// RFC 8017 sec 8.1.1 steps 1 to 3.
//
// FIPS 186-5 sec 5.4: "(f) Random numbers shall be generated using an approved random bit generator, as specified in SP
// 800-90A".
//
// RFC 8017 sec 8: "RSASSA-PSS is REQUIRED in new applications."
embed_bool idemip_rsa_pss_sign(embed_u8 *work, const RsaKey *key, const RsaMessage *message, RandomOctets random,
                               embed_u8 *out)
{
    RsaWork *const set = RSA_WORK(work);
    if (!rsa_digest(set, message))
    {
        return EMBED_FALSE;
    }
    idemip_modn_begin();
    const embed_bool good =
        (embed_bool)(rsa_secret(set, key) && rsa_pss_encode(set, message->digest, random, key->modulus_len));
    if (good)
    {
        rsa_raise(set, out, key->modulus_len);
    }
    idemip_modn_end();
    return good;
}

// Compare the message with EM.
//
// RFC 8017 sec 9.1.2 steps 2 to 14. Each modulus has the octets of step 3.
//
// FIPS 186-5 sec 5.4: "This inequality shall also be checked during the signature verification process". The salt here
// has the octets of the digest, and a longer or a shorter one is refused.
//
// FIPS 186-5 sec 5.4: "nonzero byte (which should be 0x01) in the recovered DB".
static embed_bool rsa_pss_consistent(RsaWork *set, embed_word digest, embed_word len)
{
    const embed_u8 *const encoded = set->encoded;
    // Explicit cast narrows the data block: the modulus has more octets than the digest.
    const embed_word db_len = (embed_word)(len - digest - 1u);
    const embed_u8 used = rsa_used(set, len);
    if (encoded[len - 1u] != 0xBCu || (encoded[0] & (embed_u8)~used) != 0u)
    {
        return EMBED_FALSE;
    }
    embed_u8 *const db = set->expected;
    rsa_mask(set, digest, encoded + db_len, encoded, db, db_len);
    db[0] &= used;
    // The octets in front of the salt are zeros and then 0x01. With the last one changed by 0x01 each of them is zero,
    // and thus each one is the same as the one behind it.
    const embed_word salt = db_len - digest;
    db[salt - 1u] ^= 0x01u;
    // Explicit cast narrows the pad, which the length of the modulus bounds.
    if (db[0] != 0u || !span.eq(db, db + 1u, (embed_word)(salt - 1u)))
    {
        return EMBED_FALSE;
    }
    return span.eq(encoded + db_len, rsa_salted(set, digest, db + salt), digest);
}

// RFC 8017 sec 8.1.2 steps 1 to 4.
embed_bool idemip_rsa_pss_verify(embed_u8 *work, const RsaKey *key, const RsaMessage *message, const embed_u8 *sig,
                                 embed_word sig_len)
{
    RsaWork *const set = RSA_WORK(work);
    return (embed_bool)(rsa_take(set, key, message, sig, sig_len) && rsa_pss_consistent(set, message->digest, sig_len));
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_RSA
