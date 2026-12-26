// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
/**
 * @file acvp_run.c
 * @brief Calls the crypto entries of src/ for test/acvp/acvp.py, which has the vectors of NIST.
 *
 * A request on the standard input is five words in network byte order, and then the key and the message. The words are
 * the operation, the octets of the key, the octets of the message, the octets of each part that take gets, and the
 * octets of the output of a function whose output has no fixed length. A part of 0 is the whole message. The answer on
 * the standard output is one word, the octets of the value, and then the value. An answer of 0 octets refuses the
 * request.
 *
 * This program has no expected value and makes no comparison.
 */

#include "src/idemip_config.h"

#include "endian/endian.h"

#include "src/aes_cmac.h"
#include "src/crypto/hash/sha3.h"
#include "src/crypto/hash/sha512.h"
#include "src/crypto/pqc/ml_dsa.h"
#include "src/crypto/pqc/slh_dsa.h"
#include "src/sha1.h"
#include "src/sha256.h"

#include "support/idemip_os.h"

#define REQUEST_WORDS 5u
#define KEY_MAX 512u
#define MESSAGE_MAX 65536u
#define ANSWER_MAX 49856u

typedef struct
{
    uint32_t key_len;
    uint32_t message_len;
    uint32_t part;
    uint32_t want;
} Request;

static uint8_t g_key[KEY_MAX];
static uint8_t g_message[MESSAGE_MAX];
static uint8_t g_answer[ANSWER_MAX];

// One working set for each algorithm, on a word so that the state is aligned.
static uint64_t g_sha1[(IDEMIP_SHA1_WORK_BYTES + 7u) / 8u];
static uint64_t g_sha256[(IDEMIP_SHA256_WORK_BYTES + 7u) / 8u];
static uint64_t g_sha256_stream[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
#if IDEMIP_ENABLE_SHA512
static uint64_t g_sha512[(IDEMIP_SHA512_WORK_BYTES + 7u) / 8u];
#endif
#if IDEMIP_ENABLE_SHA3
static uint64_t g_sha3[(IDEMIP_SHA3_WORK_BYTES + 7u) / 8u];
#endif
#if IDEMIP_ENABLE_ML_DSA
static uint64_t g_ml_dsa[(IDEMIP_ML_DSA_WORK_BYTES + 7u) / 8u];
#endif
#if IDEMIP_ENABLE_SLH_DSA
static uint64_t g_slh_dsa[(IDEMIP_SLH_DSA_WORK_BYTES + 7u) / 8u];
#endif
static uint64_t g_cmac[(IDEMIP_AES_CMAC_WORK_BYTES + 7u) / 8u];

// Give the message to @p take in the parts that the request names.
static void take_parts(void (*take)(uint8_t *, const uint8_t *, size_t), uint8_t *work, const Request *request)
{
    const uint32_t part = (request->part == 0u) ? request->message_len : request->part;
    uint32_t at = 0u;
    while (at < request->message_len)
    {
        const uint32_t left = request->message_len - at;
        const uint32_t now = (left < part) ? left : part;
        take(work, g_message + at, now);
        at += now;
    }
}

static uint32_t answer(const uint8_t *value, uint32_t len)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_answer, .src = value, .bytes = len);
    return len;
}

// The SHA-1 digest of the message: FIPS 180-4 sec 6.1.1 steps 1 and 2, and sec 6.1.2 steps 1 to 4. The vectors have a
// message on each side of each edge of the padding and of the blocks (FIPS 180-4 sec 5.1.1 and sec 5.2.1). They prove
// the functions and the constants (FIPS 180-4 sec 4.1.1 and sec 4.2.1).
//
// FIPS 180-4 sec 5.3.1: "For SHA-1, the initial hash value, H(0), shall consist of the following five 32-bit words".
// Sec 5.3: "the initial hash value, H(0), must be set". Sec 5.2: "The message and its padding must be parsed into N
// m-bit blocks." Sec 5.1.1: "The length of the padded message should now be a multiple of 512 bits."
static uint32_t acvp_sha1(const Request *request)
{
    uint8_t *const work = (uint8_t *)(void *)g_sha1;
    sha1.begin(work);
    take_parts(sha1.take, work, request);
    return answer(sha1.finish(work), IDEMIP_SHA1_LEN);
}

// The SHA-256 digest of the message: FIPS 180-4 sec 6.2.1 steps 1 and 2, and sec 6.2.2 steps 1 to 4. The vectors also
// prove the functions, the constants, the padding and the blocks (FIPS 180-4 sec 4.1.2, sec 4.2.2, sec 5.1.1,
// sec 5.2.1). The entry takes the message in one piece.
//
// FIPS 180-4 sec 5.3.3: "For SHA-256, the initial hash value, H(0), shall consist of the following eight 32-bit words".
static uint32_t acvp_sha256(const Request *request)
{
    uint8_t *const work = (uint8_t *)(void *)g_sha256;
    sha256.digest(work, g_message, request->message_len);
    for (uint8_t index = 0u; index < IDEMIP_SHA256_WORDS; index++)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_answer + ((size_t)index * 4u),
                   .val = sha256.word(work, index), .width = MMGR_ENDIAN_32);
    }
    return IDEMIP_SHA256_WORDS * 4u;
}

// RFC 2104 sec 2, the HMAC of the message over SHA-1.
static uint32_t acvp_hmac_sha1(const Request *request)
{
    uint8_t *const work = (uint8_t *)(void *)g_sha1;
    sha1.hmac_begin(work, g_key, request->key_len);
    take_parts(sha1.take, work, request);
    return answer(sha1.hmac_finish(work), IDEMIP_SHA1_LEN);
}

// The CMAC of the message with a key of AES-128: SP 800-38B sec 6.1 steps 1 to 4, and sec 6.2 steps 1 to 8. The values
// come out only where each part of the cipher is right: FIPS 197 sec 3.4, sec 4.1, sec 4.2, sec 4.4, sec 5.1.1 steps 1
// and 2, sec 5.1.2, sec 5.1.3, sec 5.1.4, sec 5.1 Algorithm 1 steps 1 to 14, and sec 5.2 Algorithm 2 steps 1 to 10 and
// 13 to 18.
//
// FIPS 197 sec 6.1: "An implementation of the AES algorithm shall support at least one of the three key lengths". SP
// 800-38B sec 5.2: "The underlying block cipher shall be approved".
static uint32_t acvp_aes_cmac(const Request *request)
{
    uint8_t *const work = (uint8_t *)(void *)g_cmac;
    if (request->key_len != IDEMIP_AES_CMAC_LEN)
    {
        return 0u;
    }
    aes_cmac.begin(work, g_key);
    take_parts(aes_cmac.take, work, request);
    return answer(aes_cmac.finish(work), IDEMIP_AES_CMAC_LEN);
}

// The SHA-224 digest of the message: FIPS 180-4 sec 6.3 steps 1 and 2. The vectors also prove the functions
// and the constants (FIPS 180-4 sec 4.1.2 and sec 4.2.2).
static uint32_t acvp_sha224(const Request *request)
{
    uint8_t *const work = (uint8_t *)(void *)g_sha256_stream;
    sha256.begin224(work);
    take_parts(sha256.take, work, request);
    return answer(sha256.finish(work), IDEMIP_SHA224_LEN);
}

// The SHA-256 digest in parts: FIPS 180-4 sec 6.2.1 steps 1 and 2. The vectors also prove the functions
// and the constants (FIPS 180-4 sec 4.1.2 and sec 4.2.2).
static uint32_t acvp_sha256_parts(const Request *request)
{
    uint8_t *const work = (uint8_t *)(void *)g_sha256_stream;
    sha256.begin(work);
    take_parts(sha256.take, work, request);
    return answer(sha256.finish(work), IDEMIP_SHA256_LEN);
}

// The HMAC of the message over SHA-256: FIPS 198-1 sec 4 and RFC 2104 sec 2. A key above one block goes through the
// hash first. FIPS 198-1 sec 3: "When an application uses a K longer than B-bytes, then it shall first hash the K using
// H". FIPS 198-1 sec 5: "leftmost bits of the output of the HMAC function shall be used as the MAC".
static uint32_t acvp_hmac_sha256(const Request *request)
{
    uint8_t *const work = (uint8_t *)(void *)g_sha256_stream;
    sha256.hmac_begin(work, g_key, request->key_len);
    take_parts(sha256.take, work, request);
    return answer(sha256.hmac_finish(work), IDEMIP_SHA256_LEN);
}

#if IDEMIP_ENABLE_SHA512
// The HMAC of the message over SHA-384: FIPS 198-1 sec 4 and RFC 2104 sec 2, with a block of 128 octets.
static uint32_t acvp_hmac_sha384(const Request *request)
{
    uint8_t *const work = (uint8_t *)(void *)g_sha512;
    sha512.hmac_begin384(work, g_key, request->key_len);
    take_parts(sha512.take, work, request);
    return answer(sha512.hmac_finish(work), IDEMIP_SHA384_LEN);
}

// The HMAC of the message over SHA-512: FIPS 198-1 sec 4 and RFC 2104 sec 2, with a block of 128 octets.
static uint32_t acvp_hmac_sha512(const Request *request)
{
    uint8_t *const work = (uint8_t *)(void *)g_sha512;
    sha512.hmac_begin(work, g_key, request->key_len);
    take_parts(sha512.take, work, request);
    return answer(sha512.hmac_finish(work), IDEMIP_SHA512_LEN);
}

// The SHA-384 digest of the message: FIPS 180-4 sec 6.5 steps 1 and 2. The vectors also prove the functions,
// the constants, the padding and the blocks (FIPS 180-4 sec 4.1.3, sec 4.2.3, sec 5.1.2 and sec 5.2.2).
static uint32_t acvp_sha384(const Request *request)
{
    uint8_t *const work = (uint8_t *)(void *)g_sha512;
    sha512.begin384(work);
    take_parts(sha512.take, work, request);
    return answer(sha512.finish(work), IDEMIP_SHA384_LEN);
}

// The SHA-512 digest of the message: FIPS 180-4 sec 6.4.1 steps 1 and 2. The vectors also prove the functions,
// the constants, the padding and the blocks (FIPS 180-4 sec 4.1.3, sec 4.2.3, sec 5.1.2 and sec 5.2.2).
static uint32_t acvp_sha512(const Request *request)
{
    uint8_t *const work = (uint8_t *)(void *)g_sha512;
    sha512.begin(work);
    take_parts(sha512.take, work, request);
    return answer(sha512.finish(work), IDEMIP_SHA512_LEN);
}

// The SHA-512/224 digest of the message: FIPS 180-4 sec 6.6 steps 1 and 2. The vectors also prove the functions,
// the constants, the padding and the blocks (FIPS 180-4 sec 4.1.3, sec 4.2.3, sec 5.1.2 and sec 5.2.2).
// FIPS 180-4 sec 5.3.6: "The initial hash value for SHA-512/t, for a given value of t, shall be generated by the
// SHA-512/t IV Generation Function".
static uint32_t acvp_sha512_224(const Request *request)
{
    uint8_t *const work = (uint8_t *)(void *)g_sha512;
    sha512.begin512_224(work);
    take_parts(sha512.take, work, request);
    return answer(sha512.finish(work), IDEMIP_SHA512_224_LEN);
}

// The SHA-512/256 digest of the message: FIPS 180-4 sec 6.7 steps 1 and 2. The vectors also prove the functions,
// the constants, the padding and the blocks (FIPS 180-4 sec 4.1.3, sec 4.2.3, sec 5.1.2 and sec 5.2.2).
// FIPS 180-4 sec 5.3.6: "The initial hash value for SHA-512/t, for a given value of t, shall be generated by the
// SHA-512/t IV Generation Function".
static uint32_t acvp_sha512_256(const Request *request)
{
    uint8_t *const work = (uint8_t *)(void *)g_sha512;
    sha512.begin512_256(work);
    take_parts(sha512.take, work, request);
    return answer(sha512.finish(work), IDEMIP_SHA512_256_LEN);
}
#endif

#if IDEMIP_ENABLE_SHA3
// One message through the sponge, in the parts of the request, and @p len octets of its output in the same parts.
static uint32_t sponge(const Request *request, uint32_t rate, uint8_t domain, uint32_t len)
{
    uint8_t *const work = (uint8_t *)(void *)g_sha3;
    const uint32_t step = (request->part == 0u) ? (request->message_len + len) : request->part;
    if (len == 0u || len > ANSWER_MAX || !sha3.begin(work, rate, domain))
    {
        return 0u;
    }
    for (uint32_t at = 0u; at < request->message_len; at += step)
    {
        const uint32_t left = request->message_len - at;
        (void)sha3.take(work, g_message + at, (left < step) ? left : step);
    }
    (void)sha3.close(work);
    for (uint32_t at = 0u; at < len; at += step)
    {
        const uint32_t left = len - at;
        (void)sha3.squeeze(work, g_answer + at, (left < step) ? left : step);
    }
    return len;
}

// The SHA3-224 digest: FIPS 202 sec 6.1, sec 4 steps 1 to 10 and sec 5.1 steps 1 and 2.
static uint32_t acvp_sha3_224(const Request *request)
{
    return sponge(request, IDEMIP_SHA3_RATE(IDEMIP_SHA3_224_LEN), IDEMIP_SHA3_DOMAIN, IDEMIP_SHA3_224_LEN);
}

// The SHA3-256 digest: FIPS 202 sec 6.1, sec 4 steps 1 to 10 and sec 5.1 steps 1 and 2. The vectors also prove the
// rounds: FIPS 202 sec 3.2.1 steps 1 to 3, sec 3.2.2 steps 1 to 4, sec 3.2.3 steps 1 and 2, sec 3.2.4 steps 1 and 2 and
// sec 3.3 steps 1 to 4.
static uint32_t acvp_sha3_256(const Request *request)
{
    return sponge(request, IDEMIP_SHA3_RATE(IDEMIP_SHA3_256_LEN), IDEMIP_SHA3_DOMAIN, IDEMIP_SHA3_256_LEN);
}

// The SHA3-384 digest: FIPS 202 sec 6.1, sec 4 steps 1 to 10 and sec 5.1 steps 1 and 2.
static uint32_t acvp_sha3_384(const Request *request)
{
    return sponge(request, IDEMIP_SHA3_RATE(IDEMIP_SHA3_384_LEN), IDEMIP_SHA3_DOMAIN, IDEMIP_SHA3_384_LEN);
}

// The SHA3-512 digest: FIPS 202 sec 6.1, sec 4 steps 1 to 10 and sec 5.1 steps 1 and 2.
static uint32_t acvp_sha3_512(const Request *request)
{
    return sponge(request, IDEMIP_SHA3_RATE(IDEMIP_SHA3_512_LEN), IDEMIP_SHA3_DOMAIN, IDEMIP_SHA3_512_LEN);
}

// The output of SHAKE128, of the length that the request wants: FIPS 202 sec 6.2 and sec 4 steps 1 to 10.
static uint32_t acvp_shake128(const Request *request)
{
    return sponge(request, IDEMIP_SHAKE128_RATE, IDEMIP_SHAKE_DOMAIN, request->want);
}

// The output of SHAKE256, of the length that the request wants: FIPS 202 sec 6.2 and sec 4 steps 1 to 10.
static uint32_t acvp_shake256(const Request *request)
{
    return sponge(request, IDEMIP_SHAKE256_RATE, IDEMIP_SHAKE_DOMAIN, request->want);
}
#endif

#if IDEMIP_ENABLE_ML_DSA || IDEMIP_ENABLE_SLH_DSA
// The fields of a message: each one has its octets in a word, and then the octets.
#define FIELDS 5u
typedef struct
{
    const uint8_t *at;
    uint32_t len;
} Field;
static Field g_fields[FIELDS];

// Read exactly @p count fields. Returns 0 where the message does not have them.
static int take_fields(const Request *request, uint32_t count)
{
    uint32_t at = 0u;
    for (uint32_t index = 0u; index < count; index++)
    {
        if (request->message_len - at < 4u)
        {
            return 0;
        }
        // Explicit cast narrows the read to its width.
        g_fields[index].len =
            (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_message + at, .width = MMGR_ENDIAN_32);
        at += 4u;
        if (request->message_len - at < g_fields[index].len)
        {
            return 0;
        }
        g_fields[index].at = g_message + at;
        at += g_fields[index].len;
    }
    return at == request->message_len;
}

// The random octets of a request, for the entries that draw them.
static const Field *g_random;
static embed_bool request_random(uint8_t *out, size_t len)
{
    if (g_random->len != len)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = g_random->at, .bytes = len);
    return EMBED_TRUE;
}

#endif

#if IDEMIP_ENABLE_ML_DSA
// The message of the fields: its set, its form and its hash are the octets of the first one.
static MlDsaMessage ml_dsa_message(uint32_t context, uint32_t octets)
{
    return (MlDsaMessage){.octets = g_fields[octets].at,
                          .len = g_fields[octets].len,
                          .context = g_fields[context].at,
                          .context_len = g_fields[context].len,
                          .form = g_fields[0].at[1],
                          .hash = g_fields[0].at[2]};
}

// The two keys of a seed: FIPS 204 sec 5.1 Algorithm 1 steps 1 to 5, and sec 6.1 Algorithm 6 steps 1 to 11.
static uint32_t acvp_ml_dsa_generate(const Request *request)
{
    if (!take_fields(request, 2u) || g_fields[0].len != 1u)
    {
        return 0u;
    }
    const uint32_t set = g_fields[0].at[0];
    const MlDsaSizes *const sizes = ml_dsa.sizes(set);
    g_random = &g_fields[1];
    if (sizes == NULL || !ml_dsa.generate((uint8_t *)(void *)g_ml_dsa, set, request_random, g_answer,
                                          g_answer + sizes->public_len, NULL))
    {
        return 0u;
    }
    return (uint32_t)sizes->public_len + sizes->secret_len;
}

// The signature of a message: FIPS 204 sec 5.2 Algorithm 2 steps 1 to 12, and sec 6.2 Algorithm 7 steps 1 to 34.
static uint32_t acvp_ml_dsa_sign(const Request *request)
{
    if (!take_fields(request, 5u) || g_fields[0].len != 3u)
    {
        return 0u;
    }
    const uint32_t set = g_fields[0].at[0];
    const MlDsaMessage message = ml_dsa_message(3u, 4u);
    g_random = &g_fields[1];
    if (!ml_dsa.sign((uint8_t *)(void *)g_ml_dsa, set, request_random, g_fields[2].at, g_fields[2].len, &message,
                     g_answer))
    {
        return 0u;
    }
    return ml_dsa.sizes(set)->signature_len;
}

// The verdict on a signature, in one octet: FIPS 204 sec 5.3 Algorithm 3 steps 1 to 6, and sec 6.3 Algorithm 8 steps 1
// to 13.
static uint32_t acvp_ml_dsa_verify(const Request *request)
{
    if (!take_fields(request, 5u) || g_fields[0].len != 3u)
    {
        return 0u;
    }
    const MlDsaMessage message = ml_dsa_message(2u, 3u);
    g_answer[0] = ml_dsa.verify((uint8_t *)(void *)g_ml_dsa, g_fields[0].at[0], g_fields[1].at, g_fields[1].len,
                                &message, g_fields[4].at, g_fields[4].len)
                      ? 1u
                      : 0u;
    return 1u;
}
#endif

#if IDEMIP_ENABLE_SLH_DSA
// The three seeds of a key are one after the other, and an entry draws them one at a time.
static uint32_t g_seeds_used;
static embed_bool request_seeds(uint8_t *out, size_t len)
{
    if (g_random->len != 3u * len)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = g_random->at + (g_seeds_used * len), .bytes = len);
    g_seeds_used++;
    return EMBED_TRUE;
}

static SlhDsaMessage slh_dsa_message(uint32_t context, uint32_t octets)
{
    return (SlhDsaMessage){.octets = g_fields[octets].at,
                           .len = g_fields[octets].len,
                           .context = g_fields[context].at,
                           .context_len = g_fields[context].len,
                           .form = g_fields[0].at[1],
                           .hash = g_fields[0].at[2]};
}

// The two keys of three seeds: FIPS 205 sec 10.1 Algorithm 21 steps 1 to 7, and sec 9.1 Algorithm 18 steps 1 to 4.
static uint32_t acvp_slh_dsa_generate(const Request *request)
{
    if (!take_fields(request, 2u) || g_fields[0].len != 1u)
    {
        return 0u;
    }
    const uint32_t set = g_fields[0].at[0];
    const SlhDsaSizes *const sizes = slh_dsa.sizes(set);
    g_random = &g_fields[1];
    g_seeds_used = 0u;
    if (sizes == NULL ||
        !slh_dsa.generate((uint8_t *)(void *)g_slh_dsa, set, request_seeds, g_answer, g_answer + sizes->public_len))
    {
        return 0u;
    }
    return (uint32_t)sizes->public_len + sizes->secret_len;
}

// The signature of a message, or one octet of 0 where the entry refuses it: FIPS 205 sec 10.2.1 Algorithm 22 steps 1 to
// 10, sec 10.2.2 Algorithm 23 steps 1 to 26, and sec 9.2 Algorithm 19 steps 1 to 19.
static uint32_t acvp_slh_dsa_sign(const Request *request)
{
    if (!take_fields(request, 5u) || g_fields[0].len != 3u)
    {
        return 0u;
    }
    const uint32_t set = g_fields[0].at[0];
    const SlhDsaMessage message = slh_dsa_message(3u, 4u);
    g_random = &g_fields[1];
    if (!slh_dsa.sign((uint8_t *)(void *)g_slh_dsa, set, request_random, g_fields[2].at, g_fields[2].len, &message,
                      g_answer))
    {
        g_answer[0] = 0u;
        return 1u;
    }
    return slh_dsa.sizes(set)->signature_len;
}

// The verdict on a signature, in one octet: FIPS 205 sec 10.3 Algorithm 24 steps 1 to 5, sec 10.3 Algorithm 25 steps 1
// to 21, and sec 9.3 Algorithm 20 steps 1 to 18.
static uint32_t acvp_slh_dsa_verify(const Request *request)
{
    if (!take_fields(request, 5u) || g_fields[0].len != 3u)
    {
        return 0u;
    }
    const SlhDsaMessage message = slh_dsa_message(2u, 3u);
    g_answer[0] = slh_dsa.verify((uint8_t *)(void *)g_slh_dsa, g_fields[0].at[0], g_fields[1].at, g_fields[1].len,
                                 &message, g_fields[4].at, g_fields[4].len)
                      ? 1u
                      : 0u;
    return 1u;
}
#endif

// The place in the table is the number of the operation in acvp.py. A place with no function refuses.
static uint32_t (*const g_operations[])(const Request *) = {
    [1] = acvp_sha1,
    [2] = acvp_sha256,
    [3] = acvp_hmac_sha1,
    [4] = acvp_aes_cmac,
    [5] = acvp_sha224,
    [6] = acvp_sha256_parts,
    [11] = acvp_hmac_sha256,
#if IDEMIP_ENABLE_SHA512
    [7] = acvp_sha384,
    [8] = acvp_sha512,
    [9] = acvp_sha512_224,
    [10] = acvp_sha512_256,
    [12] = acvp_hmac_sha384,
    [13] = acvp_hmac_sha512,
#endif
#if IDEMIP_ENABLE_SHA3
    [14] = acvp_sha3_224,
    [15] = acvp_sha3_256,
    [16] = acvp_sha3_384,
    [17] = acvp_sha3_512,
    [18] = acvp_shake128,
    [19] = acvp_shake256,
#endif
#if IDEMIP_ENABLE_ML_DSA
    [32] = acvp_ml_dsa_generate,
    [33] = acvp_ml_dsa_sign,
    [34] = acvp_ml_dsa_verify,
#endif
#if IDEMIP_ENABLE_SLH_DSA
    [35] = acvp_slh_dsa_generate,
    [36] = acvp_slh_dsa_sign,
    [37] = acvp_slh_dsa_verify,
#endif
};
#define OPERATIONS (sizeof(g_operations) / sizeof(g_operations[0]))

// Read exactly @p len octets. Returns 0 where the input ends first.
static int read_all(uint8_t *into, uint32_t len)
{
    uint32_t at = 0u;
    while (at < len)
    {
        const int32_t got = idemip_os_read(idemip_os_input(), into + at, len - at);
        if (got <= 0)
        {
            return 0;
        }
        at += (uint32_t)got; // Explicit cast changes the sign: got is above zero here
    }
    return 1;
}

static int write_all(const uint8_t *from, uint32_t len)
{
    uint32_t at = 0u;
    while (at < len)
    {
        const int put = idemip_os_write(IDEMIP_OS_OUT, from + at, len - at);
        if (put <= 0)
        {
            return 0;
        }
        at += (uint32_t)put; // Explicit cast changes the sign: put is above zero here
    }
    return 1;
}

int main(void)
{
    uint8_t head[REQUEST_WORDS * 4u];
    while (read_all(head, sizeof(head)))
    {
        // Explicit cast narrows the read to its width.
        const uint32_t operation =
            (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = head, .width = MMGR_ENDIAN_32);
        const Request request = {
            // Explicit cast narrows the read to its width.
            .key_len = (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = head + 4u, .width = MMGR_ENDIAN_32),
            .message_len =
                (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = head + 8u, .width = MMGR_ENDIAN_32),
            .part = (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = head + 12u, .width = MMGR_ENDIAN_32),
            .want = (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = head + 16u, .width = MMGR_ENDIAN_32),
        };
        if (request.key_len > KEY_MAX || request.message_len > MESSAGE_MAX || !read_all(g_key, request.key_len) ||
            !read_all(g_message, request.message_len))
        {
            return 1;
        }
        const uint32_t len =
            (operation >= OPERATIONS || g_operations[operation] == NULL) ? 0u : g_operations[operation](&request);
        uint8_t size[4];
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = size, .val = len, .width = MMGR_ENDIAN_32);
        if (!write_all(size, sizeof(size)) || !write_all(g_answer, len))
        {
            return 1;
        }
    }
    return 0;
}
