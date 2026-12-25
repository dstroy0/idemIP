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

#include "src/aes_cmac.h"
#include "src/crypto/hash/sha3.h"
#include "src/crypto/hash/sha512.h"
#include "src/endian.h"
#include "src/sha1.h"
#include "src/sha256.h"

#include "support/idemip_os.h"

#define REQUEST_WORDS 5u
#define KEY_MAX 512u
#define MESSAGE_MAX 65536u
#define ANSWER_MAX 256u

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
        idemip_wr32(g_answer + ((size_t)index * 4u), sha256.word(work, index));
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

// The HMAC of the message over SHA-256: FIPS 198-1 sec 4 and RFC 2104 sec 2. A key above one block goes through the hash
// first. FIPS 198-1 sec 3: "When an application uses a K longer than B-bytes, then it shall first hash the K using H".
// FIPS 198-1 sec 5: "leftmost bits of the output of the HMAC function shall be used as the MAC".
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

// The place in the table is the number of the operation in acvp.py. A place with no function refuses.
static uint32_t (*const g_operations[])(const Request *) = {
    [1] = acvp_sha1,          [2] = acvp_sha256,       [3] = acvp_hmac_sha1,     [4] = acvp_aes_cmac,
    [5] = acvp_sha224,        [6] = acvp_sha256_parts, [11] = acvp_hmac_sha256,
#if IDEMIP_ENABLE_SHA512
    [7] = acvp_sha384,        [8] = acvp_sha512,       [9] = acvp_sha512_224,    [10] = acvp_sha512_256,
    [12] = acvp_hmac_sha384,  [13] = acvp_hmac_sha512,
#endif
#if IDEMIP_ENABLE_SHA3
    [14] = acvp_sha3_224,     [15] = acvp_sha3_256,    [16] = acvp_sha3_384,     [17] = acvp_sha3_512,
    [18] = acvp_shake128,     [19] = acvp_shake256,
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
        const uint32_t operation = idemip_rd32(head);
        const Request request = {
            .key_len = idemip_rd32(head + 4u),
            .message_len = idemip_rd32(head + 8u),
            .part = idemip_rd32(head + 12u),
            .want = idemip_rd32(head + 16u),
        };
        if (request.key_len > KEY_MAX || request.message_len > MESSAGE_MAX || !read_all(g_key, request.key_len) ||
            !read_all(g_message, request.message_len))
        {
            return 1;
        }
        const uint32_t len =
            (operation >= OPERATIONS || g_operations[operation] == NULL) ? 0u : g_operations[operation](&request);
        uint8_t size[4];
        idemip_wr32(size, len);
        if (!write_all(size, sizeof(size)) || !write_all(g_answer, len))
        {
            return 1;
        }
    }
    return 0;
}
