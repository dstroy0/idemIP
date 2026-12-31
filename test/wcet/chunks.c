// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
/**
 * @file chunks.c
 * @brief The time of one chunk of each stream, and its jitter, for the build of IDEMIP_WCET.
 *
 * A stream takes a text of any length, so its bound is for each chunk: docs/wcet.md has T_0 + chunks * (t_chunk +
 * t_jitter + t_operation). This program gives a text to each stream one chunk at a time, and does so in many passes.
 * Chunk i of one pass has the same work as chunk i of the next one, so its least time over the passes has the least of
 * the operating system in it. The least of these is t_operation, and the most of them less the least one is t_jitter.
 *
 * The monotonic clock of a system can go in steps that are longer than a chunk. So the counter of the processor times a
 * chunk, and the monotonic clock gives the rate of the counter. The build of IDEMIP_WCET is for x86-64 alone.
 *
 * Each line of the output has the function, the octets of a chunk, t_operation and t_jitter in nanoseconds. The time of
 * the clock is not in them.
 *
 * test/ is exempt from the src/ style rules, so this reads as plain host C.
 */
#include "src/aes_cmac.h"
#include "src/checksum.h"
#include "src/common.h"
#include "src/crypto/cipher/aes_ctr.h"
#include "src/crypto/cipher/chacha20.h"
#include "src/crypto/hash/md4.h"
#include "src/crypto/hash/sha3.h"
#include "src/crypto/hash/sha512.h"
#include "src/crypto/mac/ghash.h"
#include "src/crypto/mac/poly1305.h"
#include "src/idemip.h"
#include "src/md5.h"
#include "src/sha1.h"
#include "src/sha256.h"
#include "support/idemip_os.h"

#define CHUNKS 512u
#define PASSES 400u
#define CHUNK_MAX 128u

ParsMemoriaeInternae(chunk_work, 2048u);
#define WORK mmgr_pars_storage_chunk_work

static embed_u8 g_text[CHUNKS * CHUNK_MAX];
static embed_u8 g_out[CHUNK_MAX];
static embed_u8 g_counter[16];
static const embed_u8 g_key[32] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
static volatile embed_u32 g_sum;
static embed_u64 g_least[CHUNKS]; // in steps of the counter

// The counter of the processor, after each instruction ahead of it and before each one behind it.
static embed_u64 cycles(void)
{
    __builtin_ia32_lfence();
    const embed_u64 now = __builtin_ia32_rdtsc();
    __builtin_ia32_lfence();
    return now;
}

// The nanoseconds of @p steps steps of the counter. The first call measures the counter over a tenth of a second.
static embed_u32 ns_of(embed_u64 steps)
{
    static embed_u64 span_ns = 0u;
    static embed_u64 span_steps = 1u;
    if (span_ns == 0u)
    {
        const embed_u64 begin = idemip_os_monotonic_ns();
        const embed_u64 first = cycles();
        embed_u64 now = begin;
        while (now - begin < 100000000u)
        {
            now = idemip_os_monotonic_ns();
        }
        span_ns = now - begin;
        span_steps = cycles() - first;
    }
    // Explicit cast narrows the time of one chunk, which is far below four seconds.
    return (embed_u32)(((steps * span_ns) + (span_steps / 2u)) / span_steps);
}

static void nothing(void)
{
}
static void none_take(const embed_u8 *at)
{
    (void)at;
}
static void cksum_take(const embed_u8 *at)
{
    g_sum = cksum.accum(g_sum, at, 128u);
}
static void eq_take(const embed_u8 *at)
{
    g_sum += span.eq(at, at, 128u);
}
static void sha256_begin(void)
{
    sha256.begin(WORK);
}
static void sha256_take(const embed_u8 *at)
{
    sha256.take(WORK, at, IDEMIP_SHA256_BLOCK);
}
static void sha512_begin(void)
{
    sha512.begin(WORK);
}
static void sha512_take(const embed_u8 *at)
{
    sha512.take(WORK, at, IDEMIP_SHA512_BLOCK);
}
static void sha3_begin(void)
{
    (void)sha3.begin(WORK, 72u, 6u);
}
static void sha3_take(const embed_u8 *at)
{
    (void)sha3.take(WORK, at, 72u);
}
static void sha1_begin(void)
{
    sha1.begin(WORK);
}
static void sha1_take(const embed_u8 *at)
{
    sha1.take(WORK, at, IDEMIP_SHA1_BLOCK);
}
static void md5_begin(void)
{
    md5.begin(WORK);
}
static void md5_take(const embed_u8 *at)
{
    md5.take(WORK, at, IDEMIP_MD5_BLOCK);
}
static void md4_begin(void)
{
    md4.begin(WORK);
}
static void md4_take(const embed_u8 *at)
{
    md4.take(WORK, at, IDEMIP_MD4_BLOCK);
}
static void cmac_begin(void)
{
    aes_cmac.begin(WORK, g_key);
}
static void cmac_take(const embed_u8 *at)
{
    aes_cmac.take(WORK, at, IDEMIP_AES_CMAC_LEN);
}
static void ghash_begin(void)
{
    ghash.key(WORK, g_key);
    ghash.begin(WORK);
}
static void ghash_take(const embed_u8 *at)
{
    ghash.take(WORK, at, IDEMIP_GHASH_BLOCK);
}
static void poly1305_begin(void)
{
    poly1305.begin(WORK, g_key);
}
static void poly1305_take(const embed_u8 *at)
{
    poly1305.take(WORK, at, IDEMIP_POLY1305_LEN);
}
static void ctr_begin(void)
{
    (void)aes_ctr.key(WORK, g_key, 32u);
}
static void ctr_take(const embed_u8 *at)
{
    (void)aes_ctr.crypt(WORK, g_counter, 16u, at, g_out, IDEMIP_AES_CTR_RUN * IDEMIP_AES_BLOCK);
}
static void chacha20_begin(void)
{
    (void)chacha20.key(WORK, g_key, g_key, 12u);
}
static void chacha20_take(const embed_u8 *at)
{
    (void)chacha20.crypt(WORK, 1u, at, g_out, IDEMIP_CHACHA20_BLOCK);
}

typedef struct
{
    char name[40];
    embed_u32 octets;
    void (*begin)(void);
    void (*take)(const embed_u8 *at);
} Stream;

// The first row has the time of the clock and of a call alone.
static const Stream g_streams[] = {
    {"none", 1u, nothing, none_take},
    {"idemip_cksum_accum", 128u, nothing, cksum_take},
    {"idemip_bytes_eq", 128u, nothing, eq_take},
    {"idemip_sha256_take", IDEMIP_SHA256_BLOCK, sha256_begin, sha256_take},
    {"idemip_sha512_take", IDEMIP_SHA512_BLOCK, sha512_begin, sha512_take},
    {"idemip_sha3_take", 72u, sha3_begin, sha3_take},
    {"idemip_sha1_take", IDEMIP_SHA1_BLOCK, sha1_begin, sha1_take},
    {"idemip_md5_take", IDEMIP_MD5_BLOCK, md5_begin, md5_take},
    {"idemip_md4_take", IDEMIP_MD4_BLOCK, md4_begin, md4_take},
    {"idemip_aes_cmac_take", IDEMIP_AES_CMAC_LEN, cmac_begin, cmac_take},
    {"idemip_ghash_take", IDEMIP_GHASH_BLOCK, ghash_begin, ghash_take},
    {"idemip_poly1305_take", IDEMIP_POLY1305_LEN, poly1305_begin, poly1305_take},
    {"idemip_aes_ctr_crypt", IDEMIP_AES_CTR_RUN * IDEMIP_AES_BLOCK, ctr_begin, ctr_take},
    {"idemip_chacha20_crypt", IDEMIP_CHACHA20_BLOCK, chacha20_begin, chacha20_take},
};

static embed_word put_number(char *out, embed_u32 value, char end)
{
    char digits[10];
    embed_word count = 0u;
    do
    {
        digits[count] = (char)('0' + (value % 10u));
        count++;
        value /= 10u;
    } while (value != 0u);
    for (embed_word i = 0u; i < count; i++)
    {
        out[i] = digits[count - 1u - i];
    }
    out[count] = end;
    return count + 1u;
}

int main(void)
{
    static char text[4096];
    static const char variable[32] = "IDEMIP_WCET_CHUNKS";
    char file[512];
    embed_word len = 0u;
    embed_u64 idle = 0u; // the steps of the clock and of a call alone
    if (idemip_os_variable(variable, file, EMBED_SIZEOF(file)) <= 0)
    {
        return 2;
    }
    for (embed_u32 i = 0u; i < EMBED_SIZEOF(g_text); i++)
    {
        g_text[i] = (embed_u8)((i * 31u) + (i >> 8));
    }
    for (embed_u32 row = 0u; row < EMBED_SIZEOF(g_streams) / EMBED_SIZEOF(g_streams[0]); row++)
    {
        const Stream *const stream = &g_streams[row];
        for (embed_u32 pass = 0u; pass < PASSES; pass++)
        {
            stream->begin();
            for (embed_u32 i = 0u; i < CHUNKS; i++)
            {
                const embed_u8 *const at = g_text + ((embed_word)i * stream->octets);
                const embed_u64 begin = cycles();
                stream->take(at);
                const embed_u64 took = cycles() - begin;
                g_least[i] = (pass == 0u || took < g_least[i]) ? took : g_least[i];
            }
        }
        embed_u64 least = g_least[0];
        embed_u64 most = g_least[0];
        for (embed_u32 i = 1u; i < CHUNKS; i++)
        {
            least = (g_least[i] < least) ? g_least[i] : least;
            most = (g_least[i] > most) ? g_least[i] : most;
        }
        if (row == 0u)
        {
            idle = least;
            continue;
        }
        const embed_word name = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = stream->name, .cap = 40u);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = text + len, .src = stream->name, .bytes = name);
        len += name;
        text[len++] = ' ';
        len += put_number(text + len, stream->octets, ' ');
        len += put_number(text + len, ns_of((least > idle) ? least - idle : 0u), ' ');
        len += put_number(text + len, ns_of(most - least), '\n');
    }
    const IdemIpOsHandle out = idemip_os_open(file, IDEMIP_OS_WRITE);
    if (out < 0 || idemip_os_file_write(out, text, (embed_u32)len) != (embed_i32)len)
    {
        return 1;
    }
    idemip_os_close(out);
    return 0;
}
