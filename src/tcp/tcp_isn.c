// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tcp_isn.c
 * @brief The RFC 6528 sec 3 ISN generator, in the caller's borrow.
 *
 * The context, the connection-id block and the PRF's working set are regions of the one pointer each
 * entry is handed, at compile-time offsets, and no entry reads or writes a byte outside it. Two
 * borrows therefore share nothing, and the same call on the same borrow does the same thing.
 *
 * The PRF is FIPS 180-4 SHA-256, taken over the connection-id block. RFC 6528 sec 3: "The PRF could
 * be implemented as a cryptographic hash of the concatenation of the connection-id and some secret
 * data; MD5 ... would be a good choice for the hash function... However, implementations should
 * consider
 * the trade-offs involved in using functions with stronger security properties, and employ them if
 * it is deemed appropriate."
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/endian.h" // the connection-id's ports and the digest's words, byte at a time
#include "src/sha256.h" // the PRF
#include "src/tcp/tcp_isn.h"

EMBED_BEGIN_DECLS

// The one definition, private to this TU. A borrow that was never reset carries no mark, so every
// entry refuses it rather than hashing a key that was never set. base is the tick M is counted from,
// so a reseed leaves M rising across a key change.
typedef struct
{
    uint32_t ready;
    uint32_t base;
    uint8_t secret[IDEMIP_TCP_ISN_SECRET_BYTES];
    embed_bool keyed;
} TcpIsnCtx;

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_TCP_ISN_OFF_CTX, sizeof(TcpIsnCtx), IDEMIP_TCP_ISN_BORROW, "tcp_isn's context");

// The mark reset leaves.
#define TCP_ISN_READY 0x54494E31u

// The caller's borrow, split: the operand block, the context, the connection-id block, then the PRF's
// working set. tcp_isn.h publishes the offsets; the asserts below prove the span covers them before
// anything runs.
EMBED_STATIC_ASSERT(
    IDEMIP_TCP_ISN_OFF_CTX + sizeof(TcpIsnCtx) <= IDEMIP_TCP_ISN_CTX_BYTES,
    "IDEMIP_TCP_ISN_CTX_BYTES is short of the operand block and the context - raise it in idemip_config.h");
EMBED_STATIC_ASSERT(
    IDEMIP_TCP_ISN_OFF_HASH + IDEMIP_TCP_ISN_HASH_BYTES <= IDEMIP_TCP_ISN_BORROW,
    "IDEMIP_TCP_ISN_BORROW is short of the context, the connection-id block and the PRF's working set - "
    "raise it in idemip_config.h");

// RFC 6528 sec 3 concatenates localip, localport, remoteip, remoteport and secretkey. The key is what makes F()
// impossible to compute from the outside (RFC 9293 MUST-9).
EMBED_STATIC_ASSERT(IDEMIP_TCP_ISN_BLOCK_BYTES >= (2u * IDEMIP_TCP_ISN_ADDR_BYTES) + 4u + IDEMIP_TCP_ISN_SECRET_BYTES,
                    "the connection-id block is short of two addresses, two ports and the key (RFC 6528 sec 3)");

// The regions, at their offsets in the caller's borrow.
#define TCP_ISN_CTX(w) ((TcpIsnCtx *)(void *)((w) + IDEMIP_TCP_ISN_OFF_CTX))
#define TCP_ISN_IO(w) IDEMIP_TCP_ISN_IO(w)
#define TCP_ISN_BLOCK(w) ((uint8_t *)((w) + IDEMIP_TCP_ISN_OFF_BLOCK))
#define TCP_ISN_HASH(w) ((uint8_t *)((w) + IDEMIP_TCP_ISN_OFF_HASH))

// ---------------------------------------------------------------------------
// The PRF: FIPS 180-4 SHA-256, working out of the borrow
// ---------------------------------------------------------------------------
// The working set tcp_isn.h publishes at IDEMIP_TCP_ISN_OFF_HASH is the one sha256.h digests in.

EMBED_STATIC_ASSERT(IDEMIP_SHA256_WORK_BYTES <= IDEMIP_TCP_ISN_HASH_BYTES,
                    "IDEMIP_TCP_ISN_HASH_BYTES is short of the SHA-256 working set - raise it in idemip_config.h");
EMBED_STATIC_ASSERT((IDEMIP_TCP_ISN_OFF_HASH & (IDEMIP_ALIGN - 1u)) == 0u,
                    "the working set must start on IDEMIP_ALIGN: the state and the schedule are read as words");

// Digest @p len octets of the connection-id block.
static void tcp_isn_prf(uint8_t *work, size_t len)
{
    sha256.digest(TCP_ISN_HASH(work), TCP_ISN_BLOCK(work), len);
}

// ---------------------------------------------------------------------------
// The connection-id
// ---------------------------------------------------------------------------

// RFC 791 sec 3.1's Source Address is four octets, RFC 8200 sec 3's is sixteen. Any other version is
// not an address this generator can read, so 0 and the call is refused.
static size_t tcp_isn_addr_len(uint8_t ip_version)
{
    if (ip_version == 4u)
    {
        return 4u;
    }
    if (ip_version == 6u)
    {
        return (size_t)IDEMIP_TCP_ISN_ADDR_BYTES;
    }
    return 0u;
}

// Lay localip, localport, remoteip, remoteport and secretkey into the connection-id block in that
// order (RFC 6528 sec 3), and report the octets they span. A port goes in as the two octets RFC 9293
// sec 3.1 puts on the wire. The two families span different lengths, and FIPS 180-4 sec 5.1.1 digests
// the length with the message, so a four-octet pair and a sixteen-octet pair sharing leading octets
// still reach different digests.
static size_t tcp_isn_lay(uint8_t *work, size_t addr_len)
{
    const TcpIsnIo *io = TCP_ISN_IO(work);
    const TcpIsnCtx *ctx = TCP_ISN_CTX(work);
    uint8_t *blk = TCP_ISN_BLOCK(work);
    size_t at = 0u;

    EMBED_CALL(proxim.read, ProximusCfg, .dst = blk + at, .at = io->gen_args.local_ip, .size = addr_len);
    at += addr_len;
    idemip_wr16(blk + at, io->gen_args.local_port);
    at += 2u;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = blk + at, .at = io->gen_args.remote_ip, .size = addr_len);
    at += addr_len;
    idemip_wr16(blk + at, io->gen_args.remote_port);
    at += 2u;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = blk + at, .at = ctx->secret,
               .size = (size_t)IDEMIP_TCP_ISN_SECRET_BYTES);
    at += (size_t)IDEMIP_TCP_ISN_SECRET_BYTES;
    return at;
}

// RFC 6528 sec 3: "ISN = M + F(localip, localport, remoteip, remoteport, secretkey) where M is the 4
// microsecond timer, and F() is a pseudorandom function (PRF) of the connection-id." M is the seeded
// base plus the caller's millisecond count at IDEMIP_TCP_ISN_TICKS_PER_MS ticks each, and it wraps:
// RFC 9293 sec 3.4.1's clock "is a 32-bit counter". F is the leading thirty-two bits of the SHA-256
// digest, which after the feed-forward of FIPS 180-4 sec 6.2.2 is H(0) itself.
//
// The concatenated key and the compression state are scratch, so both are zeroed once F is read and
// nothing of either is left in the borrow.
// The key makes F() impossible to compute from the outside (RFC 9293 MUST-9).
static uint32_t tcp_isn_derive(uint8_t *work, size_t addr_len)
{
    size_t len = tcp_isn_lay(work, addr_len);
    tcp_isn_prf(work, len);

    uint32_t f = sha256.word(TCP_ISN_HASH(work), 0u);
    uint32_t m = TCP_ISN_CTX(work)->base + (TCP_ISN_IO(work)->gen_args.now_ms * (uint32_t)IDEMIP_TCP_ISN_TICKS_PER_MS);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_TCP_ISN_OFF_BLOCK, .val = 0,
               .bytes = (size_t)IDEMIP_TCP_ISN_BORROW - IDEMIP_TCP_ISN_OFF_BLOCK);
    return m + f;
}

// ---------------------------------------------------------------------------
// The SYN cookie, RFC 4987 sec 3.6
// ---------------------------------------------------------------------------

// The connection-id, the key, the counter, the IRS and the MSS index go into the block, 61 octets at the widest.
EMBED_STATIC_ASSERT(IDEMIP_TCP_ISN_BLOCK_BYTES >=
                        (2u * IDEMIP_TCP_ISN_ADDR_BYTES) + 4u + IDEMIP_TCP_ISN_SECRET_BYTES + 9u,
                    "the connection-id block is short of the connection-id, the key, the counter, the IRS and the MSS "
                    "index of a SYN cookie");

static const uint16_t tcp_isn_cookie_mss[IDEMIP_TCP_COOKIE_MSS_COUNT] = IDEMIP_TCP_COOKIE_MSS_TABLE;

#define TCP_ISN_COOKIE_MAC_MASK 0x00FFFFFFu ///< the bottom 24 bits
#define TCP_ISN_COOKIE_MSS_SHIFT 24u        ///< the next 3 bits
#define TCP_ISN_COOKIE_TIME_SHIFT 27u       ///< the top 5 bits
#define TCP_ISN_COOKIE_TIME_MASK 0x1Fu

// The bottom 24 bits of a cookie: the PRF over the connection-id and the key, then the counter @p t, the IRS and the
// MSS index @p mss_index. The block and the PRF state are scratch, and both are zeroed after the read.
static uint32_t tcp_isn_cookie_mac(uint8_t *work, size_t addr_len, uint32_t t, uint32_t irs, uint8_t mss_index)
{
    size_t len = tcp_isn_lay(work, addr_len);
    uint8_t *blk = TCP_ISN_BLOCK(work);
    idemip_wr32(blk + len, t);
    len += 4u;
    idemip_wr32(blk + len, irs);
    len += 4u;
    blk[len] = mss_index;
    len += 1u;
    tcp_isn_prf(work, len);
    const uint32_t mac = sha256.word(TCP_ISN_HASH(work), 0u) & TCP_ISN_COOKIE_MAC_MASK;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_TCP_ISN_OFF_BLOCK, .val = 0,
               .bytes = (size_t)IDEMIP_TCP_ISN_BORROW - IDEMIP_TCP_ISN_OFF_BLOCK);
    return mac;
}

// The length of the addresses of a cookie call, or 0 where the generator cannot take the call.
static size_t tcp_isn_cookie_ready(const uint8_t *work)
{
    const TcpIsnIo *io = TCP_ISN_IO(work);
    if (TCP_ISN_CTX(work)->ready != TCP_ISN_READY || !TCP_ISN_CTX(work)->keyed || io->gen_args.local_ip == NULL ||
        io->gen_args.remote_ip == NULL)
    {
        return 0u;
    }
    return tcp_isn_addr_len(io->gen_args.ip_version);
}

// --- the entries -----------------------------------------------------------

// The context, the connection-id block and the working set are contiguous from
// IDEMIP_TCP_ISN_OFF_CTX to the end of the borrow, so one store covers them all and no octet of a
// former key survives. The operand block is the caller's and is left as it was found, except for the
// members a call reports through.
void idemip_tcp_isn_reset(uint8_t *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    TcpIsnIo *io = TCP_ISN_IO(work);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_TCP_ISN_OFF_CTX, .val = 0,
               .bytes = (size_t)IDEMIP_TCP_ISN_BORROW - IDEMIP_TCP_ISN_OFF_CTX);
    TCP_ISN_CTX(work)->ready = TCP_ISN_READY;
    io->isn = 0u;
    io->status = IDEMIP_OK;
}

void idemip_tcp_isn_seed(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TcpIsnIo *io = TCP_ISN_IO(work);
    io->status = IDEMIP_ERR;
    if (TCP_ISN_CTX(work)->ready != TCP_ISN_READY || io->seed_args.key == NULL ||
        io->seed_args.key_len < IDEMIP_TCP_ISN_SECRET_BYTES)
    {
        return;
    }
    // RFC 6528 sec 3's secretkey, of which "Key lengths of 128 bits should be adequate": the leading
    // IDEMIP_TCP_ISN_SECRET_BYTES octets of what the caller offered. base is the 4-microsecond tick M
    // counts from, so a key change on a running system leaves M rising. A short or absent key is ERR
    // above: the same operands can never produce a key, so a retry cannot succeed.
    TcpIsnCtx *ctx = TCP_ISN_CTX(work);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = ctx->secret, .at = io->seed_args.key,
               .size = (size_t)IDEMIP_TCP_ISN_SECRET_BYTES);
    ctx->base = io->seed_args.base;
    ctx->keyed = EMBED_TRUE;
    io->status = IDEMIP_OK;
}

// RFC 6528 sec 3's ISN = M + F(localip, localport, remoteip, remoteport, secretkey). Nothing here
// waits on anything, so there is no BUSY: the PRF runs to completion on the operands it was given,
// and every refusal above is a state or an operand the same call can never fix.
void idemip_tcp_isn_generate(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TcpIsnIo *io = TCP_ISN_IO(work);
    io->status = IDEMIP_ERR;
    io->isn = 0u;
    if (TCP_ISN_CTX(work)->ready != TCP_ISN_READY || !TCP_ISN_CTX(work)->keyed || io->gen_args.local_ip == NULL ||
        io->gen_args.remote_ip == NULL)
    {
        return;
    }
    size_t addr_len = tcp_isn_addr_len(io->gen_args.ip_version);
    if (addr_len == 0u)
    {
        return;
    }
    io->isn = tcp_isn_derive(work, addr_len);
    io->status = IDEMIP_OK;
}

// RFC 4987 Appendix A: the top 5 bits are the counter, the next 3 bits name an MSS, and the bottom 24 bits are the MAC.
// The MSS is the largest value of the table that is not above the MSS of the client. A client with no MSS option has
// the default of 536 (RFC 9293 sec 3.7.1), which is the first value.
void idemip_tcp_isn_cookie(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TcpIsnIo *io = TCP_ISN_IO(work);
    io->status = IDEMIP_ERR;
    io->cookie_args.value = 0u;
    const size_t addr_len = tcp_isn_cookie_ready(work);
    if (addr_len == 0u)
    {
        return;
    }
    uint8_t mss_index = 0u;
    for (uint8_t i = 1u; i < IDEMIP_TCP_COOKIE_MSS_COUNT; i++)
    {
        if (tcp_isn_cookie_mss[i] <= io->cookie_args.mss)
        {
            mss_index = i;
        }
    }
    const uint32_t t = io->gen_args.now_ms >> IDEMIP_TCP_COOKIE_TIME_SHIFT;
    const uint32_t mac = tcp_isn_cookie_mac(work, addr_len, t, io->cookie_args.irs, mss_index);
    io->cookie_args.value = ((t & TCP_ISN_COOKIE_TIME_MASK) << TCP_ISN_COOKIE_TIME_SHIFT) |
                            ((uint32_t)mss_index << TCP_ISN_COOKIE_MSS_SHIFT) | mac;
    io->status = IDEMIP_OK;
}

// The counter of the cookie is the counter of now, or the one before it. The MAC over that counter, the IRS and the
// MSS index of the cookie must be the bottom 24 bits of the cookie. Any other cookie is ERR, and gives no MSS.
void idemip_tcp_isn_cookie_check(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TcpIsnIo *io = TCP_ISN_IO(work);
    io->status = IDEMIP_ERR;
    const uint32_t value = io->cookie_args.value;
    io->cookie_args.mss = 0u;
    const size_t addr_len = tcp_isn_cookie_ready(work);
    if (addr_len == 0u)
    {
        return;
    }
    // Explicit cast narrows the index, which the mask holds below IDEMIP_TCP_COOKIE_MSS_COUNT
    const uint8_t mss_index = (uint8_t)((value >> TCP_ISN_COOKIE_MSS_SHIFT) & (IDEMIP_TCP_COOKIE_MSS_COUNT - 1u));
    const uint32_t now_t = io->gen_args.now_ms >> IDEMIP_TCP_COOKIE_TIME_SHIFT;
    for (uint32_t age = 0u; age < 2u; age++)
    {
        const uint32_t t = now_t - age;
        if ((t & TCP_ISN_COOKIE_TIME_MASK) != (value >> TCP_ISN_COOKIE_TIME_SHIFT))
        {
            continue;
        }
        if (tcp_isn_cookie_mac(work, addr_len, t, io->cookie_args.irs, mss_index) == (value & TCP_ISN_COOKIE_MAC_MASK))
        {
            io->cookie_args.mss = tcp_isn_cookie_mss[mss_index];
            io->status = IDEMIP_OK;
        }
        return;
    }
}

// ---------------------------------------------------------------------------
// The Fast Open cookie, RFC 7413 sec 4.1.2
// ---------------------------------------------------------------------------

// RFC 7323 sec 5.4 lets a connection have its own random offset, and names RFC 6528 sec 3 for it. RFC 7323: "The same
// function with a different secret key can be used to generate the per-connection timestamp offset." The kind and the
// length of the option go behind the connection-id and the key, in place of another key. The message has 30 octets or
// 54, and no other message of this generator has either length.
//
// RFC 7323 sec 7: "It is therefore RECOMMENDED to generate a random, per-connection offset to be used with the clock
// source when generating the Timestamps option value"
// RFC 7323 sec 7.1: "It is therefore RECOMMENDED to generate a random, per- connection offset to be used with the clock
// source when generating the Timestamps option value"
void idemip_tcp_isn_ts_offset(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TcpIsnIo *io = TCP_ISN_IO(work);
    io->status = IDEMIP_ERR;
    io->ts_offset = 0u;
#if IDEMIP_ENABLE_TCP_TS_OFFSET
    const size_t addr_len = tcp_isn_cookie_ready(work);
    if (addr_len == 0u)
    {
        return;
    }
    size_t len = tcp_isn_lay(work, addr_len);
    uint8_t *blk = TCP_ISN_BLOCK(work);
    blk[len] = (uint8_t)IDEMIP_TCP_OPT_TS;
    blk[len + 1u] = (uint8_t)IDEMIP_TCP_OPT_TS_LEN;
    len += 2u;
    tcp_isn_prf(work, len);
    io->ts_offset = sha256.word(TCP_ISN_HASH(work), 0u);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_TCP_ISN_OFF_BLOCK, .val = 0,
               .bytes = (size_t)IDEMIP_TCP_ISN_BORROW - IDEMIP_TCP_ISN_OFF_BLOCK);
    io->status = IDEMIP_OK;
#endif
}

#if IDEMIP_ENABLE_TCP_FASTOPEN

// The tag, the two addresses, the key and the counter go into the block, 53 octets at the widest. The tag is the
// option kind. It makes the message one octet longer than the connection-id of a generate, so no message of a Fast
// Open cookie is the message of an ISN or of a SYN cookie.
EMBED_STATIC_ASSERT(IDEMIP_TCP_ISN_BLOCK_BYTES >=
                        1u + (2u * IDEMIP_TCP_ISN_ADDR_BYTES) + IDEMIP_TCP_ISN_SECRET_BYTES + 4u,
                    "the connection-id block is short of the tag, the two addresses, the key and the counter of a Fast "
                    "Open cookie");
EMBED_STATIC_ASSERT(IDEMIP_TCP_ISN_BLOCK_BYTES >= IDEMIP_TCP_FASTOPEN_COOKIE_MAX,
                    "the connection-id block is short of the cookie that a check compares");

// The MAC over the counter @p t, laid as the first IDEMIP_TCP_FASTOPEN_COOKIE_MAX octets of the block. sec 4.1.2:
// "The cookie authenticates the client's (source) IP address of the SYN packet", which is remoteip here, and "can only
// be generated by the server", which the key holds. The message is the tag, remoteip, localip, the key and @p t. The
// caller zeroes the block and the PRF state with tcp_isn_fastopen_wipe.
static void tcp_isn_fastopen_mac(uint8_t *work, size_t addr_len, uint32_t t)
{
    const TcpIsnIo *io = TCP_ISN_IO(work);
    uint8_t *blk = TCP_ISN_BLOCK(work);
    size_t len = 0u;
    blk[len] = (uint8_t)IDEMIP_TCP_OPT_FASTOPEN;
    len += 1u;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = blk + len, .at = io->gen_args.remote_ip, .size = addr_len);
    len += addr_len;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = blk + len, .at = io->gen_args.local_ip, .size = addr_len);
    len += addr_len;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = blk + len, .at = TCP_ISN_CTX(work)->secret,
               .size = (size_t)IDEMIP_TCP_ISN_SECRET_BYTES);
    len += (size_t)IDEMIP_TCP_ISN_SECRET_BYTES;
    idemip_wr32(blk + len, t);
    len += 4u;
    tcp_isn_prf(work, len);
    for (uint8_t word = 0u; word < (uint8_t)(IDEMIP_TCP_FASTOPEN_COOKIE_MAX / 4u); word++)
    {
        idemip_wr32(blk + ((size_t)word * 4u), sha256.word(TCP_ISN_HASH(work), word));
    }
}

// The block and the PRF state are scratch, so both go to zero once a Fast Open call is done with them.
static void tcp_isn_fastopen_wipe(uint8_t *work)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_TCP_ISN_OFF_BLOCK, .val = 0,
               .bytes = (size_t)IDEMIP_TCP_ISN_BORROW - IDEMIP_TCP_ISN_OFF_BLOCK);
}

#endif // IDEMIP_ENABLE_TCP_FASTOPEN

// sec 4.1.2 GetCookie(IP_Address), "returns a (new) cookie": the first IDEMIP_TCP_FASTOPEN_COOKIE_BYTES octets of the
// MAC over the counter of now. sec 4.1.2 item 5 lets the cookie expire by "including a timestamp when generating the
// cookie", and the counter is that timestamp.
void idemip_tcp_isn_fastopen_cookie(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TcpIsnIo *io = TCP_ISN_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_TCP_FASTOPEN
    io->fastopen_args = (TcpIsnFastOpenArgs){0};
    const size_t addr_len = tcp_isn_cookie_ready(work);
    if (addr_len == 0u)
    {
        return;
    }
    tcp_isn_fastopen_mac(work, addr_len, io->gen_args.now_ms >> IDEMIP_TCP_FASTOPEN_TIME_SHIFT);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = io->fastopen_args.cookie, .at = TCP_ISN_BLOCK(work),
               .size = (size_t)IDEMIP_TCP_FASTOPEN_COOKIE_BYTES);
    io->fastopen_args.cookie_len = (uint8_t)IDEMIP_TCP_FASTOPEN_COOKIE_BYTES;
    tcp_isn_fastopen_wipe(work);
    io->status = IDEMIP_OK;
#endif
}

// sec 4.1.2 IsCookieValid(IP_Address, Cookie): "checks if the cookie is valid, i.e., it has not expired and the cookie
// authenticates the client IP address." sec 4.1.2: "the best validation process is to simply regenerate a valid
// cookie and compare it against the incoming cookie." The counter of now and the one before it are each regenerated,
// and the compare takes the same work wherever the two differ.
void idemip_tcp_isn_fastopen_check(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TcpIsnIo *io = TCP_ISN_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_TCP_FASTOPEN
    const size_t addr_len = tcp_isn_cookie_ready(work);
    if (addr_len == 0u || io->fastopen_args.cookie_len != (uint8_t)IDEMIP_TCP_FASTOPEN_COOKIE_BYTES)
    {
        return;
    }
    const uint32_t now_t = io->gen_args.now_ms >> IDEMIP_TCP_FASTOPEN_TIME_SHIFT;
    for (uint32_t age = 0u; age < 2u; age++)
    {
        tcp_isn_fastopen_mac(work, addr_len, now_t - age);
        if (idemip_bytes_eq(TCP_ISN_BLOCK(work), io->fastopen_args.cookie, (size_t)IDEMIP_TCP_FASTOPEN_COOKIE_BYTES))
        {
            io->status = IDEMIP_OK;
        }
    }
    tcp_isn_fastopen_wipe(work);
#endif
}

EMBED_END_DECLS
