// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tcp_ao.c
 * @brief The keys, the traffic keys and the MACs of RFC 5925, in the caller's borrow.
 *
 * The context holds the keys. The work region and the block hold a traffic key while a call runs, and each call leaves
 * them at zero. A call finds a key by its ID and the pair, and never by its place. A place that
 * takes another key thus does not change what a connection signs with.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/tcp/tcp_ao.h"

#if IDEMIP_ENABLE_TCP

#include "src/ip/pseudo.h"

#include "endian/endian.h"
#include "src/tcp/tcp_defines.h"

EMBED_BEGIN_DECLS

// One Master Key Tuple.
typedef struct
{
    embed_u8 key[IDEMIP_TCP_AO_KEY_MAX];
    embed_u8 local_ip[IDEMIP_TCP_AO_ADDR_BYTES];
    embed_u8 remote_ip[IDEMIP_TCP_AO_ADDR_BYTES];
    embed_u16 key_len;
    embed_u16 local_port;
    embed_u16 remote_port;
    embed_u8 ip_version; ///< 0 in a place with no key
    embed_u8 remote_bits;
    embed_u8 send_id;
    embed_u8 recv_id;
    embed_u8 alg;
    embed_bool local_any;
    embed_bool skip_options;
} TcpAoKey;

// The one definition, private to this TU.
typedef struct
{
    embed_u32 ready;
    embed_u32 counts[IDEMIP_TCP_AO_VERDICTS];
    embed_bool discard;
#if IDEMIP_ENABLE_TCP_AO
    TcpAoKey keys[IDEMIP_TCP_AO_KEYS];
#endif
} TcpAoCtx;

IDEMIP_ASSERT_REGION(IDEMIP_TCP_AO_OFF_CTX, EMBED_SIZEOF(TcpAoCtx), IDEMIP_TCP_AO_BORROW, "tcp_ao's context");
EMBED_STATIC_ASSERT(IDEMIP_TCP_AO_OFF_CTX + EMBED_SIZEOF(TcpAoCtx) <= IDEMIP_TCP_AO_CTX_BYTES,
                    "IDEMIP_TCP_AO_CTX_BYTES is short of the operand block and the keys - raise it in idemip_config.h");

// The mark clear leaves.
#define TCP_AO_READY 0x54414F31u

#define TCP_AO_CTX(w) ((TcpAoCtx *)(void *)((w) + IDEMIP_TCP_AO_OFF_CTX))
#define TCP_AO_IO(w) IDEMIP_TCP_AO_IO(w)

#if IDEMIP_ENABLE_TCP_AO

EMBED_STATIC_ASSERT(IDEMIP_TCP_AO_KEYS >= 1u && IDEMIP_TCP_AO_KEYS < IDEMIP_TCP_AO_NONE,
                    "IDEMIP_TCP_AO_KEYS must be 1 to 254: the number of a key is one octet, and 0xFF is no key");
EMBED_STATIC_ASSERT(IDEMIP_SHA1_WORK_BYTES <= IDEMIP_TCP_AO_HASH_BYTES &&
                        IDEMIP_AES_CMAC_WORK_BYTES <= IDEMIP_TCP_AO_HASH_BYTES,
                    "IDEMIP_TCP_AO_HASH_BYTES is short of a working set - raise it in idemip_config.h");

// The block has the input of the KDF, then the traffic key or the derived master key.
#define TCP_AO_LABEL_LEN 6u // "TCP-AO", with no octet behind it (RFC 5926 sec 3.1.1)
#define TCP_AO_INPUT_MAX (1u + TCP_AO_LABEL_LEN + (2u * IDEMIP_TCP_AO_ADDR_BYTES) + 12u + 2u)
#define TCP_AO_OFF_KEY TCP_AO_INPUT_MAX
EMBED_STATIC_ASSERT(TCP_AO_OFF_KEY + IDEMIP_SHA1_LEN <= IDEMIP_TCP_AO_BLOCK_BYTES,
                    "IDEMIP_TCP_AO_BLOCK_BYTES is short of the KDF input and a key - raise it in idemip_config.h");

#define TCP_AO_WORK(w) ((w) + IDEMIP_TCP_AO_OFF_WORK)
#define TCP_AO_BLOCK(w) ((w) + IDEMIP_TCP_AO_OFF_BLOCK)

// Octets of the pseudo-header of each version: the two addresses, the protocol and the length.
#define TCP_AO_PSEUDO4_LEN 12u
#define TCP_AO_PSEUDO6_LEN 40u

static const embed_u8 tcp_ao_zeros[IDEMIP_TCP_OPT_AO_MAC_LEN] = {0u};

// --- the two algorithms ----------------------------------------------------

// Starts a MAC under a key of the length that the algorithm gives.
static void tcp_ao_begin(embed_u8 *work, embed_u8 alg, const embed_u8 *key, embed_word len)
{
    if (alg == (embed_u8)IDEMIP_TCP_AO_AES128)
    {
        aes_cmac.begin(TCP_AO_WORK(work), key);
    }
    else
    {
        sha1.hmac_begin(TCP_AO_WORK(work), key, len);
    }
}

static void tcp_ao_take(embed_u8 *work, embed_u8 alg, const embed_u8 *octets, embed_word len)
{
    if (alg == (embed_u8)IDEMIP_TCP_AO_AES128)
    {
        aes_cmac.take(TCP_AO_WORK(work), octets, len);
    }
    else
    {
        sha1.take(TCP_AO_WORK(work), octets, len);
    }
}

static const embed_u8 *tcp_ao_finish(embed_u8 *work, embed_u8 alg)
{
    return (alg == (embed_u8)IDEMIP_TCP_AO_AES128) ? aes_cmac.finish(TCP_AO_WORK(work))
                                                   : sha1.hmac_finish(TCP_AO_WORK(work));
}

// Octets of the traffic key: 160 bits and 128 bits (RFC 5926 sec 3.2.1 and sec 3.2.2).
static embed_word tcp_ao_key_len(embed_u8 alg)
{
    return (alg == (embed_u8)IDEMIP_TCP_AO_AES128) ? (embed_word)IDEMIP_AES_CMAC_LEN : (embed_word)IDEMIP_SHA1_LEN;
}

// --- the keys --------------------------------------------------------------

// Octets of an address, or 0 for a version that is not one.
static embed_word tcp_ao_addr_len(embed_u8 ip_version)
{
    if (ip_version == 4u)
    {
        return 4u;
    }
    return (ip_version == 6u) ? (embed_word)IDEMIP_TCP_AO_ADDR_BYTES : 0u;
}

// Whether two addresses have the same first @p bits bits.
static embed_bool tcp_ao_prefix_eq(const embed_u8 *one, const embed_u8 *other, embed_u32 bits)
{
    const embed_word whole = (embed_word)(bits >> 3);
    const embed_u32 rest = bits & 7u;
    if (!idemip_bytes_eq(one, other, whole))
    {
        return EMBED_FALSE;
    }
    return (embed_bool)(rest == 0u || (((embed_u32)one[whole] ^ other[whole]) >> (8u - rest)) == 0u);
}

// What names a connection: the pair, with the ports as the two ends have them.
typedef struct
{
    const embed_u8 *local_ip;
    const embed_u8 *remote_ip;
    embed_u16 local_port;
    embed_u16 remote_port;
    embed_u8 ip_version;
} TcpAoPair;

// RFC 5925 sec 3.3: "such information MUST NOT include values in any TCP option fields."
static embed_bool tcp_ao_matches(const TcpAoKey *key, const TcpAoPair *pair)
{
    if (key->ip_version != pair->ip_version)
    {
        return EMBED_FALSE;
    }
    if ((key->local_port != 0u && key->local_port != pair->local_port) ||
        (key->remote_port != 0u && key->remote_port != pair->remote_port))
    {
        return EMBED_FALSE;
    }
    return (embed_bool)((key->local_any ||
                         idemip_bytes_eq(key->local_ip, pair->local_ip, tcp_ao_addr_len(pair->ip_version))) &&
                        tcp_ao_prefix_eq(key->remote_ip, pair->remote_ip, key->remote_bits));
}

// How tcp_ao_find reads the ID.
typedef enum
{
    TCP_AO_BY_PAIR = 0, // any key of the pair
    TCP_AO_BY_SEND_ID,
    TCP_AO_BY_RECV_ID
} TcpAoBy;

// The key of a pair with an ID. The rule of add has one key at most match.
//
// RFC 5925 sec 3.3: "An outgoing TCP segment MUST match at most one desired MKT, indicated by the segment's socket
// pair."
// RFC 5925 sec 3.3: "An incoming TCP segment including TCP-AO MUST match exactly one MKT, indicated solely by the
// segment's socket pair and its TCP-AO KeyID."
static const TcpAoKey *tcp_ao_find(embed_u8 *work, const TcpAoPair *pair, TcpAoBy by, embed_u8 id)
{
    const TcpAoCtx *const ctx = TCP_AO_CTX(work);
    for (embed_u32 place = 0u; place < IDEMIP_TCP_AO_KEYS; place++)
    {
        const TcpAoKey *const key = &ctx->keys[place];
        if ((by == TCP_AO_BY_SEND_ID && key->send_id != id) || (by == TCP_AO_BY_RECV_ID && key->recv_id != id))
        {
            continue;
        }
        if (tcp_ao_matches(key, pair))
        {
            return key;
        }
    }
    return EMBED_NULL;
}

// Whether one connection can match both a key and the operands of an add.
//
// RFC 5925 sec 3.1: "IDs MUST NOT be assumed to be randomly assigned."
static embed_bool tcp_ao_overlaps(const TcpAoKey *key, const TcpAoKeyArgs *a)
{
    if (key->ip_version != a->ip_version ||
        (key->local_port != 0u && a->local_port != 0u && key->local_port != a->local_port) ||
        (key->remote_port != 0u && a->remote_port != 0u && key->remote_port != a->remote_port))
    {
        return EMBED_FALSE;
    }
    if (!key->local_any && a->local_ip != EMBED_NULL &&
        !idemip_bytes_eq(key->local_ip, a->local_ip, tcp_ao_addr_len(a->ip_version)))
    {
        return EMBED_FALSE;
    }
    const embed_u32 bits = (key->remote_bits < a->remote_bits) ? key->remote_bits : a->remote_bits;
    return tcp_ao_prefix_eq(key->remote_ip, a->remote_ip, bits);
}

// --- the MAC of a segment --------------------------------------------------

// A segment as the MAC sees it: who sent it, and the numbers of the sender's side.
typedef struct
{
    const embed_u8 *seg;
    embed_word len;
    const embed_u8 *src_ip;
    const embed_u8 *dst_ip;
    embed_word option; ///< where the option starts in the segment
    embed_u32 sne;     ///< the Sequence Number Extension of sec 6.2
    embed_u32 s_isn;   ///< the ISN of the sender
    embed_u32 d_isn;   ///< the ISN of the receiver, 0 for a SYN (sec 5.2)
    embed_u8 ip_version;
} TcpAoSeen;

// RFC 5926 sec 3.1.1: the traffic key is the PRF of ( i || Label || Context || Output_Length ), with i at 1. One run of
// the PRF gives all the bits of either algorithm. The Context is that of RFC 5925 sec 5.2, Figures 7 and 8.
// RFC 5926 sec 2.2: "All four components MUST be implemented in order for the implementation to be fully compliant with
// this RFC." RFC 5926 sec 2.2: "MUST KDF_HMAC_SHA1 MUST KDF_AES_128_CMAC"
static void tcp_ao_derive(embed_u8 *work, const TcpAoKey *key, const TcpAoSeen *seen)
{
    static const embed_u8 label[TCP_AO_LABEL_LEN] = {'T', 'C', 'P', '-', 'A', 'O'};
    const embed_word addr_len = tcp_ao_addr_len(seen->ip_version);
    embed_u8 *const block = TCP_AO_BLOCK(work);
    embed_u8 *const out = block + TCP_AO_OFF_KEY;
    const embed_u8 *master = key->key;
    if (key->alg == (embed_u8)IDEMIP_TCP_AO_AES128 && key->key_len != IDEMIP_AES_CMAC_LEN)
    {
        // RFC 5926 sec 3.1.1.2 step 1b: "K := AES-CMAC(0^128, MK, MKlen)". The block is at zero between calls.
        aes_cmac.begin(TCP_AO_WORK(work), out);
        aes_cmac.take(TCP_AO_WORK(work), key->key, key->key_len);
        EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = aes_cmac.finish(TCP_AO_WORK(work)),
                   .size = (embed_word)IDEMIP_AES_CMAC_LEN);
        master = out;
    }
    embed_word at = 0u;
    block[at] = 1u;
    at += 1u;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = block + at, .at = label, .size = EMBED_SIZEOF(label));
    at += EMBED_SIZEOF(label);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = block + at, .at = seen->src_ip, .size = addr_len);
    at += addr_len;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = block + at, .at = seen->dst_ip, .size = addr_len);
    at += addr_len;
    // The ports go from the source to the destination, as they are in the header.
    EMBED_CALL(proxim.read, ProximusCfg, .dst = block + at, .at = seen->seg, .size = 4u);
    at += 4u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = block + at, .val = seen->s_isn, .width = MMGR_ENDIAN_32);
    at += 4u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = block + at, .val = seen->d_isn, .width = MMGR_ENDIAN_32);
    at += 4u;
    // Explicit cast narrows the bits of the traffic key, which are 160 at most.
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = block + at, .val = (embed_u16)(tcp_ao_key_len(key->alg) << 3),
               .width = MMGR_ENDIAN_16);
    at += 2u;
    tcp_ao_begin(work, key->alg, master, key->key_len);
    tcp_ao_take(work, key->alg, block, at);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = tcp_ao_finish(work, key->alg),
               .size = tcp_ao_key_len(key->alg));
}

// RFC 5925 sec 5.1: the SNE, the pseudo-header, the TCP header with its checksum and the MAC field at zero, and the
// data. Without the options, the MAC skips each option but this one. The return is in the work region.
// RFC 5926 sec 2.2: "Requirement Authentication Algorithm ------------ ------------------------ MUST HMAC-SHA-1-96"
// RFC 5926 sec 2.2: "MUST AES-128-CMAC-96 [NIST-SP800-38B][FIPS197] Requirement Key Derivation Function (KDF)"
static const embed_u8 *tcp_ao_mac(embed_u8 *work, const TcpAoKey *key, const TcpAoSeen *seen)
{
    const embed_word hdr_len = idemip_tcp_hdr_len(seen->seg);
    const embed_word mac_at = seen->option + IDEMIP_TCP_OPT_AO_OFF_MAC;
    const embed_word mac_end = seen->option + IDEMIP_TCP_OPT_AO_LEN;
    const embed_u8 alg = key->alg;
    embed_u8 *const block = TCP_AO_BLOCK(work);
    tcp_ao_derive(work, key, seen);
    tcp_ao_begin(work, alg, block + TCP_AO_OFF_KEY, tcp_ao_key_len(alg));

    // The pseudo-header takes the place of the KDF input.
    const embed_word addr_len = tcp_ao_addr_len(seen->ip_version);
    embed_word at = 0u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = block, .val = seen->sne, .width = MMGR_ENDIAN_32);
    at += 4u;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = block + at, .at = seen->src_ip, .size = addr_len);
    at += addr_len;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = block + at, .at = seen->dst_ip, .size = addr_len);
    at += addr_len;
    if (seen->ip_version == 6u)
    {
        // Explicit cast narrows the length, which sign and check hold to sixteen bits.
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = block + at, .val = (embed_u32)seen->len,
                   .width = MMGR_ENDIAN_32);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = block + at + 4u, .val = IDEMIP_TCP_PROTO,
                   .width = MMGR_ENDIAN_32);
        at += 8u;
    }
    else
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = block + at, .val = IDEMIP_TCP_PROTO, .width = MMGR_ENDIAN_16);
        // Explicit cast narrows the length, as above.
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = block + at + 2u, .val = (embed_u16)seen->len,
                   .width = MMGR_ENDIAN_16);
        at += 4u;
    }
    tcp_ao_take(work, alg, block, at);

    tcp_ao_take(work, alg, seen->seg, IDEMIP_TCP_OFF_CKSUM);
    tcp_ao_take(work, alg, tcp_ao_zeros, 2u);
    tcp_ao_take(work, alg, seen->seg + IDEMIP_TCP_OFF_URGENT, 2u);
    const embed_word from = key->skip_options ? seen->option : (embed_word)IDEMIP_TCP_HDR_LEN;
    tcp_ao_take(work, alg, seen->seg + from, mac_at - from);
    tcp_ao_take(work, alg, tcp_ao_zeros, IDEMIP_TCP_OPT_AO_MAC_LEN);
    if (!key->skip_options)
    {
        tcp_ao_take(work, alg, seen->seg + mac_end, hdr_len - mac_end);
    }
    tcp_ao_take(work, alg, seen->seg + hdr_len, seen->len - hdr_len);
    return tcp_ao_finish(work, alg);
}

// --- the Sequence Number Extension -----------------------------------------

// The extension of a sequence number near a mark, which has an extension of its own. The number is the one nearest to
// the mark, so it is less than half the space away from it (RFC 9187 sec 4). The example of RFC 5925 sec 6.2
// compares with 0x7fff, which is not the middle of a space of 32 bits. RFC 9187 has the complete rule.
static embed_u32 tcp_ao_extend(embed_u32 mark_sne, embed_u32 mark_seq, embed_u32 seq)
{
    const embed_bool ahead = (embed_bool)((seq - mark_seq) < 0x80000000u);
    if (ahead)
    {
        return mark_sne + ((seq < mark_seq) ? 1u : 0u);
    }
    return mark_sne - ((seq > mark_seq) ? 1u : 0u);
}

// Moves a mark to a sequence number that is ahead of it.
static void tcp_ao_advance(embed_u32 *mark_sne, embed_u32 *mark_seq, embed_u32 seq)
{
    if ((seq - *mark_seq) < 0x80000000u)
    {
        *mark_sne = tcp_ao_extend(*mark_sne, *mark_seq, seq);
        *mark_seq = seq;
    }
}

// --- the options -----------------------------------------------------------

// What the options of a segment hold.
typedef struct
{
    embed_word at;  ///< where the option starts, 0 for none
    embed_word len; ///< its length
    embed_bool bad;
} TcpAoFound;

// RFC 5925 sec 2.2: a second option, a length below 4, a length past the header, and an MD5 option beside this one each
// discard the segment. An option that another one hides behind a bad length is not found, and the segment then has
// none.
//
// RFC 5925 sec 2.2: "An endpoint MUST NOT use TCP-AO for the same connection in which TCP MD5 is used."
// RFC 5925 sec 2.2: "When both options appear, TCP MUST silently discard the segment."
// RFC 5925 sec 2.2: "A single TCP segment MUST NOT have more than one TCP-AO in its options sequence."
// RFC 5925 sec 2.2: "When multiple TCP-AOs appear, TCP MUST discard the segment."
// RFC 5925 sec 2.2: "The Length value MUST be greater than or equal to 4."
// RFC 5925 sec 2.2: "When the Length value is less than 4, TCP MUST discard the segment."
// RFC 5925 sec 2.2: "The Length value MUST be consistent with the TCP header length."
static TcpAoFound tcp_ao_scan(const embed_u8 *seg)
{
    TcpAoFound found;
    mmgr_buf_zero(&found, EMBED_SIZEOF(found));
    embed_bool md5 = EMBED_FALSE;
    const embed_word hdr_len = idemip_tcp_hdr_len(seg);
    embed_word at = IDEMIP_TCP_HDR_LEN;
    while (at < hdr_len && seg[at] != IDEMIP_TCP_OPT_END)
    {
        if (seg[at] == IDEMIP_TCP_OPT_NOP)
        {
            at++;
            continue;
        }
        if (at + 1u >= hdr_len || seg[at + 1u] < IDEMIP_TCP_OPT_LEN_MIN || at + seg[at + 1u] > hdr_len)
        {
            // sec 2.2: "When the Length value is invalid, TCP MUST discard the segment."
            found.bad = (embed_bool)(seg[at] == IDEMIP_TCP_OPT_AO);
            break;
        }
        if (seg[at] == IDEMIP_TCP_OPT_AO)
        {
            found.bad = (embed_bool)(found.at != 0u || seg[at + 1u] < IDEMIP_TCP_OPT_AO_OFF_MAC);
            found.at = at;
            found.len = seg[at + 1u];
            if (found.bad)
            {
                return found;
            }
        }
        md5 = (embed_bool)(md5 || seg[at] == IDEMIP_TCP_OPT_MD5);
        at += seg[at + 1u];
    }
    found.bad = (embed_bool)(found.bad || (found.at != 0u && md5));
    return found;
}

// Whether the operands name a segment that is whole.
static embed_bool tcp_ao_seg_ok(embed_u8 *work)
{
    const TcpAoSegArgs *const a = &TCP_AO_IO(work)->seg_args;
    if (TCP_AO_CTX(work)->ready != TCP_AO_READY || a->seg == EMBED_NULL || a->state == EMBED_NULL ||
        a->local_ip == EMBED_NULL || a->remote_ip == EMBED_NULL || tcp_ao_addr_len(a->ip_version) == 0u)
    {
        return EMBED_FALSE;
    }
    if (a->len < IDEMIP_TCP_HDR_LEN || IDEMIP_WORD_PAST(a->len, 0xFFFFu))
    {
        return EMBED_FALSE;
    }
    const embed_word hdr_len = idemip_tcp_hdr_len(a->seg);
    return (embed_bool)(hdr_len >= IDEMIP_TCP_HDR_LEN && hdr_len <= a->len);
}

// --- what a check finds ----------------------------------------------------

// The numbers of a segment that came in. FALSE where the ISN pair is not known: sec 5.2 has such a segment go without
// the option, so no MAC on it can be good.
static embed_bool tcp_ao_numbers(const TcpAoSegArgs *a, TcpAoSeen *seen)
{
    // Explicit cast narrows the read to its width.
    const embed_u32 seq = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = a->seg + IDEMIP_TCP_OFF_SEQ,
                                                .width = MMGR_ENDIAN_32);
    // Explicit cast narrows the read to its width.
    const embed_u32 ack = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = a->seg + IDEMIP_TCP_OFF_ACK,
                                                .width = MMGR_ENDIAN_32);
    const embed_u16 flags = idemip_tcp_flags(a->seg);
    seen->sne = 0u;
    if ((flags & (IDEMIP_TCP_SYN | IDEMIP_TCP_ACK)) == IDEMIP_TCP_SYN)
    {
        // sec 5.2: "TCP-AO SYN segments (SYN set, no ACK set) MUST use a destination ISN of zero".
        seen->s_isn = seq;
        seen->d_isn = 0u;
        return EMBED_TRUE;
    }
    if (a->held && a->irs_known)
    {
        seen->s_isn = a->irs;
        seen->d_isn = a->iss;
        seen->sne = tcp_ao_extend(a->state->rcv_sne, a->state->rcv_seq, seq);
        return EMBED_TRUE;
    }
    if (a->held)
    {
        // SYN-SENT: the SYN,ACK brings the ISN of the peer.
        seen->s_isn = seq;
        seen->d_isn = a->iss;
        return (embed_bool)((flags & IDEMIP_TCP_SYN) != 0u);
    }
    // No TCB. The one segment that can be good is the ACK that ends a handshake with a SYN cookie. It is one past the
    // ISN of each side.
    seen->s_isn = seq - 1u;
    seen->d_isn = ack - 1u;
    seen->sne = tcp_ao_extend(0u, seen->s_isn, seq);
    return (embed_bool)((flags & IDEMIP_TCP_ACK) != 0u);
}

// The state after a valid segment. A SYN on a connection that has the IRS moves nothing, because anyone can send an old
// one again.
//
// RFC 5925 sec 7.1: "MUST be augmented so that the KeyID and RNextKeyID of a recently received segment is available to
// the user out of band"
static void tcp_ao_learn(embed_u8 *work, const TcpAoPair *pair, const TcpAoKey *key, const TcpAoSeen *seen)
{
    const TcpAoSegArgs *const a = &TCP_AO_IO(work)->seg_args;
    TcpPcbAo *const state = a->state;
    const embed_u16 flags = idemip_tcp_flags(a->seg);
    // Explicit cast narrows the read to its width.
    const embed_u32 seq = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = a->seg + IDEMIP_TCP_OFF_SEQ,
                                                .width = MMGR_ENDIAN_32);
    if (a->held && a->irs_known && (flags & IDEMIP_TCP_SYN) != 0u)
    {
        return;
    }
    if (!a->held)
    {
        // sec 6.1: "Upon connection establishment", each of the two points to the key of the connection.
        mmgr_buf_zero(state, EMBED_SIZEOF(*state));
        state->on = EMBED_TRUE;
        state->send_id = key->send_id;
        state->recv_id = key->recv_id;
        state->snd_seq = seen->d_isn;
    }
    if (!a->irs_known)
    {
        state->rcv_sne = 0u;
        state->rcv_seq = seen->s_isn;
    }
    tcp_ao_advance(&state->rcv_sne, &state->rcv_seq, seq);
    state->peer_key_id = a->seg[seen->option + IDEMIP_TCP_OPT_AO_OFF_KEY_ID];
    state->peer_next_id = a->seg[seen->option + IDEMIP_TCP_OPT_AO_OFF_NEXT_ID];
    // sec 7.5 step 2.e: the RNextKeyID names the SendID of the key that the peer wants next. Without such a key, "no
    // action is required".
    if (state->peer_next_id != state->send_id &&
        tcp_ao_find(work, pair, TCP_AO_BY_SEND_ID, state->peer_next_id) != EMBED_NULL)
    {
        state->send_id = state->peer_next_id;
    }
}

// RFC 5925 sec 7.3: "All TCP segments MUST be checked against the set of MKTs for matching TCP connection identifiers."
//
// RFC 5925 sec 7.3: "TCP segments whose TCP-AO does not validate MUST be silently discarded."
// RFC 5925 sec 7.3: "The initial default of this configuration SHOULD be to silently accept such connections."
static IdemIpTcpAoVerdict tcp_ao_judge(embed_u8 *work)
{
    const TcpAoSegArgs *const a = &TCP_AO_IO(work)->seg_args;
    const TcpAoPair pair = {.local_ip = a->local_ip,
                            .remote_ip = a->remote_ip,
                            .local_port = idemip_tcp_dst_port(a->seg),
                            .remote_port = idemip_tcp_src_port(a->seg),
                            .ip_version = a->ip_version};
    const TcpAoFound found = tcp_ao_scan(a->seg);
    if (found.bad)
    {
        return IDEMIP_TCP_AO_DROP_OPTION;
    }
    // A TCB says whether its connection has the option. With no TCB, a key for the pair makes it necessary.
    const embed_bool needed =
        a->held ? a->state->on : (embed_bool)(tcp_ao_find(work, &pair, TCP_AO_BY_PAIR, 0u) != EMBED_NULL);
    if (found.at == 0u)
    {
        return needed ? IDEMIP_TCP_AO_DROP_MISSING : IDEMIP_TCP_AO_ABSENT;
    }
    if (!needed)
    {
        return TCP_AO_CTX(work)->discard ? IDEMIP_TCP_AO_DROP_UNMATCHED : IDEMIP_TCP_AO_UNMATCHED;
    }
    const TcpAoKey *const key =
        tcp_ao_find(work, &pair, TCP_AO_BY_RECV_ID, a->seg[found.at + IDEMIP_TCP_OPT_AO_OFF_KEY_ID]);
    if (key == EMBED_NULL)
    {
        return IDEMIP_TCP_AO_DROP_KEY;
    }
    if (found.len != IDEMIP_TCP_OPT_AO_LEN)
    {
        return IDEMIP_TCP_AO_DROP_LENGTH;
    }
    TcpAoSeen seen = {.seg = a->seg,
                      .len = a->len,
                      .src_ip = a->remote_ip,
                      .dst_ip = a->local_ip,
                      .option = found.at,
                      .ip_version = a->ip_version};
    if (!tcp_ao_numbers(a, &seen))
    {
        return IDEMIP_TCP_AO_DROP_MAC;
    }
    // The compare reads every octet, so its time does not show how many were right.
    const embed_bool good = idemip_bytes_eq(tcp_ao_mac(work, key, &seen), a->seg + found.at + IDEMIP_TCP_OPT_AO_OFF_MAC,
                                            IDEMIP_TCP_OPT_AO_MAC_LEN);
    if (!good)
    {
        return IDEMIP_TCP_AO_DROP_MAC;
    }
    tcp_ao_learn(work, &pair, key, &seen);
    return IDEMIP_TCP_AO_VALID;
}

// The pair of the operands of an open or a select.
static embed_bool tcp_ao_conn(embed_u8 *work, TcpAoPair *pair)
{
    const TcpAoConnArgs *const a = &TCP_AO_IO(work)->conn_args;
    if (TCP_AO_CTX(work)->ready != TCP_AO_READY || a->state == EMBED_NULL || a->local_ip == EMBED_NULL ||
        a->remote_ip == EMBED_NULL || tcp_ao_addr_len(a->ip_version) == 0u)
    {
        return EMBED_FALSE;
    }
    *pair = (TcpAoPair){.local_ip = a->local_ip,
                        .remote_ip = a->remote_ip,
                        .local_port = a->local_port,
                        .remote_port = a->remote_port,
                        .ip_version = a->ip_version};
    return EMBED_TRUE;
}

#endif // IDEMIP_ENABLE_TCP_AO

// --- the entries -----------------------------------------------------------

void idemip_tcp_ao_clear(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_TCP_AO_OFF_CTX, .val = 0,
               .bytes = (embed_word)IDEMIP_TCP_AO_BORROW - IDEMIP_TCP_AO_OFF_CTX);
    TCP_AO_CTX(work)->ready = TCP_AO_READY;
    TCP_AO_IO(work)->status = IDEMIP_OK;
}

// RFC 5925 sec 7.3: "A TCP-AO implementation MUST allow for configuration of the behavior of segments with TCP-AO but
// that do not match an MKT."
void idemip_tcp_ao_policy(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpAoIo *const io = TCP_AO_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_TCP_AO
    TcpAoCtx *const ctx = TCP_AO_CTX(work);
    if (ctx->ready == TCP_AO_READY)
    {
        ctx->discard = io->discard;
        io->status = IDEMIP_OK;
    }
#endif
}

// RFC 5925 sec 3.1: "MKT IDs MUST support any value, 0-255 inclusive."
//
// RFC 5925 sec 3.1: "Components of an MKT MUST NOT change during a connection."
void idemip_tcp_ao_add(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpAoIo *const io = TCP_AO_IO(work);
    io->status = IDEMIP_ERR;
    io->index = IDEMIP_TCP_AO_NONE;
#if IDEMIP_ENABLE_TCP_AO
    TcpAoCtx *const ctx = TCP_AO_CTX(work);
    const TcpAoKeyArgs *const a = &io->key_args;
    const embed_word addr_len = tcp_ao_addr_len(a->ip_version);
    if (ctx->ready != TCP_AO_READY || a->key == EMBED_NULL || a->remote_ip == EMBED_NULL || addr_len == 0u ||
        a->key_len == 0u || a->key_len > IDEMIP_TCP_AO_KEY_MAX || a->alg >= IDEMIP_TCP_AO_ALGS ||
        a->remote_bits > (addr_len << 3))
    {
        return;
    }
    TcpAoKey *spare = EMBED_NULL;
    for (embed_u32 place = 0u; place < IDEMIP_TCP_AO_KEYS; place++)
    {
        TcpAoKey *const key = &ctx->keys[place];
        if (key->ip_version == 0u)
        {
            if (spare == EMBED_NULL)
            {
                spare = key;
                // Explicit cast narrows the place, which the assert above holds below 255.
                io->index = (embed_u8)place;
            }
            continue;
        }
        if ((key->send_id == a->send_id || key->recv_id == a->recv_id) && tcp_ao_overlaps(key, a))
        {
            io->index = IDEMIP_TCP_AO_NONE;
            return;
        }
    }
    if (spare == EMBED_NULL)
    {
        io->status = IDEMIP_BUSY; // a remove gives a place back
        return;
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = spare->key, .at = a->key, .size = (embed_word)a->key_len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = spare->remote_ip, .at = a->remote_ip, .size = addr_len);
    spare->local_any = (embed_bool)(a->local_ip == EMBED_NULL);
    if (a->local_ip != EMBED_NULL)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = spare->local_ip, .at = a->local_ip, .size = addr_len);
    }
    spare->key_len = a->key_len;
    spare->local_port = a->local_port;
    spare->remote_port = a->remote_port;
    spare->remote_bits = a->remote_bits;
    spare->send_id = a->send_id;
    spare->recv_id = a->recv_id;
    // Explicit cast narrows the algorithm, which the test above holds below IDEMIP_TCP_AO_ALGS.
    spare->alg = (embed_u8)a->alg;
    spare->skip_options = a->skip_options;
    spare->ip_version = a->ip_version;
    io->status = IDEMIP_OK;
#endif
}

// RFC 5925 sec 7.1: "A TCP-AO implementation MUST allow the set of MKTs for ongoing TCP connections (i.e., not in the
// CLOSED state) to be modified."
void idemip_tcp_ao_remove(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpAoIo *const io = TCP_AO_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_TCP_AO
    TcpAoCtx *const ctx = TCP_AO_CTX(work);
    if (ctx->ready != TCP_AO_READY || io->index >= IDEMIP_TCP_AO_KEYS || ctx->keys[io->index].ip_version == 0u)
    {
        return;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &ctx->keys[io->index], .val = 0, .bytes = EMBED_SIZEOF(TcpAoKey));
    io->status = IDEMIP_OK;
#endif
}

// RFC 5925 sec 7.1: "TCP STATUS SHOULD be augmented to allow the MKTs of a current or pending connection to be read
// (for confirmation)."
void idemip_tcp_ao_info(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpAoIo *const io = TCP_AO_IO(work);
    io->status = IDEMIP_ERR;
    mmgr_buf_zero(&io->info, EMBED_SIZEOF(io->info));
#if IDEMIP_ENABLE_TCP_AO
    const TcpAoCtx *const ctx = TCP_AO_CTX(work);
    if (ctx->ready != TCP_AO_READY || io->index >= IDEMIP_TCP_AO_KEYS)
    {
        return;
    }
    const TcpAoKey *const key = &ctx->keys[io->index];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = io->info.counts, .at = ctx->counts, .size = EMBED_SIZEOF(ctx->counts));
    io->info.send_id = key->send_id;
    io->info.recv_id = key->recv_id;
    io->info.alg = (IdemIpTcpAoAlg)key->alg;
    io->info.in_use = (embed_bool)(key->ip_version != 0u);
    io->status = IDEMIP_OK;
#endif
}

// RFC 5925 sec 7.1: "MUST be augmented so that an MKT can be configured."
void idemip_tcp_ao_open(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpAoIo *const io = TCP_AO_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_TCP_AO
    TcpAoPair pair;
    if (!tcp_ao_conn(work, &pair))
    {
        return;
    }
    TcpPcbAo *const state = io->conn_args.state;
    mmgr_buf_zero(state, EMBED_SIZEOF(*state));
    const TcpAoKey *const key = tcp_ao_find(work, &pair, TCP_AO_BY_PAIR, 0u);
    if (key != EMBED_NULL)
    {
        state->on = EMBED_TRUE;
        state->send_id = key->send_id;
        state->recv_id = key->recv_id;
    }
    io->status = IDEMIP_OK;
#endif
}

// RFC 5925 sec 4: "Every TCP connection in a non-IDLE state MUST have at most one current_key specified."
//
// RFC 5925 sec 4: "Each TCP connection in a non-IDLE state MUST have at most one rnext_key specified."
// RFC 5925 sec 7.1: "MUST be augmented so that the preferred outgoing MKT (current_key) and/or the preferred incoming
// MKT (rnext_key) of a connection can be indicated."
void idemip_tcp_ao_select(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpAoIo *const io = TCP_AO_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_TCP_AO
    const TcpAoConnArgs *const a = &io->conn_args;
    TcpAoPair pair;
    if (!tcp_ao_conn(work, &pair) || !a->state->on ||
        tcp_ao_find(work, &pair, TCP_AO_BY_SEND_ID, a->send_id) == EMBED_NULL ||
        tcp_ao_find(work, &pair, TCP_AO_BY_RECV_ID, a->recv_id) == EMBED_NULL)
    {
        return;
    }
    a->state->send_id = a->send_id;
    a->state->recv_id = a->recv_id;
    io->status = IDEMIP_OK;
#endif
}

// RFC 5925 sec 1.2: "TCP-AO SHOULD be implemented where the protection afforded by TCP authentication is needed,"
//
// RFC 5925 sec 7.4: "TCP-AO MUST be the last TCP option processed on outgoing segments,"
void idemip_tcp_ao_sign(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpAoIo *const io = TCP_AO_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_TCP_AO
    const TcpAoSegArgs *const a = &io->seg_args;
    if (!tcp_ao_seg_ok(work))
    {
        return;
    }
    TcpPcbAo *const state = a->state;
    if (!state->on)
    {
        io->status = IDEMIP_OK;
        return;
    }
    const TcpAoPair pair = {.local_ip = a->local_ip,
                            .remote_ip = a->remote_ip,
                            .local_port = idemip_tcp_src_port(a->seg),
                            .remote_port = idemip_tcp_dst_port(a->seg),
                            .ip_version = a->ip_version};
    const TcpAoKey *const key = tcp_ao_find(work, &pair, TCP_AO_BY_SEND_ID, state->send_id);
    const TcpAoFound found = tcp_ao_scan(a->seg);
    if (key == EMBED_NULL || found.bad || found.len != IDEMIP_TCP_OPT_AO_LEN)
    {
        return; // a segment without its MAC must not go
    }
    // Explicit cast narrows the read to its width.
    const embed_u32 seq = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = a->seg + IDEMIP_TCP_OFF_SEQ,
                                                .width = MMGR_ENDIAN_32);
    const embed_u16 flags = idemip_tcp_flags(a->seg);
    if ((flags & IDEMIP_TCP_SYN) != 0u)
    {
        state->snd_sne = 0u;
        state->snd_seq = seq;
    }
    const TcpAoSeen seen = {.seg = a->seg,
                            .len = a->len,
                            .src_ip = a->local_ip,
                            .dst_ip = a->remote_ip,
                            .option = found.at,
                            .sne = tcp_ao_extend(state->snd_sne, state->snd_seq, seq),
                            .s_isn = ((flags & IDEMIP_TCP_SYN) != 0u) ? seq : a->iss,
                            .d_isn = ((flags & (IDEMIP_TCP_SYN | IDEMIP_TCP_ACK)) == IDEMIP_TCP_SYN) ? 0u : a->irs,
                            .ip_version = a->ip_version};
    tcp_ao_advance(&state->snd_sne, &state->snd_seq, seq);
    a->seg[found.at + IDEMIP_TCP_OPT_AO_OFF_KEY_ID] = state->send_id;
    a->seg[found.at + IDEMIP_TCP_OPT_AO_OFF_NEXT_ID] = state->recv_id;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = a->seg + found.at + IDEMIP_TCP_OPT_AO_OFF_MAC,
               .at = tcp_ao_mac(work, key, &seen), .size = (embed_word)IDEMIP_TCP_OPT_AO_MAC_LEN);

    // sec 7.3: "For outgoing segments, this occurs before computation of the TCP checksum."
    embed_u32 sum = 0u;
    // Explicit cast narrows the length, which tcp_ao_seg_ok holds to sixteen bits.
    (void)idemip_pseudo_accum(&sum, a->ip_version, (embed_u8)IDEMIP_TCP_PROTO, a->local_ip, a->remote_ip,
                              (embed_u32)a->len);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = a->seg + IDEMIP_TCP_OFF_CKSUM, .val = 0u,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = a->seg + IDEMIP_TCP_OFF_CKSUM,
               .val = idemip_cksum_final(idemip_cksum_accum(sum, a->seg, a->len)), .width = MMGR_ENDIAN_16);
    io->status = IDEMIP_OK;
#endif
}

// RFC 5925 sec 1.2: "TCP-AO SHOULD be implemented where the protection afforded by TCP authentication is needed,"
//
// RFC 5925 sec 7.3: "Silent discard events SHOULD be signaled to the user as a warning,"
// RFC 5925 sec 7.3: "Both warnings, if available, MUST be accessible via the STATUS interface."
void idemip_tcp_ao_check(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpAoIo *const io = TCP_AO_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_TCP_AO
    io->verdict = IDEMIP_TCP_AO_DROP_OPTION;
    if (!tcp_ao_seg_ok(work))
    {
        return;
    }
    io->verdict = tcp_ao_judge(work);
    TCP_AO_CTX(work)->counts[io->verdict]++;
    io->status = (io->verdict <= IDEMIP_TCP_AO_UNMATCHED) ? IDEMIP_OK : IDEMIP_ERR;
#else
    io->verdict = IDEMIP_TCP_AO_ABSENT;
    io->status = (TCP_AO_CTX(work)->ready == TCP_AO_READY) ? IDEMIP_OK : IDEMIP_ERR;
#endif
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_TCP
