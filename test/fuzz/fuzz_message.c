// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file fuzz_message.c
 * @brief The parsers that take a whole message, driven by libFuzzer.
 *
 * fuzz_dispatch.c has the walk over a frame. This file has the units that a frame does not reach there: the clients of
 * DHCPv4, DHCPv6 and DNS, and each call of the cryptography that takes a key, a signature or a ciphertext of a peer.
 *
 * The first octet of an input selects the parser, and the second one selects its options. Records follow. A record is a
 * length of two octets, high octet first, and that many octets. A length past the end of the input is the rest of it.
 *
 * Each record goes to the end of an array of its own, with no octet behind it. So the address sanitizer stops at the
 * first octet that a parser reads past its message.
 *
 * For DHCP and DNS, the first octet of a record moves the clock and the rest is a message. For the cryptography, the
 * records are the key, the signature, the text and one more value.
 */

#include "src/idemip.h"

#include "endian/endian.h"
#include "src/crypto/asymmetric/ecdh_p256.h"
#include "src/crypto/asymmetric/ecdsa_p256.h"
#include "src/crypto/asymmetric/ed25519.h"
#include "src/crypto/asymmetric/rsa.h"
#include "src/crypto/pqc/lms.h"
#include "src/crypto/pqc/ml_dsa.h"
#include "src/crypto/pqc/ml_kem.h"
#include "src/crypto/pqc/slh_dsa.h"
#include "src/crypto/pqc/sntrup761.h"
#include "src/idemip_config.h"

#include "fuzz/trace_out.h"
#include "support/borrows.h"
#include "support/idemip_os.h"

#ifdef IDEMIP_FUZZ_STANDALONE
#include "fuzz/replay_main.h"
#endif

#define FUZZ_CANARY 0xA5u
#define FUZZ_TAIL 64u         // the canary octets behind a borrow
#define FUZZ_PIECE_MAX 50000u // more than the longest signature
#define FUZZ_OUT_MAX 1500u
#define FUZZ_XID 0x12345678u // the seeds have it too
#define FUZZ_PORT 40000u

// The address sanitizer guards the end of an object, and a row of a larger array has no guard. So each one is an
// object.
static embed_u8 fuzz_first[FUZZ_PIECE_MAX];
static embed_u8 fuzz_second[FUZZ_PIECE_MAX];
static embed_u8 fuzz_third[FUZZ_PIECE_MAX];
static embed_u8 fuzz_fourth[FUZZ_PIECE_MAX];
static embed_u8 *const fuzz_room[] = {fuzz_first, fuzz_second, fuzz_third, fuzz_fourth};

#define FUZZ_CHECK(cond, why)                                                                                          \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            (void)IDEMIP_OS_SAY(IDEMIP_OS_ERR, "idemIP fuzz invariant: " why "\n");                                    \
            idemip_os_crash();                                                                                         \
        }                                                                                                              \
    } while (0)

// The octets of an input that are left.
typedef struct
{
    const embed_u8 *data;
    embed_word left;
} FuzzInput;

typedef struct
{
    embed_u8 *octets;
    embed_word len;
} FuzzPiece;

// Copy the next record to the end of its array. An input with no more records gives an empty piece.
static FuzzPiece fuzz_piece(FuzzInput *in, embed_u32 slot)
{
    embed_word want = in->left;
    if (in->left >= 2u)
    {
        // Explicit cast narrows the read to its width.
        want = (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = in->data, .width = MMGR_ENDIAN_16);
        in->data += 2u;
        in->left = (embed_word)(in->left - 2u);
        want = (want > in->left) ? in->left : want;
    }
    const embed_word len = (want > FUZZ_PIECE_MAX) ? (embed_word)FUZZ_PIECE_MAX : want;
    embed_u8 *const at = fuzz_room[slot] + (FUZZ_PIECE_MAX - len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = at, .at = in->data, .size = len);
    in->data += want;
    in->left -= want;
    return (FuzzPiece){.octets = at, .len = len};
}

#if IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6
static embed_u8 fuzz_out[FUZZ_OUT_MAX + FUZZ_TAIL];

// Read each octet of a result. A pointer to the wrong place stops the address sanitizer here.
static void fuzz_touch(const void *at, embed_word len)
{
    static volatile embed_u32 sum;
    const embed_u8 *const octets = (const embed_u8 *)at;
    embed_u32 all = 0u;
    for (embed_word index = 0u; index < len; index++)
    {
        all += octets[index];
    }
    sum = all;
    (void)sum;
    FUZZ_TRACE("result", octets, len);
}

static void fuzz_borrow(embed_u8 **slot, embed_word bytes, const CellOwner *owner)
{
    idemip_test_borrow(slot, bytes + FUZZ_TAIL, owner);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = *slot, .val = 0u, .bytes = bytes);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = *slot + bytes, .val = FUZZ_CANARY, .bytes = FUZZ_TAIL);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = fuzz_out + FUZZ_OUT_MAX, .val = FUZZ_CANARY, .bytes = FUZZ_TAIL);
}

static void fuzz_tail(const embed_u8 *mem, embed_word bytes)
{
    for (embed_word at = 0u; at < FUZZ_TAIL; at++)
    {
        FUZZ_CHECK(mem[bytes + at] == FUZZ_CANARY, "a unit wrote past its borrow");
        FUZZ_CHECK(fuzz_out[FUZZ_OUT_MAX + at] == FUZZ_CANARY, "a unit wrote past the buffer of a message");
    }
}

// The next record of a client: the clock moves by a power of two, so an input can pass each deadline.
static embed_bool fuzz_record(FuzzInput *in, embed_u32 *now_ms, FuzzPiece *out)
{
    if (in->left == 0u)
    {
        return EMBED_FALSE;
    }
    *out = fuzz_piece(in, 0u);
    if (out->len != 0u)
    {
        *now_ms += 1u << (out->octets[0] & 31u);
        out->octets++;
        out->len--;
    }
    return EMBED_TRUE;
}
#endif

#if IDEMIP_ENABLE_IPV4
static embed_u8 *dhcp4_mem;

static void fuzz_dhcp4_send(embed_u32 now_ms)
{
    Dhcp4Io *const io = IDEMIP_DHCP4_IO(dhcp4_mem);
    io->tick_args = (Dhcp4TickArgs){.now_ms = now_ms, .rand = now_ms * 0x9E3779B9u};
    Dhcp4.tick(dhcp4_mem);
    io->build_args = (Dhcp4BuildArgs){.out = fuzz_out, .cap = FUZZ_OUT_MAX};
    Dhcp4.build(dhcp4_mem);
    FUZZ_CHECK(io->status != IDEMIP_OK || io->len <= FUZZ_OUT_MAX, "a DHCPv4 message is longer than its buffer");
    if (io->status == IDEMIP_OK)
    {
        FUZZ_TRACE("message", fuzz_out, io->len);
    }
    Dhcp4.wait(dhcp4_mem);
}

static void fuzz_dhcp4(FuzzInput *in, embed_u32 how)
{
    static const embed_u8 mac[6] = {0x02u, 0x00u, 0x5Eu, 0x10u, 0x00u, 0x01u};
    static const embed_u8 duid[10] = {0u, 3u, 0u, 1u, 0x02u, 0x00u, 0x5Eu, 0x10u, 0x00u, 0x01u};
    const IdemIpDhcp4Cfg cfg = {.chaddr = mac,
                                .duid = duid,
                                .lease_s = 7200u,
                                .iaid = 1u,
                                .duid_len = EMBED_SIZEOF(duid),
                                .htype = 1u,
                                .hlen = 6u,
                                .v6only = (embed_bool)((how >> 1) & 1u),
                                .sixrd = (embed_bool)(IDEMIP_RUNS_SIXRD && ((how >> 5) & 1u) != 0u),
                                .rapid_commit = (embed_bool)((how >> 2) & 1u),
                                .forcerenew = (embed_bool)((how >> 3) & 1u)};
    fuzz_borrow(&dhcp4_mem, IDEMIP_DHCP4_BORROW, idemip_owner_dhcp4);
    Dhcp4Io *const io = IDEMIP_DHCP4_IO(dhcp4_mem);
    Dhcp4.clear(dhcp4_mem);
    io->bind_args.cfg = &cfg;
    Dhcp4.bind(dhcp4_mem);
    if (io->status != IDEMIP_OK)
    {
        return; // this build does not have the option
    }
    embed_u32 now_ms = 1000u;
    io->start_args = (Dhcp4StartArgs){.xid = FUZZ_XID, .now_ms = now_ms, .rand = 1u};
    Dhcp4.start(dhcp4_mem);
    now_ms += 12000u; // more than the longest delay of the first message
    fuzz_dhcp4_send(now_ms);
    FuzzPiece message;
    while (fuzz_record(in, &now_ms, &message))
    {
        // A message for another transaction ends at once, so an option gives each one the right xid.
        if ((how & 1u) != 0u && message.len >= 8u)
        {
            EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = message.octets + 4u, .val = io->xid,
                       .width = MMGR_ENDIAN_32);
        }
        io->input_args = (Dhcp4InputArgs){.msg = message.octets,
                                          .len = message.len,
                                          .src = 0xC00002FEu,
                                          .rand = now_ms,
                                          .unicast = (embed_bool)((how >> 4) & 1u)};
        Dhcp4.input(dhcp4_mem);
        FUZZ_VALUE("status", io->status);
        FUZZ_VALUE("dns", io->dns_count);
        FUZZ_VALUE("ntp", io->ntp_count);
        FUZZ_VALUE("routes", io->route_count);
        FUZZ_CHECK(io->dns_count <= IDEMIP_DHCP4_DNS_MAX, "DHCPv4 has more DNS servers than its table");
        FUZZ_CHECK(io->ntp_count <= IDEMIP_DHCP4_NTP_MAX, "DHCPv4 has more NTP servers than its table");
        FUZZ_CHECK(io->route_count <= IDEMIP_DHCP4_ROUTE_MAX, "DHCPv4 has more routes than its table");
        fuzz_dhcp4_send(now_ms);
        fuzz_tail(dhcp4_mem, IDEMIP_DHCP4_BORROW);
    }
}
#endif

#if IDEMIP_ENABLE_IPV6
static embed_u8 *dhcp6_mem;

static void fuzz_dhcp6_send(embed_u32 now_ms)
{
    Dhcp6Io *const io = IDEMIP_DHCP6_IO(dhcp6_mem);
    io->tick_args = (Dhcp6TickArgs){.now_ms = now_ms, .rand = now_ms * 0x9E3779B9u};
    Dhcp6.tick(dhcp6_mem);
    io->build_args = (Dhcp6BuildArgs){.out = fuzz_out, .cap = FUZZ_OUT_MAX};
    Dhcp6.build(dhcp6_mem);
    FUZZ_CHECK(io->status != IDEMIP_OK || io->len <= FUZZ_OUT_MAX, "a DHCPv6 message is longer than its buffer");
    if (io->status == IDEMIP_OK)
    {
        FUZZ_TRACE("message", fuzz_out, io->len);
    }
    Dhcp6.wait(dhcp6_mem);
}

static void fuzz_dhcp6(FuzzInput *in, embed_u32 how)
{
    static const embed_u8 duid[10] = {0u, 3u, 0u, 1u, 0x02u, 0x00u, 0x5Eu, 0x10u, 0x00u, 0x01u};
    static const embed_u8 server[16] = {0xFEu, 0x80u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0x09u};
    const IdemIpDhcp6Cfg cfg = {.duid = duid,
                                .iaid = 1u,
                                .pd_iaid = 2u,
                                .duid_len = EMBED_SIZEOF(duid),
                                .stateless = (embed_bool)((how >> 1) & 1u),
                                .rapid_commit = (embed_bool)((how >> 2) & 1u),
                                .prefix_delegation = (embed_bool)((how >> 3) & 1u),
                                .dslite = (embed_bool)(IDEMIP_RUNS_DSLITE && ((how >> 5) & 1u) != 0u),
                                .reconfigure = (embed_bool)((how >> 4) & 1u)};
    fuzz_borrow(&dhcp6_mem, IDEMIP_DHCP6_BORROW, idemip_owner_dhcp6);
    Dhcp6Io *const io = IDEMIP_DHCP6_IO(dhcp6_mem);
    Dhcp6.clear(dhcp6_mem);
    io->bind_args.cfg = &cfg;
    Dhcp6.bind(dhcp6_mem);
    if (io->status != IDEMIP_OK)
    {
        return; // the options do not go together, or this build does not have one
    }
    embed_u32 now_ms = 1000u;
    io->start_args = (Dhcp6StartArgs){.xid = FUZZ_XID & 0xFFFFFFu, .now_ms = now_ms, .rand = 1u};
    Dhcp6.start(dhcp6_mem);
    now_ms += 2000u; // more than the longest delay of the first message
    fuzz_dhcp6_send(now_ms);
    FuzzPiece message;
    while (fuzz_record(in, &now_ms, &message))
    {
        // A server gives a Reconfigure the transaction-id 0. Each other type gets the right one.
        if ((how & 1u) != 0u && message.len >= 4u && message.octets[0] != 10u)
        {
            EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = message.octets,
                       .val = ((embed_u32)message.octets[0] << 24) | (io->xid & 0xFFFFFFu), .width = MMGR_ENDIAN_32);
        }
        io->input_args = (Dhcp6InputArgs){.msg = message.octets, .len = message.len, .src = server};
        Dhcp6.input(dhcp6_mem);
        FUZZ_VALUE("status", io->status);
        FUZZ_VALUE("configured", io->configured);
        FUZZ_CHECK(io->ntp_count <= IDEMIP_DHCP6_NTP_MAX, "DHCPv6 has more NTP servers than its table");
        if (io->status == IDEMIP_OK && io->configured)
        {
            fuzz_touch(io->dns, (embed_word)io->dns_count * 16u);
            fuzz_touch(io->search, io->search_len);
        }
        fuzz_dhcp6_send(now_ms);
        fuzz_tail(dhcp6_mem, IDEMIP_DHCP6_BORROW);
    }
}
#endif

#if (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6) && IDEMIP_ENABLE_UDP
static embed_u8 *dns_mem;

static void fuzz_dns(FuzzInput *in, embed_u32 how)
{
    static const IdemIpDnsCfg cfg = {.netif = 0u, .retries = 3u};
    static const embed_u8 server[IDEMIP_DNS_ADDR_LEN] = {192u, 0u, 2u, 53u};
    static const char *const names[4] = {"host.example.com", "host.example.com", "9.2.0.192.in-addr.arpa",
                                         "host.example.com"};
    static const embed_u16 types[4] = {IDEMIP_DNS_TYPE_A, IDEMIP_DNS_TYPE_AAAA, IDEMIP_DNS_TYPE_PTR, IDEMIP_DNS_TYPE_A};
    const embed_u32 which = (how >> 1) & 3u;
    fuzz_borrow(&dns_mem, IDEMIP_DNS_BORROW, idemip_owner_dns);
    DnsIo *const io = IDEMIP_DNS_IO(dns_mem);
    Dns.clear(dns_mem);
    io->bind_args.cfg = &cfg;
    Dns.bind(dns_mem);
    io->server_args =
        (DnsServerArgs){.addr = server, .port = IDEMIP_DNS_PORT, .ipv6 = (embed_bool)(IDEMIP_ENABLE_IPV4 == 0)};
    Dns.set_server(dns_mem);
    embed_u32 now_ms = 1000u;
    // Explicit casts narrow the two constants to the 16 bits of their fields.
    const DnsQueryArgs question = {
        .name = names[which], .type = types[which], .xid = (embed_u16)FUZZ_XID, .src_port = (embed_u16)FUZZ_PORT};
    FuzzPiece message;
    do
    {
        io->now_ms = now_ms;
        io->query_args = question;
        Dns.query(dns_mem);
        if (io->status == IDEMIP_OK && io->query < IDEMIP_DNS_QUERIES)
        {
            io->build_args = (DnsBuildArgs){.out = fuzz_out, .cap = FUZZ_OUT_MAX, .query = io->query};
            Dns.build(dns_mem);
            FUZZ_CHECK(io->status != IDEMIP_OK || io->len <= FUZZ_OUT_MAX, "a question is longer than its buffer");
            if (io->status == IDEMIP_OK)
            {
                FUZZ_TRACE("message", fuzz_out, io->len);
            }
        }
        if (!fuzz_record(in, &now_ms, &message))
        {
            break;
        }
        if ((how & 1u) != 0u && message.len >= 2u)
        {
            EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = message.octets, .val = (embed_u16)FUZZ_XID,
                       .width = MMGR_ENDIAN_16);
        }
        io->now_ms = now_ms;
        io->input_args = (DnsInputArgs){.msg = message.octets,
                                        .len = message.len,
                                        .src = server,
                                        .src_port = IDEMIP_DNS_PORT,
                                        .dst_port = (embed_u16)FUZZ_PORT,
                                        .ipv6 = (embed_bool)(IDEMIP_ENABLE_IPV4 == 0),
                                        .tcp = (embed_bool)((how >> 3) & 1u)};
        Dns.input(dns_mem);
        io->lookup_args = (DnsLookupArgs){.name = question.name, .type = question.type};
        Dns.lookup(dns_mem);
        FUZZ_VALUE("status", io->status);
        FUZZ_VALUE("answers", io->count);
        FUZZ_CHECK(io->count <= IDEMIP_DNS_ADDRESSES, "an answer has more addresses than its table");
        if (io->status == IDEMIP_OK && io->addrs != EMBED_NULL)
        {
            fuzz_touch(io->addrs, (embed_word)io->count * IDEMIP_DNS_ADDR_LEN);
        }
        if (io->status == IDEMIP_OK && io->text != EMBED_NULL)
        {
            const embed_word len =
                EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = io->text, .cap = IDEMIP_DNS_NAME_MAX + 1u);
            FUZZ_CHECK(len <= IDEMIP_DNS_NAME_MAX, "the name of an answer has no end");
        }
        Dns.tick(dns_mem);
        Dns.wait(dns_mem);
        fuzz_tail(dns_mem, IDEMIP_DNS_BORROW);
    } while (in->left != 0u);
}
#endif

// --- the cryptography ---------------------------------------------------------

// What a peer gives to a call.
typedef struct
{
    FuzzPiece key;
    FuzzPiece signature;
    FuzzPiece text;
    FuzzPiece more;
    embed_u32 how;
} FuzzPeer;

#define FUZZ_ANSWER_MAX 1200u // more than the longest ciphertext with its secret

typedef embed_bool (*FuzzCall)(embed_u8 *work, const FuzzPeer *peer, embed_u8 *out);

#if IDEMIP_ENABLE_ML_KEM || IDEMIP_ENABLE_SNTRUP761
// The same octets for each call, so two calls with the same input have the same answer.
static embed_bool fuzz_random(embed_u8 *out, embed_word len)
{
    for (embed_word at = 0u; at < len; at++)
    {
        // Explicit cast narrows the product to its low octet.
        out[at] = (embed_u8)((at * 167u) + 13u);
    }
    return EMBED_TRUE;
}
#endif

#if IDEMIP_ENABLE_ED25519
static embed_bool fuzz_ed25519(embed_u8 *work, const FuzzPeer *peer, embed_u8 *out)
{
    // The verdict is in the answer too, so the compare of the two runs reads it.
    out[0] =
        (embed_bool)(peer->key.len == IDEMIP_ED25519_KEY_LEN && peer->signature.len == IDEMIP_ED25519_SIG_LEN &&
                     ed25519.verify(work, peer->key.octets, peer->text.octets, peer->text.len, peer->signature.octets));
    return out[0];
}
#endif

#if IDEMIP_ENABLE_ECDSA_P256
static embed_bool fuzz_ecdsa(embed_u8 *work, const FuzzPeer *peer, embed_u8 *out)
{
    // The verdict is in the answer too, so the compare of the two runs reads it.
    out[0] = (embed_bool)(peer->key.len == IDEMIP_ECDSA_P256_PUBLIC_LEN &&
                          peer->signature.len == IDEMIP_ECDSA_P256_SIG_LEN &&
                          ecdsa_p256.verify(work, peer->key.octets, peer->text.octets, peer->text.len,
                                            peer->signature.octets));
    return out[0];
}
#endif

#if IDEMIP_ENABLE_ECDH_P256
static embed_bool fuzz_ecdh(embed_u8 *work, const FuzzPeer *peer, embed_u8 *out)
{
    static const embed_u8 secret[IDEMIP_ECDH_P256_LEN] = {0x11u, 0x22u, 0x33u, 0x44u, 0x55u};
    return (embed_bool)(peer->key.len == IDEMIP_ECDH_P256_PUBLIC_LEN &&
                        ecdh_p256.shared(work, secret, peer->key.octets, out));
}
#endif

#if IDEMIP_ENABLE_RSA
static embed_bool fuzz_rsa(embed_u8 *work, const FuzzPeer *peer, embed_u8 *out)
{
    static const embed_u8 digests[4] = {32u, 48u, 64u, 20u};
    const RsaKey key = {.modulus = peer->key.octets,
                        .modulus_len = peer->key.len,
                        .exponent = peer->more.octets,
                        .exponent_len = peer->more.len};
    const RsaMessage message = {
        .text = peer->text.octets, .len = peer->text.len, .digest = digests[(peer->how >> 1) & 3u]};
    // The verdict is in the answer too, so the compare of the two runs reads it.
    out[0] = ((peer->how & 1u) != 0u)
                 ? rsa.pss_verify(work, &key, &message, peer->signature.octets, peer->signature.len)
                 : rsa.pkcs1_verify(work, &key, &message, peer->signature.octets, peer->signature.len);
    return out[0];
}
#endif

#if IDEMIP_ENABLE_LMS
static embed_bool fuzz_lms(embed_u8 *work, const FuzzPeer *peer, embed_u8 *out)
{
    // The verdict is in the answer too, so the compare of the two runs reads it.
    out[0] = ((peer->how & 1u) != 0u) ? lms.verify_hss(work, peer->key.octets, peer->key.len, peer->text.octets,
                                                       peer->text.len, peer->signature.octets, peer->signature.len)
                                      : lms.verify(work, peer->key.octets, peer->key.len, peer->text.octets,
                                                   peer->text.len, peer->signature.octets, peer->signature.len);
    return out[0];
}
#endif

#if IDEMIP_ENABLE_ML_DSA
static embed_bool fuzz_ml_dsa(embed_u8 *work, const FuzzPeer *peer, embed_u8 *out)
{
    const MlDsaMessage message = {.octets = peer->text.octets,
                                  .len = peer->text.len,
                                  .context = peer->more.octets,
                                  .context_len = peer->more.len,
                                  .form = (peer->how >> 2) & 1u,
                                  .hash = peer->how >> 4};
    // The verdict is in the answer too, so the compare of the two runs reads it.
    out[0] = ml_dsa.verify(work, peer->how & 3u, peer->key.octets, peer->key.len, &message, peer->signature.octets,
                           peer->signature.len);
    return out[0];
}
#endif

#if IDEMIP_ENABLE_SLH_DSA
static embed_bool fuzz_slh_dsa(embed_u8 *work, const FuzzPeer *peer, embed_u8 *out)
{
    const SlhDsaMessage message = {.octets = peer->text.octets,
                                   .len = peer->text.len,
                                   .context = peer->more.octets,
                                   .context_len = peer->more.len,
                                   .form = (peer->how >> 4) & 1u,
                                   .hash = peer->how >> 5};
    // The verdict is in the answer too, so the compare of the two runs reads it.
    out[0] = slh_dsa.verify(work, peer->how & 15u, peer->key.octets, peer->key.len, &message, peer->signature.octets,
                            peer->signature.len);
    return out[0];
}
#endif

#if IDEMIP_ENABLE_ML_KEM
static embed_bool fuzz_ml_kem(embed_u8 *work, const FuzzPeer *peer, embed_u8 *out)
{
    static embed_u8 key[IDEMIP_ML_KEM_PUBLIC_LEN];
    static embed_u8 secret[IDEMIP_ML_KEM_SECRET_LEN];
    static embed_bool ready;
    if ((peer->how & 1u) == 0u)
    {
        return ml_kem.encaps(work, fuzz_random, peer->key.octets, peer->key.len, out, out + IDEMIP_ML_KEM_CIPHER_LEN);
    }
    if (!ready)
    {
        ready = ml_kem.generate(work, fuzz_random, key, secret);
        FUZZ_CHECK(ready, "ML-KEM makes no key");
    }
    return ml_kem.decaps(work, secret, EMBED_SIZEOF(secret), peer->signature.octets, peer->signature.len, out);
}
#endif

#if IDEMIP_ENABLE_SNTRUP761
static embed_bool fuzz_sntrup(embed_u8 *work, const FuzzPeer *peer, embed_u8 *out)
{
    static embed_u8 key[IDEMIP_SNTRUP761_PUBLIC_LEN];
    static embed_u8 secret[IDEMIP_SNTRUP761_SECRET_LEN];
    static embed_bool ready;
    if ((peer->how & 1u) == 0u)
    {
        return sntrup761.encaps(work, fuzz_random, peer->key.octets, peer->key.len, out,
                                out + IDEMIP_SNTRUP761_CIPHER_LEN);
    }
    if (!ready)
    {
        ready = sntrup761.generate(work, fuzz_random, key, secret);
        FUZZ_CHECK(ready, "sntrup761 makes no key");
    }
    return sntrup761.decaps(work, secret, EMBED_SIZEOF(secret), peer->signature.octets, peer->signature.len, out);
}
#endif

// Each call with the octets of its working set. A feature that is off leaves its row empty, so a number keeps its call.
static const struct
{
    FuzzCall call;
    embed_word bytes;
} fuzz_calls[] = {
#if IDEMIP_ENABLE_ED25519
    {fuzz_ed25519, IDEMIP_ED25519_WORK_BYTES},
#else
    {EMBED_NULL, 0u},
#endif
#if IDEMIP_ENABLE_ECDSA_P256
    {fuzz_ecdsa, IDEMIP_ECDSA_P256_WORK_BYTES},
#else
    {EMBED_NULL, 0u},
#endif
#if IDEMIP_ENABLE_ECDH_P256
    {fuzz_ecdh, IDEMIP_ECDH_P256_WORK_BYTES},
#else
    {EMBED_NULL, 0u},
#endif
#if IDEMIP_ENABLE_RSA
    {fuzz_rsa, IDEMIP_RSA_VERIFY_BYTES},
#else
    {EMBED_NULL, 0u},
#endif
#if IDEMIP_ENABLE_LMS
    {fuzz_lms, IDEMIP_LMS_WORK_BYTES},
#else
    {EMBED_NULL, 0u},
#endif
#if IDEMIP_ENABLE_ML_DSA
    {fuzz_ml_dsa, IDEMIP_ML_DSA_VERIFY_WORK_BYTES},
#else
    {EMBED_NULL, 0u},
#endif
#if IDEMIP_ENABLE_SLH_DSA
    {fuzz_slh_dsa, IDEMIP_SLH_DSA_WORK_BYTES},
#else
    {EMBED_NULL, 0u},
#endif
#if IDEMIP_ENABLE_ML_KEM
    {fuzz_ml_kem, IDEMIP_ML_KEM_WORK_BYTES},
#else
    {EMBED_NULL, 0u},
#endif
#if IDEMIP_ENABLE_SNTRUP761
    {fuzz_sntrup, IDEMIP_SNTRUP761_WORK_BYTES},
#else
    {EMBED_NULL, 0u},
#endif
};

#define FUZZ_CALLS (EMBED_SIZEOF(fuzz_calls) / EMBED_SIZEOF(fuzz_calls[0]))
#define FUZZ_CRYPTO_BYTES 32768u

// The octets that a working set has before a call are no part of the answer. So two calls, over two fills, agree.
static void fuzz_crypto(FuzzInput *in, embed_u32 which, embed_u32 how)
{
    static embed_u64 work[(FUZZ_CRYPTO_BYTES + FUZZ_TAIL) / EMBED_SIZEOF(embed_u64)];
    static embed_u8 answers[2][FUZZ_ANSWER_MAX];
    const FuzzCall call = fuzz_calls[which].call;
    const embed_word bytes = fuzz_calls[which].bytes;
    if (call == EMBED_NULL)
    {
        return;
    }
    FUZZ_CHECK(bytes <= FUZZ_CRYPTO_BYTES, "a working set is larger than FUZZ_CRYPTO_BYTES");
    // The order of these four is the order of the records.
    FuzzPeer peer = {.how = how};
    peer.key = fuzz_piece(in, 0u);
    peer.signature = fuzz_piece(in, 1u);
    peer.text = fuzz_piece(in, 2u);
    peer.more = fuzz_piece(in, 3u);
    embed_u8 *const octets = (embed_u8 *)work;
    embed_bool good[2];
    for (embed_u32 turn = 0u; turn < 2u; turn++)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = octets, .val = (turn == 0u) ? 0u : 0xFFu, .bytes = bytes);
        EMBED_CALL(memor.set, MemoriaCfg, .dst = octets + bytes, .val = FUZZ_CANARY, .bytes = FUZZ_TAIL);
        mmgr_buf_zero(answers[turn], FUZZ_ANSWER_MAX);
        good[turn] = call(octets, &peer, answers[turn]);
        for (embed_word at = 0u; at < FUZZ_TAIL; at++)
        {
            FUZZ_CHECK(octets[bytes + at] == FUZZ_CANARY, "a call wrote past its working set");
        }
    }
    FUZZ_CHECK(good[0] == good[1], "the verdict depends on the old octets of the working set");
    FUZZ_VALUE("call", which);
    FUZZ_VALUE("verdict", good[0]);
    FUZZ_TRACE("answer", answers[0], FUZZ_ANSWER_MAX);
    FUZZ_CHECK(EMBED_CALL(memor.cmp, MemoriaCfg, .src = answers[0], .other = answers[1], .bytes = FUZZ_ANSWER_MAX) == 0,
               "the answer depends on the old octets of the working set");
}

// The fuzzer of clang gives the length in the size type of the compiler, which embed_size is.
int LLVMFuzzerTestOneInput(const embed_u8 *data, embed_size octets)
{
    // Explicit cast narrows the length. An input of more octets than the word can count is not a case.
    const embed_word size = (embed_word)octets;
    if (size != octets)
    {
        return 0;
    }
    if (size < 2u)
    {
        return 0;
    }
    FuzzInput in = {.data = data + 2u, .left = (embed_word)(size - 2u)};
    const embed_u32 how = data[1];
    const embed_u32 which = data[0] % (3u + (embed_u32)FUZZ_CALLS);
    if (which >= 3u)
    {
        fuzz_crypto(&in, which - 3u, how);
    }
#if IDEMIP_ENABLE_IPV4
    if (which == 0u)
    {
        fuzz_dhcp4(&in, how);
    }
#endif
#if IDEMIP_ENABLE_IPV6
    if (which == 1u)
    {
        fuzz_dhcp6(&in, how);
    }
#endif
#if (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6) && IDEMIP_ENABLE_UDP
    if (which == 2u)
    {
        fuzz_dns(&in, how);
    }
#endif
    return 0;
}
