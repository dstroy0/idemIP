// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file udp_out.c
 * @brief The datagrams of the UDP bindings, whole or in the UDP fragments of RFC 9868 sec 11.4.
 *
 * A send reads the binding and the path, writes the datagram in the buffer of the caller, and keeps what the packets of
 * it need. One loop then gives the packets to the send path, for the send and for each resume.
 */

#include "src/idemip_config.h"

#include "endian/endian.h"

#include "src/udp/udp_out.h"

#if IDEMIP_RUNS_UDP_OUTPUT

#include "src/checksum.h"
#include "src/common.h"
#include "src/ip/ip4_addr.h"
#include "src/ip/ipv4_defines.h"
#include "src/ip/ipv6_defines.h"
#include "src/ip/pseudo.h"
#include "src/udp/udp.h"
#include "src/udp/udp_defines.h"
#include "src/udp/udp_pcb.h"
#include "src/udp/udplite.h"

EMBED_BEGIN_DECLS

// The mark that clear leaves in the context.
#define UDP_OUT_READY 0x55444F54u

// Where a datagram goes, and what its IP header has.
typedef struct
{
    uint8_t src[IDEMIP_UDP_PCB_ADDR_BYTES];
    uint8_t dst[IDEMIP_UDP_PCB_ADDR_BYTES];
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t ip_version;
    uint8_t netif; ///< the interface of the binding, or IDEMIP_OUTPUT_NETIF_ANY
    uint8_t tos;
    uint8_t ttl;
    embed_bool lite;
    embed_bool no_cksum;
    embed_bool df;
    embed_bool probe;
    embed_bool no_copy;
#if IDEMIP_ENABLE_IP6_SOURCE_PREFERENCE
    IdemIpIp6Prefer prefer;
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    Ip4SecurityLabel label;
#endif
} UdpOutTo;

// The datagram that this unit has.
typedef struct
{
    uint32_t ready;
    embed_bool bound;
    embed_bool waits; ///< a part of the datagram is still here
#if IDEMIP_ENABLE_UDP_OPTIONS
    embed_bool keyed;
    embed_bool divided; ///< it goes in UDP fragments
    uint32_t count;     ///< the datagrams that went in fragments
    uint8_t key[IDEMIP_PERMUTE_KEY_BYTES];
    UdpOptions part; ///< the options of the next fragment, with its FRAG
    uint16_t room;   ///< the octets of data that a fragment takes. The last one takes UDP_OUT_LAST_MORE less
    uint16_t rdos;
#endif
    uint8_t *buf;
    uint16_t total; ///< the octets of the datagram, with its header and its options
    UdpOutTo to;
    UdpOutBindArgs units;
} UdpOutCtx;

IDEMIP_ASSERT_REGION(IDEMIP_UDP_OUT_OFF_CTX, sizeof(UdpOutCtx), IDEMIP_UDP_OUT_OFF_PERMUTE, "udp_out's context");
EMBED_STATIC_ASSERT(IDEMIP_UDP_OUT_OFF_END <= IDEMIP_UDP_OUT_BORROW,
                    "IDEMIP_UDP_OUT_BORROW is short of the map - raise IDEMIP_UDP_OUT_CTX_BYTES");
#if IDEMIP_ENABLE_UDP_OPTIONS
EMBED_STATIC_ASSERT(IDEMIP_PERMUTE_WORK_BYTES <= IDEMIP_UDP_OUT_PERMUTE_BYTES,
                    "IDEMIP_UDP_OUT_PERMUTE_BYTES is short of the work region of permute.h");
#endif

#define UDP_OUT_IO(w) IDEMIP_UDP_OUT_IO(w)
#define UDP_OUT_CTX(w) ((UdpOutCtx *)(void *)((w) + IDEMIP_UDP_OUT_OFF_CTX))

void idemip_udp_out_clear(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = UDP_OUT_CTX(work), .val = 0, .bytes = sizeof(UdpOutCtx));
    UDP_OUT_CTX(work)->ready = UDP_OUT_READY;
    UDP_OUT_IO(work)->status = IDEMIP_OK;
}

void idemip_udp_out_bind(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    UdpOutIo *const io = UDP_OUT_IO(work);
    UdpOutCtx *const ctx = UDP_OUT_CTX(work);
    io->status = IDEMIP_ERR;
    if (ctx->ready != UDP_OUT_READY || io->bind_args.output == NULL || io->bind_args.udp_pcb == NULL)
    {
        return;
    }
    ctx->units = io->bind_args;
    ctx->bound = EMBED_TRUE;
    ctx->waits = EMBED_FALSE;
#if IDEMIP_ENABLE_UDP_OPTIONS
    ctx->keyed = (embed_bool)(io->bind_args.key != NULL);
    if (ctx->keyed)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ctx->key, .src = io->bind_args.key, .bytes = sizeof ctx->key);
    }
#endif
    io->status = IDEMIP_OK;
}

// --- where it goes -------------------------------------------------------------

static size_t udp_out_width(const UdpOutTo *to)
{
    return (to->ip_version == IDEMIP_IP6_VERSION) ? (size_t)IDEMIP_IP6_ADDR_LEN : sizeof(uint32_t);
}

static embed_bool udp_out_is_group(const UdpOutTo *to, const uint8_t *addr)
{
#if IDEMIP_ENABLE_IPV4
    if (to->ip_version == IDEMIP_IP4_VERSION)
    {
        // Explicit cast narrows the read to its width.
        return idemip_ip4_addr_is_mcast(
            (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = addr, .width = MMGR_ENDIAN_32));
    }
#endif
    (void)to;
    return (embed_bool)(addr[0] == 0xFFu);
}

// The binding, the destination and the options of the header. False for a send that no datagram can have.
//
// RFC 8200 sec 8.1: "Any node implementing zero-checksum mode must follow the requirements specified in"
// RFC 6936 sec 4: "IPv6 nodes SHOULD, by default, NOT allow the zero UDP checksum method for transmission."
// RFC 6936 sec 4: "to indicate that a particular UDP datagram is required to be sent with a UDP checksum."
static embed_bool udp_out_address(uint8_t *work, const UdpOutSendArgs *args)
{
    UdpOutCtx *const ctx = UDP_OUT_CTX(work);
    UdpPcbIo *const up = IDEMIP_UDP_PCB_IO(ctx->units.udp_pcb);
    up->pcb_args.index = args->pcb;
    UdpPcb.load(ctx->units.udp_pcb);
    const UdpPcbInfo *const info = &up->info;
    if (up->status != IDEMIP_OK || info->local_port == IDEMIP_UDP_PCB_PORT_ANY ||
        (args->dst == NULL && !info->connected))
    {
        return EMBED_FALSE;
    }
    UdpOutTo *const to = &ctx->to;
    mmgr_buf_zero(to, sizeof *to);
    to->src_port = info->local_port;
    to->dst_port = (args->dst == NULL) ? info->remote_port : args->port;
    to->ip_version = info->ip_version;
    to->tos = info->tos;
    to->lite = info->lite;
    to->no_cksum = args->no_cksum;
    to->df = args->df;
    to->probe = args->probe;
    to->no_copy = args->no_copy;
#if IDEMIP_ENABLE_IP6_SOURCE_PREFERENCE
    to->prefer = args->prefer;
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    to->label = args->label;
#endif
    // RFC 6936 sec 4 item 3 has the application permit a zero Checksum for a port. No UDP-Lite binding has that.
    if (to->dst_port == 0u || (args->no_cksum && !info->zero_cksum_tx) || (info->lite && ctx->units.udplite == NULL))
    {
        return EMBED_FALSE;
    }
    const size_t width = udp_out_width(to);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = to->dst, .src = (args->dst == NULL) ? info->remote_ip : args->dst,
               .bytes = width);
    // RFC 1122 sec 3.2.1.3 has a group in no Source Address, so a binding to one has its source from the path.
    if (!udp_out_is_group(to, info->local_ip))
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = to->src, .src = info->local_ip, .bytes = width);
    }
    const embed_bool group = udp_out_is_group(to, to->dst);
    to->netif = idemip_pin_netif(group ? info->mcast_pin : info->pin);
    to->ttl = group ? info->mcast_ttl : info->ttl;
    return EMBED_TRUE;
}

// The source address of the path, and the octets that one IP datagram of it carries. Zero for no path.
//
// RFC 9868 sec 11.5: "MDS does not indicate a known path MTU and thus MUST NOT be used to limit transmissions."
static uint16_t udp_out_path(uint8_t *work)
{
    UdpOutCtx *const ctx = UDP_OUT_CTX(work);
    UdpOutTo *const to = &ctx->to;
    OutputIo *const out = IDEMIP_OUTPUT_IO(ctx->units.output);
    uint16_t header = IDEMIP_IPV4_HDR_LEN;
    out->now_ms = UDP_OUT_IO(work)->now_ms;
#if IDEMIP_ENABLE_IPV6
    if (to->ip_version == IDEMIP_IP6_VERSION)
    {
        static const uint8_t none[IDEMIP_IP6_ADDR_LEN] = {0u};
        out->path6_args = (OutputPath6Args){.dst = to->dst,
                                            .src = idemip_bytes_eq(to->src, none, sizeof none) ? NULL : to->src,
#if IDEMIP_ENABLE_IP6_SOURCE_PREFERENCE
                                            .prefer = to->prefer,
#endif
                                            .netif = to->netif};
        Output.path6(ctx->units.output);
        header = IDEMIP_IPV6_HDR_LEN;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = to->src, .src = out->src6, .bytes = sizeof out->src6);
    }
#endif
#if IDEMIP_ENABLE_IPV4
    if (to->ip_version == IDEMIP_IP4_VERSION)
    {
        out->path4_args = (OutputPath4Args){
            // Explicit cast narrows the read to its width.
            .dst = (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = to->dst, .width = MMGR_ENDIAN_32),
            .src = (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = to->src, .width = MMGR_ENDIAN_32),
            .tos = to->tos,
#if IDEMIP_ENABLE_IP4_SECURITY
            .label = to->label,
#endif
            .netif = to->netif};
        Output.path4(ctx->units.output);
#if IDEMIP_ENABLE_IP4_SECURITY
        // Explicit cast narrows the sum of the two lengths, which is 28 at most
        header = (uint16_t)(header + out->label_len);
#endif
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = to->src, .val = out->src, .width = MMGR_ENDIAN_32);
    }
#endif
    UDP_OUT_IO(work)->error = out->error;
    // Explicit cast narrows a difference of two 16-bit lengths. Each MTU is longer than the header.
    return (out->status == IDEMIP_OK) ? (uint16_t)(out->mtu - header) : 0u;
}

// --- the datagram ----------------------------------------------------------------

// The header of a UDP datagram of @p len octets, with its checksum over them.
//
// RFC 768: "If the computed checksum is zero, it is transmitted as all ones"
// RFC 8200 sec 8.1: "an IPv6 node must compute a UDP checksum over the packet and the pseudo-header, and, if that
// computation yields a result of zero, it must be changed to hex FFFF for placement in the UDP header."
static void udp_out_head(const UdpOutTo *to, uint8_t *udp, uint16_t len, embed_bool sum)
{
    idemip_udp_build(udp, to->src_port, to->dst_port, len);
    idemip_udp_set_cksum(udp, 0u);
    if (sum)
    {
        uint32_t part = 0u;
        (void)pseudo.accum(&part, to->ip_version, IDEMIP_UDP_PROTO, to->src, to->dst, len);
        const uint16_t total = idemip_cksum_final(idemip_cksum_accum(part, udp, len));
        idemip_udp_set_cksum(udp, (total == 0u) ? (uint16_t)IDEMIP_UDP_CKSUM_ZERO_AS : total);
    }
}

// The header of a UDP-Lite datagram, with the Checksum Coverage of the binding. RFC 3828 sec 3.1 has no coverage past
// the end of the datagram, so a longer one is the whole.
static embed_bool udp_out_lite(uint8_t *work, uint16_t len)
{
    UdpOutCtx *const ctx = UDP_OUT_CTX(work);
    const uint16_t cov = IDEMIP_UDP_PCB_IO(ctx->units.udp_pcb)->info.cksum_len_tx;
    IDEMIP_UDPLITE_IO(ctx->units.udplite)->build_args =
        (UdpLiteBuildArgs){.dgram = ctx->buf,
                           .src = ctx->to.src,
                           .dst = ctx->to.dst,
                           .ip_payload_len = len,
                           .src_port = ctx->to.src_port,
                           .dst_port = ctx->to.dst_port,
                           .cov = (cov > len) ? (uint16_t)IDEMIP_UDPLITE_COV_ALL : cov,
                           .ip_version = ctx->to.ip_version};
    UdpLite.build(ctx->units.udplite);
    return (embed_bool)(IDEMIP_UDPLITE_IO(ctx->units.udplite)->status == IDEMIP_OK);
}

#if IDEMIP_ENABLE_UDP_OPTIONS

// The octets of a fragment that are not data: the UDP header, the OCS, and a FRAG with more fragments behind it.
#define UDP_OUT_PART_BYTES (IDEMIP_UDP_HDR_LEN + 2u + IDEMIP_UDP_OPT_LEN_FRAG)
// The RDOS, which the FRAG of the last fragment has.
#define UDP_OUT_LAST_MORE (IDEMIP_UDP_OPT_LEN_FRAG_LAST - IDEMIP_UDP_OPT_LEN_FRAG)

static const UdpOptions g_udp_out_none = {0};

// The options that a send can ask for. The unit puts the FRAG there itself, and nothing here has the octets of an EXP.
static embed_bool udp_out_can(const UdpOptions *set, uint32_t never)
{
    return (embed_bool)(set == NULL || (set->present & (never | IDEMIP_UDP_HAS_FRAG | IDEMIP_UDP_HAS_EXP)) == 0u);
}

// How the datagram goes in fragments of @p most octets. False where the peer does not take it.
//
// RFC 9868 sec 11.6: "If no MRDS Option has been received, a sender MUST assume that MRDS size is 2,926 bytes for IPv4
// and 2,886 bytes for IPv6 and that MRDS segs is 2, i.e., the minimum values allowed."
// RFC 9868 sec 11.4: "Endpoints supporting UDP Options MUST be capable of fragmenting and reassembling at least two
// fragments, each of a size that will fit within the standard Ethernet MTU of 1,500 bytes."
// RFC 9868 sec 11.4: "The Identification field is a 32-bit value that MUST be unique over the expected fragment
// reassembly timeout."
// RFC 9868 sec 11.4: "The Identification field SHOULD be generated in a manner similar to that of the IPv6 Fragment ID
// [RFC8200]."
// RFC 9868 sec 11.6: "a sender MUST assume that MRDS size is 2,926 bytes for IPv4 and 2,886 bytes for IPv6 and that
// MRDS segs is 2"
static embed_bool udp_out_divide(uint8_t *work, const UdpOutSendArgs *args, uint16_t most)
{
    UdpOutCtx *const ctx = UDP_OUT_CTX(work);
    const size_t least = (ctx->to.ip_version == IDEMIP_IP6_VERSION) ? IDEMIP_UDP_MRDS_IP6 : IDEMIP_UDP_MRDS_IP4;
    const size_t mrds = (args->mrds == 0u) ? least : args->mrds;
    const size_t segs = (args->mrds_segs == 0u) ? IDEMIP_UDP_MRDS_SEGS : args->mrds_segs;
    const UdpOptions *const part = (args->fragment_options == NULL) ? &g_udp_out_none : args->fragment_options;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &ctx->part, .src = part, .bytes = sizeof ctx->part);
    const size_t size = (most < IDEMIP_UDP_OUT_FRAME_BYTES) ? most : IDEMIP_UDP_OUT_FRAME_BYTES;
    const size_t other = UDP_OUT_PART_BYTES + udp_options.size(&ctx->part);
    // The last fragment has one octet of data at least.
    if (ctx->total > mrds || size <= other + UDP_OUT_LAST_MORE)
    {
        return EMBED_FALSE;
    }
    const size_t room = size - other;
    const size_t data = (size_t)ctx->total - IDEMIP_UDP_HDR_LEN;
    // Each fragment ahead of the last one takes room octets, and the last one UDP_OUT_LAST_MORE less.
    if (data + UDP_OUT_LAST_MORE > segs * room)
    {
        return EMBED_FALSE;
    }
    // RFC 9868 sec 11.4: "The Identification field is a 32-bit value that MUST be unique over the expected fragment
    // reassembly timeout." It "SHOULD be generated in a manner similar to that of the IPv6 Fragment ID", so it is a
    // count under a keyed permutation, as in ip6_ident.h.
    const IdemIpPermuteArgs ident = {
        .work = work + IDEMIP_UDP_OUT_OFF_PERMUTE, .key = ctx->key, .value = ctx->count, .width = 32u};
    ctx->part.frag_id = permute.forward(&ident);
    ctx->count++;
    ctx->part.present |= IDEMIP_UDP_HAS_FRAG;
    // Explicit cast narrows a part of a 16-bit length
    ctx->room = (uint16_t)room;
    return EMBED_TRUE;
}

// The datagram with its options, whole or as the one that the fragments divide. False where it cannot go.
//
// RFC 9868 sec 11.4: "UDP Options for the original packet MUST be fully prepared before the rest of the fragmentation
// steps that follow here."
// RFC 9868 sec 11.4: "The UDP checksum of the original packet SHOULD be set to zero because it is never transmitted."
// RFC 9868 sec 11.4: "the OCS value of the original packet SHOULD be zero if each fragment will have a non-zero OCS
// value, as will be the case if each fragment's UDP checksum is non-zero."
// RFC 9868 sec 11.4: "the FRAG Option SHOULD be avoided unless the original datagram requires fragmentation"
static embed_bool udp_out_build(uint8_t *work, const UdpOutSendArgs *args, uint16_t most)
{
    UdpOutCtx *const ctx = UDP_OUT_CTX(work);
    UdpOutIo *const io = UDP_OUT_IO(work);
    const uint16_t part = (args->max_fragment != 0u && args->max_fragment < most) ? args->max_fragment : most;
    UdpOptionsBuildArgs build = {.udp = ctx->buf,
                                 .cap = args->cap,
                                 .set = (args->options == NULL) ? &g_udp_out_none : args->options,
                                 .min_len = args->min_len,
                                 .no_ocs = EMBED_TRUE};
    // Explicit cast narrows a length that send holds at 16 bits
    const uint16_t len = (uint16_t)(IDEMIP_UDP_HDR_LEN + args->len);
    ctx->rdos = len;
    // RFC 9868 sec 11.4: "UDP Options for the original packet MUST be fully prepared before the rest of the
    // fragmentation steps that follow here." "The UDP checksum of the original packet SHOULD be set to zero because it
    // is never transmitted." Its OCS is zero for the same reason.
    udp_out_head(&ctx->to, ctx->buf, len, EMBED_FALSE);
    // Explicit cast narrows a length that build holds at 16 bits
    ctx->total = (uint16_t)udp_options.build(&build);
    if (ctx->total == 0u)
    {
        return EMBED_FALSE;
    }
    // RFC 9868 sec 11.4: "the FRAG Option SHOULD be avoided unless the original datagram requires fragmentation"
    if (args->fragment && !args->probe && ctx->total > part)
    {
        if (!ctx->keyed)
        {
            return EMBED_FALSE;
        }
        ctx->divided = EMBED_TRUE;
        io->error = IDEMIP_OUTPUT_ERR_TOO_BIG;
        return udp_out_divide(work, args, part);
    }
    udp_out_head(&ctx->to, ctx->buf, len, (embed_bool)!ctx->to.no_cksum);
    build.no_ocs = EMBED_FALSE;
    (void)udp_options.build(&build);
    return EMBED_TRUE;
}

// The next fragment, in the borrow. Its octets are the result.
//
// RFC 9868 sec 11.4: "UDP fragments MUST NOT overlap."
static uint16_t udp_out_fragment(uint8_t *work)
{
    UdpOutCtx *const ctx = UDP_OUT_CTX(work);
    uint8_t *const frame = work + IDEMIP_UDP_OUT_OFF_FRAME;
    const size_t rest = (size_t)ctx->total - IDEMIP_UDP_HDR_LEN - ctx->part.frag_offset;
    ctx->part.frag_last = (embed_bool)(rest + UDP_OUT_LAST_MORE <= ctx->room);
    ctx->part.rdos = ctx->rdos;
    // Explicit casts narrow a part of a 16-bit length. One octet at least stays for the last fragment.
    ctx->part.frag_len = (uint16_t)rest;
    if (!ctx->part.frag_last)
    {
        ctx->part.frag_len = (rest > ctx->room) ? ctx->room : (uint16_t)(rest - 1u);
    }
    udp_out_head(&ctx->to, frame, IDEMIP_UDP_HDR_LEN, (embed_bool)!ctx->to.no_cksum);
    const UdpOptionsBuildArgs build = {.udp = frame,
                                       .cap = IDEMIP_UDP_OUT_FRAME_ROOM,
                                       .set = &ctx->part,
                                       .frag_data = ctx->buf + IDEMIP_UDP_HDR_LEN + ctx->part.frag_offset,
                                       .frag_len = ctx->part.frag_len};
    // Explicit cast narrows a length that build holds at 16 bits
    return (uint16_t)udp_options.build(&build);
}

#endif // IDEMIP_ENABLE_UDP_OPTIONS

// --- the packets --------------------------------------------------------------------

// One IP datagram to the send path, which copies it.
//
// RFC 4821 sec 9: "All implementations MUST include a mechanism where applications using connectionless protocols can
// send their own probes."
static IdemIpStatus udp_out_give(uint8_t *work, const uint8_t *payload, uint16_t len)
{
    const UdpOutCtx *const ctx = UDP_OUT_CTX(work);
    const UdpOutTo *const to = &ctx->to;
    OutputIo *const out = IDEMIP_OUTPUT_IO(ctx->units.output);
    const uint8_t proto = to->lite ? IDEMIP_UDPLITE_PROTO : IDEMIP_UDP_PROTO;
    out->now_ms = UDP_OUT_IO(work)->now_ms;
#if IDEMIP_ENABLE_IPV6
    if (to->ip_version == IDEMIP_IP6_VERSION)
    {
        out->send6_args = (OutputSend6Args){.payload = payload,
                                            .dst = to->dst,
                                            .src = to->src,
                                            .payload_len = len,
                                            .proto = proto,
                                            .netif = to->netif,
                                            .traffic_class = to->tos,
                                            .hop_limit = to->ttl,
                                            .df = to->df,
                                            .probe = to->probe,
                                            .no_copy = to->no_copy};
        Output.send6(ctx->units.output);
    }
#endif
#if IDEMIP_ENABLE_IPV4
    if (to->ip_version == IDEMIP_IP4_VERSION)
    {
        // Explicit cast narrows the read to its width.
        out->send4_args = (OutputSend4Args){
            .payload = payload,
            .dst = (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = to->dst, .width = MMGR_ENDIAN_32),
            .src = (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = to->src, .width = MMGR_ENDIAN_32),
            .payload_len = len,
            .proto = proto,
            .tos = to->tos,
            .ttl = to->ttl,
            .netif = to->netif,
            .df = to->df,
            .probe = to->probe,
#if IDEMIP_ENABLE_IP4_SECURITY
            .label = to->label,
#endif
            .no_copy = to->no_copy};
        Output.send4(ctx->units.output);
    }
#endif
    UDP_OUT_IO(work)->error = out->error;
    return out->status;
}

// The packets of the datagram, until there is none left or the send path has no room.
static void udp_out_run(uint8_t *work)
{
    UdpOutIo *const io = UDP_OUT_IO(work);
    UdpOutCtx *const ctx = UDP_OUT_CTX(work);
    embed_bool last = EMBED_FALSE;
    while (!last)
    {
        const uint8_t *payload = ctx->buf;
        uint16_t len = ctx->total;
        last = EMBED_TRUE;
#if IDEMIP_ENABLE_UDP_OPTIONS
        if (ctx->divided)
        {
            payload = work + IDEMIP_UDP_OUT_OFF_FRAME;
            len = udp_out_fragment(work);
            last = ctx->part.frag_last;
        }
#endif
        io->status = udp_out_give(work, payload, len);
        if (io->status != IDEMIP_OK)
        {
            ctx->waits = (embed_bool)(io->status == IDEMIP_BUSY);
            return;
        }
        io->packets++;
#if IDEMIP_ENABLE_UDP_OPTIONS
        // Explicit cast narrows an offset in a 16-bit length
        ctx->part.frag_offset = (uint16_t)(ctx->part.frag_offset + ctx->part.frag_len);
#endif
    }
    ctx->waits = EMBED_FALSE;
}

void idemip_udp_out_send(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    UdpOutIo *const io = UDP_OUT_IO(work);
    UdpOutCtx *const ctx = UDP_OUT_CTX(work);
    const UdpOutSendArgs *const args = &io->send_args;
    const uint32_t len = (uint32_t)IDEMIP_UDP_HDR_LEN + args->len;
    io->status = IDEMIP_ERR;
    io->error = IDEMIP_OUTPUT_ERR_ARGS;
    io->packets = 0u;
    if (ctx->ready != UDP_OUT_READY || !ctx->bound)
    {
        return;
    }
    ctx->waits = EMBED_FALSE;
    if (args->buf == NULL || len > args->cap || len > UINT16_MAX || !udp_out_address(work, args))
    {
        return;
    }
#if IDEMIP_ENABLE_UDP_OPTIONS
    ctx->divided = EMBED_FALSE;
    if (!udp_out_can(args->options, 0u) || !udp_out_can(args->fragment_options, IDEMIP_UDP_HAS_APC) ||
        (ctx->to.lite && (args->options != NULL || args->fragment || args->min_len != 0u)))
    {
        return;
    }
#endif
    ctx->buf = args->buf;
    // Explicit cast narrows a length that the test above holds at 16 bits
    ctx->total = (uint16_t)len;
    const uint16_t most = udp_out_path(work);
    if (most == 0u)
    {
        return;
    }
    io->error = IDEMIP_OUTPUT_ERR_ARGS;
    if (ctx->to.lite)
    {
        if (!udp_out_lite(work, ctx->total))
        {
            return;
        }
    }
    else
    {
#if IDEMIP_ENABLE_UDP_OPTIONS
        if (!udp_out_build(work, args, most))
        {
            return;
        }
#else
        udp_out_head(&ctx->to, ctx->buf, ctx->total, (embed_bool)!ctx->to.no_cksum);
#endif
    }
    udp_out_run(work);
}

void idemip_udp_out_resume(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    UdpOutIo *const io = UDP_OUT_IO(work);
    const UdpOutCtx *const ctx = UDP_OUT_CTX(work);
    if (ctx->ready != UDP_OUT_READY || !ctx->waits)
    {
        io->status = IDEMIP_ERR;
        io->error = IDEMIP_OUTPUT_ERR_ARGS;
        return;
    }
    udp_out_run(work);
}

EMBED_END_DECLS

#endif // IDEMIP_RUNS_UDP_OUTPUT
