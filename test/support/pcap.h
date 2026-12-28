// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Write the frames a case saw as a libpcap capture, so a failing exchange opens in Wireshark.
//
// The framing is ProtoCore's, src/shared/pcap/pcap.h and pcap.c: the classic 24-octet global
// header and 16-octet per-record header, every field little-endian, magic 0xa1b2c3d4 for
// microsecond timestamps. That renderer declares DLT_RAW and synthesizes an IP and a UDP header
// around a logged datagram, because its records start at the IP header. This one has whole
// Ethernet II frames as they went on the wire, so it declares DLT_EN10MB and synthesizes nothing.
//
// Two layers: the two header writers put their octets in the caller's buffer and are what a case
// asserts the layout on, and the file writer puts a capture on disk through them.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#ifndef IDEMIP_TEST_PCAP_H
#define IDEMIP_TEST_PCAP_H

#include "support/idemip_os.h"

/** libpcap header sizes. */
#define IDEMIP_PCAP_GLOBAL_HDR_LEN 24u
#define IDEMIP_PCAP_REC_HDR_LEN 16u

/** libpcap DLT link-layer types. */
#define IDEMIP_DLT_EN10MB 1u ///< IEEE 802.3 Ethernet, the record starts at the destination address
#define IDEMIP_DLT_RAW 101u  ///< the record starts at the IP header, with no link layer

/** The magic a little-endian file with microsecond timestamps opens with. */
#define IDEMIP_PCAP_MAGIC_USEC 0xA1B2C3D4u

/** Version 2.4, which every libpcap reader takes. */
#define IDEMIP_PCAP_VERSION_MAJOR 2u
#define IDEMIP_PCAP_VERSION_MINOR 4u

/** The longest record the file declares it stores. */
#define IDEMIP_PCAP_SNAPLEN 65535u

static inline void idemip_pcap_wr32le(embed_u8 *p, embed_u32 v)
{
    p[0] = (embed_u8)(v & 0xFFu);
    p[1] = (embed_u8)((v >> 8) & 0xFFu);
    p[2] = (embed_u8)((v >> 16) & 0xFFu);
    p[3] = (embed_u8)((v >> 24) & 0xFFu);
}

static inline void idemip_pcap_wr16le(embed_u8 *p, embed_u16 v)
{
    p[0] = (embed_u8)(v & 0xFFu);
    p[1] = (embed_u8)((v >> 8) & 0xFFu);
}

// The 24-octet file header. Returns the octets written, or 0 when @p cap is short of it.
static inline embed_word idemip_pcap_global_header(embed_u8 *out, embed_word cap, embed_u32 linktype)
{
    if (out == EMBED_NULL || cap < IDEMIP_PCAP_GLOBAL_HDR_LEN)
    {
        return 0u;
    }
    idemip_pcap_wr32le(out + 0, IDEMIP_PCAP_MAGIC_USEC);
    idemip_pcap_wr16le(out + 4, (embed_u16)IDEMIP_PCAP_VERSION_MAJOR);
    idemip_pcap_wr16le(out + 6, (embed_u16)IDEMIP_PCAP_VERSION_MINOR);
    idemip_pcap_wr32le(out + 8, 0u);  // thiszone, GMT
    idemip_pcap_wr32le(out + 12, 0u); // sigfigs
    idemip_pcap_wr32le(out + 16, IDEMIP_PCAP_SNAPLEN);
    idemip_pcap_wr32le(out + 20, linktype);
    return IDEMIP_PCAP_GLOBAL_HDR_LEN;
}

// The 16-octet per-frame header. Returns the octets written, or 0 when @p cap is short of it.
static inline embed_word idemip_pcap_record_header(embed_u8 *out, embed_word cap, embed_u32 ts_sec, embed_u32 ts_usec,
                                                   embed_u32 caplen, embed_u32 origlen)
{
    if (out == EMBED_NULL || cap < IDEMIP_PCAP_REC_HDR_LEN)
    {
        return 0u;
    }
    idemip_pcap_wr32le(out + 0, ts_sec);
    idemip_pcap_wr32le(out + 4, ts_usec);
    idemip_pcap_wr32le(out + 8, caplen);
    idemip_pcap_wr32le(out + 12, origlen);
    return IDEMIP_PCAP_REC_HDR_LEN;
}

/** The handle of a capture that has no open file. */
#define IDEMIP_PCAP_CLOSED ((IdemIpOsHandle) - 1)

/** An open capture file, and what has gone into it. */
typedef struct
{
    IdemIpOsHandle file; ///< the handle of idemip_os.h, or IDEMIP_PCAP_CLOSED
    embed_u32 frames;
    embed_u32 octets; ///< frame octets, the record headers excluded
} IdemIpPcap;

// Open @p path and write the DLT_EN10MB global header.
static inline int idemip_pcap_open(IdemIpPcap *p, const char *path)
{
    embed_u8 hdr[IDEMIP_PCAP_GLOBAL_HDR_LEN];

    *p = (IdemIpPcap){.file = idemip_os_open(path, IDEMIP_OS_WRITE)};
    if (p->file == IDEMIP_PCAP_CLOSED)
    {
        return 0;
    }
    if (idemip_pcap_global_header(hdr, EMBED_SIZEOF(hdr), IDEMIP_DLT_EN10MB) != EMBED_SIZEOF(hdr) ||
        idemip_os_file_write(p->file, hdr, (embed_u32)EMBED_SIZEOF(hdr)) != (embed_i32)EMBED_SIZEOF(hdr))
    {
        idemip_os_close(p->file);
        p->file = IDEMIP_PCAP_CLOSED;
        return 0;
    }
    return 1;
}

// Append one whole Ethernet II frame, stamped at @p stamp_ms milliseconds from the start of the capture.
static inline int idemip_pcap_frame(IdemIpPcap *p, const embed_u8 *frame, embed_word len, embed_u32 stamp_ms)
{
    embed_u8 hdr[IDEMIP_PCAP_REC_HDR_LEN];

    if (p == EMBED_NULL || p->file == IDEMIP_PCAP_CLOSED || frame == EMBED_NULL || len == 0u)
    {
        return 0;
    }
    if (idemip_pcap_record_header(hdr, EMBED_SIZEOF(hdr), stamp_ms / 1000u, (stamp_ms % 1000u) * 1000u, (embed_u32)len,
                                  (embed_u32)len) != EMBED_SIZEOF(hdr))
    {
        return 0;
    }
    if (idemip_os_file_write(p->file, hdr, (embed_u32)EMBED_SIZEOF(hdr)) != (embed_i32)EMBED_SIZEOF(hdr) ||
        idemip_os_file_write(p->file, frame, (embed_u32)len) != (embed_i32)len)
    {
        return 0;
    }
    p->frames++;
    p->octets += (embed_u32)len;
    return 1;
}

// Octets the file holds once @p p's frames are all in it.
static inline embed_word idemip_pcap_expected_size(const IdemIpPcap *p)
{
    return (embed_word)((embed_word)IDEMIP_PCAP_GLOBAL_HDR_LEN + ((embed_word)p->frames * IDEMIP_PCAP_REC_HDR_LEN) +
                        (embed_word)p->octets);
}

static inline void idemip_pcap_close(IdemIpPcap *p)
{
    if (p != EMBED_NULL && p->file != IDEMIP_PCAP_CLOSED)
    {
        idemip_os_close(p->file);
        p->file = IDEMIP_PCAP_CLOSED;
    }
}

#endif // IDEMIP_TEST_PCAP_H
