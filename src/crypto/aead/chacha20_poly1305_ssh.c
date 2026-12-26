// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file chacha20_poly1305_ssh.c
 * @brief The packet cipher chacha20-poly1305@openssh.com, in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/aead/chacha20_poly1305_ssh.h"

#if IDEMIP_ENABLE_CHACHA20_POLY1305

#include "endian/endian.h"
#include "src/crypto/reveal.h"

EMBED_BEGIN_DECLS

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    uint32_t cipher[IDEMIP_CHACHA20_WORK_BYTES / 4u]; ///< the cipher
    uint32_t mac[IDEMIP_POLY1305_WORK_BYTES / 4u];    ///< the authenticator
    uint8_t mac_key[IDEMIP_POLY1305_KEY_LEN];         ///< the key of the tag of this packet
    uint8_t field[IDEMIP_CHACHA20_NONCE64_LEN];       ///< the sequence number, or the length field in the clear
    uint32_t taken; ///< in parts: the octets behind the length field that take had, or SSH_OVER
    uint32_t given; ///< in parts: the octets that part gave, or SSH_SHUT
} SshPacketWork;
EMBED_STATIC_ASSERT(
    sizeof(SshPacketWork) == IDEMIP_CHACHA20_POLY1305_SSH_WORK_BYTES,
    "IDEMIP_CHACHA20_POLY1305_SSH_WORK_BYTES must span the two modules, the key, the field and the two counts");
EMBED_STATIC_ASSERT(IDEMIP_CHACHA20_POLY1305_SSH_LENGTH <= IDEMIP_CHACHA20_NONCE64_LEN,
                    "the field must have room for a length field");

// The count of a packet that is over. It is no whole number of blocks.
#define SSH_OVER 0xFFFFFFFFu

// The octets that part gave, for a packet with no right tag. It is no whole number of blocks.
#define SSH_SHUT 0xFFFFFFFFu

#define SSH_WORK(w) ((SshPacketWork *)(void *)(w))
#define SSH_CIPHER(set) ((uint8_t *)(void *)(set)->cipher)
#define SSH_MAC(set) ((uint8_t *)(void *)(set)->mac)

// End a packet in parts. Only begin starts one more.
static void ssh_over(SshPacketWork *set)
{
    set->taken = SSH_OVER;
    set->given = SSH_SHUT;
}

// The cipher under one half of the key, with the sequence number as its nonce of 64 bits. The length of the nonce is
// right, so the call has no refusal. A new key ends the packet that is in parts.
static void ssh_key(SshPacketWork *set, const uint8_t *half, uint32_t sequence)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->field, .val = sequence, .width = MMGR_ENDIAN_64);
    (void)chacha20.key(SSH_CIPHER(set), half, set->field, IDEMIP_CHACHA20_NONCE64_LEN);
    ssh_over(set);
}

// Start the tag of a packet. Its key is the start of the block 0 of the key stream. The cipher then has the half of the
// packet. RFC 8439 sec 4: "The Poly1305 key MUST be unpredictable to an attacker."
static void ssh_tag_begin(SshPacketWork *set, const uint8_t *key, uint32_t sequence)
{
    ssh_key(set, key, sequence);
    mmgr_buf_zero(set->mac_key, IDEMIP_POLY1305_KEY_LEN);
    (void)chacha20.crypt(SSH_CIPHER(set), 0u, set->mac_key, set->mac_key, IDEMIP_POLY1305_KEY_LEN);
    poly1305.begin(SSH_MAC(set), set->mac_key);
}

// The tag of @p len octets of ciphertext, in the working set.
static const uint8_t *ssh_tag(SshPacketWork *set, const uint8_t *key, uint32_t sequence, const uint8_t *text,
                              size_t len)
{
    ssh_tag_begin(set, key, sequence);
    poly1305.take(SSH_MAC(set), text, len);
    return poly1305.finish(SSH_MAC(set));
}

// The length field under the second half of the key, and the rest under the first half from the block 1.
static void ssh_crypt(SshPacketWork *set, const uint8_t *key, uint32_t sequence, const uint8_t *in, uint8_t *out,
                      size_t len)
{
    ssh_key(set, key + IDEMIP_CHACHA20_KEY_LEN, sequence);
    (void)chacha20.crypt(SSH_CIPHER(set), 0u, in, out, IDEMIP_CHACHA20_POLY1305_SSH_LENGTH);
    ssh_key(set, key, sequence);
    (void)chacha20.crypt(SSH_CIPHER(set), 1u, in + IDEMIP_CHACHA20_POLY1305_SSH_LENGTH,
                         out + IDEMIP_CHACHA20_POLY1305_SSH_LENGTH, len - IDEMIP_CHACHA20_POLY1305_SSH_LENGTH);
}

uint32_t idemip_chacha20_poly1305_ssh_length(uint8_t *work, const uint8_t *key, uint32_t sequence, const uint8_t *in)
{
    SshPacketWork *const set = SSH_WORK(work);
    ssh_key(set, key + IDEMIP_CHACHA20_KEY_LEN, sequence);
    (void)chacha20.crypt(SSH_CIPHER(set), 0u, in, set->field, IDEMIP_CHACHA20_POLY1305_SSH_LENGTH);
    // Explicit cast narrows the read to its width.
    return (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = set->field, .width = MMGR_ENDIAN_32);
}

void idemip_chacha20_poly1305_ssh_seal(uint8_t *work, const uint8_t *key, uint32_t sequence, const uint8_t *in,
                                       uint8_t *out, size_t len)
{
    SshPacketWork *const set = SSH_WORK(work);
    ssh_crypt(set, key, sequence, in, out, len);
    const uint8_t *const tag = ssh_tag(set, key, sequence, out, len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out + len, .at = tag, .size = (size_t)IDEMIP_POLY1305_LEN);
}

// RFC 8439 sec 4: "any protocol using this algorithm MUST include the complete tag", and "Tag truncation MUST NOT be
// done."
embed_bool idemip_chacha20_poly1305_ssh_open(uint8_t *work, const uint8_t *key, uint32_t sequence, const uint8_t *in,
                                             uint8_t *out, size_t len)
{
    SshPacketWork *const set = SSH_WORK(work);
    const embed_bool same = span.eq(ssh_tag(set, key, sequence, in, len), in + len, IDEMIP_POLY1305_LEN);
    idemip_reveal(&same, sizeof same);
    if (!same)
    {
        return EMBED_FALSE;
    }
    ssh_crypt(set, key, sequence, in, out, len);
    return EMBED_TRUE;
}

void idemip_chacha20_poly1305_ssh_begin(uint8_t *work, const uint8_t *key, uint32_t sequence, const uint8_t *in)
{
    SshPacketWork *const set = SSH_WORK(work);
    ssh_tag_begin(set, key, sequence);
    poly1305.take(SSH_MAC(set), in, IDEMIP_CHACHA20_POLY1305_SSH_LENGTH);
    set->taken = 0u;
}

// The length field of a packet has 32 bits, so a longer text is no packet.
embed_bool idemip_chacha20_poly1305_ssh_take(uint8_t *work, const uint8_t *in, size_t len)
{
    SshPacketWork *const set = SSH_WORK(work);
    if (set->given != SSH_SHUT || len >= SSH_OVER - set->taken)
    {
        ssh_over(set);
        return EMBED_FALSE;
    }
    poly1305.take(SSH_MAC(set), in, len);
    set->taken += (uint32_t)len; // the test above has the sum in 32 bits
    return EMBED_TRUE;
}

// RFC 8439 sec 4: "any protocol using this algorithm MUST include the complete tag".
embed_bool idemip_chacha20_poly1305_ssh_check(uint8_t *work, const uint8_t *tag)
{
    SshPacketWork *const set = SSH_WORK(work);
    if (set->given != SSH_SHUT || set->taken == SSH_OVER)
    {
        ssh_over(set);
        return EMBED_FALSE;
    }
    const embed_bool same = span.eq(poly1305.finish(SSH_MAC(set)), tag, IDEMIP_POLY1305_LEN);
    idemip_reveal(&same, sizeof same);
    if (!same)
    {
        ssh_over(set);
        return EMBED_FALSE;
    }
    set->given = 0u;
    return EMBED_TRUE;
}

// The block 0 of the key stream is the key of the tag, and the text starts at the block 1. SSH_SHUT is no whole number
// of blocks, so a packet with no right tag has no part.
embed_bool idemip_chacha20_poly1305_ssh_part(uint8_t *work, const uint8_t *in, uint8_t *out, size_t len)
{
    SshPacketWork *const set = SSH_WORK(work);
    if ((set->given % IDEMIP_CHACHA20_BLOCK) != 0u || len > set->taken - set->given)
    {
        ssh_over(set);
        return EMBED_FALSE;
    }
    (void)chacha20.crypt(SSH_CIPHER(set), 1u + (set->given / IDEMIP_CHACHA20_BLOCK), in, out, len);
    set->given += (uint32_t)len; // the test above has the sum in the 32 bits of taken
    return EMBED_TRUE;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_CHACHA20_POLY1305
