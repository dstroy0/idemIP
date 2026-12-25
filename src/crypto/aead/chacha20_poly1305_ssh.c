// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file chacha20_poly1305_ssh.c
 * @brief The packet cipher chacha20-poly1305@openssh.com, in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/aead/chacha20_poly1305_ssh.h"

#if IDEMIP_ENABLE_CHACHA20_POLY1305

#include "src/crypto/reveal.h"
#include "src/endian.h"

EMBED_BEGIN_DECLS

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    uint32_t cipher[IDEMIP_CHACHA20_WORK_BYTES / 4u];   ///< the cipher
    uint32_t mac[IDEMIP_POLY1305_WORK_BYTES / 4u];      ///< the authenticator
    uint8_t mac_key[IDEMIP_POLY1305_KEY_LEN];           ///< the key of the tag of this packet
    uint8_t nonce[IDEMIP_CHACHA20_NONCE64_LEN];         ///< the sequence number, with the high-order octet first
    uint8_t field[IDEMIP_CHACHA20_POLY1305_SSH_LENGTH]; ///< the length field in the clear
    uint8_t pad[4];
} SshPacketWork;
EMBED_STATIC_ASSERT(
    sizeof(SshPacketWork) == IDEMIP_CHACHA20_POLY1305_SSH_WORK_BYTES,
    "IDEMIP_CHACHA20_POLY1305_SSH_WORK_BYTES must span the two modules, the key, the nonce and the field");

#define SSH_WORK(w) ((SshPacketWork *)(void *)(w))
#define SSH_CIPHER(set) ((uint8_t *)(void *)(set)->cipher)
#define SSH_MAC(set) ((uint8_t *)(void *)(set)->mac)

// The cipher under one half of the key, with the sequence number as its nonce of 64 bits. The length of the nonce is
// right, so the call has no refusal.
static void ssh_key(SshPacketWork *set, const uint8_t *half, uint32_t sequence)
{
    idemip_wr64(set->nonce, sequence);
    (void)chacha20.key(SSH_CIPHER(set), half, set->nonce, IDEMIP_CHACHA20_NONCE64_LEN);
}

// The tag of @p len octets of ciphertext, in the working set. Its key is the start of the block 0 of the key stream.
// The cipher then has the half of the packet. RFC 8439 sec 4: "The Poly1305 key MUST be unpredictable to an attacker."
static const uint8_t *ssh_tag(SshPacketWork *set, const uint8_t *key, uint32_t sequence, const uint8_t *text,
                              size_t len)
{
    ssh_key(set, key, sequence);
    mmgr_buf_zero(set->mac_key, IDEMIP_POLY1305_KEY_LEN);
    (void)chacha20.crypt(SSH_CIPHER(set), 0u, set->mac_key, set->mac_key, IDEMIP_POLY1305_KEY_LEN);
    poly1305.begin(SSH_MAC(set), set->mac_key);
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
    return idemip_rd32(set->field);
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

void idemip_chacha20_poly1305_ssh_wipe(uint8_t *work)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = (size_t)IDEMIP_CHACHA20_POLY1305_SSH_WORK_BYTES);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_CHACHA20_POLY1305
