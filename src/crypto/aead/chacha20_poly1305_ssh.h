// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file chacha20_poly1305_ssh.h
 * @brief The packet cipher chacha20-poly1305@openssh.com, from the OpenSSH document PROTOCOL.chacha20poly1305.
 *
 * It is not the AEAD of RFC 8439. The key has two halves: the second one encrypts the length field of the packet, and
 * the first one encrypts the rest. The nonce is the sequence number of the packet. The tag covers the ciphertext of the
 * length field and of the rest.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_CRYPTO_AEAD_CHACHA20_POLY1305_SSH_H
#define IDEMIP_CRYPTO_AEAD_CHACHA20_POLY1305_SSH_H

#include "src/common.h"

#if IDEMIP_ENABLE_CHACHA20_POLY1305

#include "src/crypto/cipher/chacha20.h" // the size of the working set of the cipher
#include "src/crypto/mac/poly1305.h"    // the size of the working set of the authenticator

EMBED_BEGIN_DECLS

/** @brief Octets of the key: the half of the packet, and then the half of its length field. */
#define IDEMIP_CHACHA20_POLY1305_SSH_KEY_LEN 64u

/** @brief Octets of the length field at the start of a packet. */
#define IDEMIP_CHACHA20_POLY1305_SSH_LENGTH 4u

/** @brief Octets of the working set: the cipher, the authenticator, the key of the tag, the nonce, and the two counts
 * of a packet in parts. It must start on IDEMIP_ALIGN, because it has words. */
#define IDEMIP_CHACHA20_POLY1305_SSH_WORK_BYTES                                                                        \
    (IDEMIP_CHACHA20_WORK_BYTES + IDEMIP_POLY1305_WORK_BYTES + IDEMIP_POLY1305_KEY_LEN + 16u)

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * @p key has IDEMIP_CHACHA20_POLY1305_SSH_KEY_LEN octets, and @p sequence is the sequence number of the packet.
 *
 * @var Chacha20Poly1305SshNs::length the value of the length field, from its four octets of ciphertext at @p in. A
 * receiver needs it before the tag is there, so the value is not authentic yet.
 * @var Chacha20Poly1305SshNs::seal   encrypt the packet of @p len octets at @p in, with its length field, and write it
 * at
 *                                    @p out. The tag, IDEMIP_POLY1305_LEN octets, goes behind it.
 * @var Chacha20Poly1305SshNs::open   check the tag behind the @p len octets at @p in, and decrypt them to @p out. It
 * returns EMBED_FALSE, and writes nothing, where the tag is not right.
 * @var Chacha20Poly1305SshNs::wipe   zero the working set, so nothing of the key stays in it
 *
 * @p in and @p out can be the same address. @p len has the four octets of the length field, so it is 4 at least.
 *
 * The next four entries open a packet that is in pieces. The ciphertext goes through take, check compares the tag, and
 * part then decrypts the same ciphertext. No part gives an octet of a packet before its tag is right. Each refusal ends
 * the packet, and only begin starts one more. A call of length, seal or open on the same working set ends it too.
 *
 * @var Chacha20Poly1305SshNs::begin start the packet whose length field is the four octets of ciphertext at @p in
 * @var Chacha20Poly1305SshNs::take  add the next @p len octets of ciphertext behind the length field to the tag. It
 *                                   returns EMBED_FALSE behind check, and for more octets than a packet can have.
 * @var Chacha20Poly1305SshNs::check whether @p tag, IDEMIP_POLY1305_LEN octets, is the tag of the packet. EMBED_TRUE
 *                                   starts the text for part.
 * @var Chacha20Poly1305SshNs::part  decrypt the next @p len octets of ciphertext behind the length field, and write
 * them at @p out. Each part but the last has a multiple of 64 octets. It returns EMBED_FALSE, and writes nothing, where
 * check did not give EMBED_TRUE, behind a shorter part, and for more octets than take had.
 */
typedef struct
{
    uint32_t (*length)(uint8_t *work, const uint8_t *key, uint32_t sequence, const uint8_t *in);
    void (*seal)(uint8_t *work, const uint8_t *key, uint32_t sequence, const uint8_t *in, uint8_t *out, size_t len);
    embed_bool (*open)(uint8_t *work, const uint8_t *key, uint32_t sequence, const uint8_t *in, uint8_t *out,
                       size_t len);
    void (*wipe)(uint8_t *work);
    void (*begin)(uint8_t *work, const uint8_t *key, uint32_t sequence, const uint8_t *in);
    embed_bool (*take)(uint8_t *work, const uint8_t *in, size_t len);
    embed_bool (*check)(uint8_t *work, const uint8_t *tag);
    embed_bool (*part)(uint8_t *work, const uint8_t *in, uint8_t *out, size_t len);
} Chacha20Poly1305SshNs;
EMBED_TABLE_LAYOUT(Chacha20Poly1305SshNs, length, seal, open, wipe, begin, take, check, part);

/** @name The entries the table points at.
 *  @{ */
uint32_t idemip_chacha20_poly1305_ssh_length(uint8_t *work, const uint8_t *key, uint32_t sequence, const uint8_t *in);
void idemip_chacha20_poly1305_ssh_seal(uint8_t *work, const uint8_t *key, uint32_t sequence, const uint8_t *in,
                                       uint8_t *out, size_t len);
embed_bool idemip_chacha20_poly1305_ssh_open(uint8_t *work, const uint8_t *key, uint32_t sequence, const uint8_t *in,
                                             uint8_t *out, size_t len);
void idemip_chacha20_poly1305_ssh_wipe(uint8_t *work);
void idemip_chacha20_poly1305_ssh_begin(uint8_t *work, const uint8_t *key, uint32_t sequence, const uint8_t *in);
embed_bool idemip_chacha20_poly1305_ssh_take(uint8_t *work, const uint8_t *in, size_t len);
embed_bool idemip_chacha20_poly1305_ssh_check(uint8_t *work, const uint8_t *tag);
embed_bool idemip_chacha20_poly1305_ssh_part(uint8_t *work, const uint8_t *in, uint8_t *out, size_t len);
/** @} */

EMBED_TABLE_STORAGE Chacha20Poly1305SshNs chacha20_poly1305_ssh EMBED_UNUSED = {
    .length = idemip_chacha20_poly1305_ssh_length,
    .seal = idemip_chacha20_poly1305_ssh_seal,
    .open = idemip_chacha20_poly1305_ssh_open,
    .wipe = idemip_chacha20_poly1305_ssh_wipe,
    .begin = idemip_chacha20_poly1305_ssh_begin,
    .take = idemip_chacha20_poly1305_ssh_take,
    .check = idemip_chacha20_poly1305_ssh_check,
    .part = idemip_chacha20_poly1305_ssh_part,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_CHACHA20_POLY1305

#endif // IDEMIP_CRYPTO_AEAD_CHACHA20_POLY1305_SSH_H
