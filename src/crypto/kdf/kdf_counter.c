// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file kdf_counter.c
 * @brief The counter mode of SP 800-108 sec 4.1 over HMAC-SHA-256, in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/kdf/kdf_counter.h"

#if IDEMIP_ENABLE_KDF_COUNTER

#include "endian/endian.h"

EMBED_BEGIN_DECLS

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    embed_u32 hmac[IDEMIP_SHA256_STREAM_BYTES / 4u]; ///< the HMAC-SHA-256
    embed_u8 counter[8];                             ///< the counter in its first four octets, and a pad
} KdfCounterWork;
EMBED_STATIC_ASSERT(EMBED_SIZEOF(KdfCounterWork) == IDEMIP_KDF_COUNTER_WORK_BYTES,
                    "IDEMIP_KDF_COUNTER_WORK_BYTES must span the HMAC and the counter");

// SP 800-108 sec 4: "When using the counter mode, n shall not be larger than 2r-1".
// SP 800-108 sec 4 steps 1 to 4 and SP 800-108 sec 4 steps 6 to 12 name the operands. The key is KIN, the output is
// KOUT, and the fixed input data has the label, the zero octet, the context and the length.
// SP 800-108 sec 6.7: "If key control security is a desired property, then HMAC or KMAC should be used as PRFs".
// SP 800-108 sec 4.1 steps 1 to 5: K(i) is the HMAC of the counter and the fixed input data, and the counter starts
// at 1. The output is the first octets of the blocks. A number of blocks above 2^32 - 1 is an error, because the
// counter has 32 bits.
embed_bool idemip_kdf_counter_derive(embed_u8 *work, const embed_u8 *key, embed_word key_len, const embed_u8 *fixed,
                                     embed_word fixed_len, embed_u8 *out, embed_word out_len)
{
    KdfCounterWork *const set = (KdfCounterWork *)(void *)work;
    embed_u8 *const hmac = (embed_u8 *)(void *)set->hmac;
    if (out_len == 0u || IDEMIP_WORD_PAST_32(out_len, 0xFFFFFFFFULL * IDEMIP_SHA256_LEN))
    {
        return EMBED_FALSE;
    }
    embed_word done = 0u;
    embed_u32 count = 1u;
    while (done < out_len)
    {
        const embed_word left = out_len - done;
        const embed_word now = (left < IDEMIP_SHA256_LEN) ? left : IDEMIP_SHA256_LEN;
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->counter, .val = count, .width = MMGR_ENDIAN_32);
        sha256.hmac_begin(hmac, key, key_len);
        sha256.take(hmac, set->counter, 4u);
        sha256.take(hmac, fixed, fixed_len);
        EMBED_CALL(proxim.read, ProximusCfg, .dst = out + done, .at = sha256.hmac_finish(hmac), .size = now);
        done += now;
        count++;
    }
    return EMBED_TRUE;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_KDF_COUNTER
