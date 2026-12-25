// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file kdf_counter.c
 * @brief The counter mode of SP 800-108 sec 4.1 over HMAC-SHA-256, in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/kdf/kdf_counter.h"

#if IDEMIP_ENABLE_KDF_COUNTER

#include "src/endian.h"

EMBED_BEGIN_DECLS

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    uint32_t hmac[IDEMIP_SHA256_STREAM_BYTES / 4u]; ///< the HMAC-SHA-256
    uint8_t counter[8];                             ///< the counter in its first four octets, and a pad
} KdfCounterWork;
EMBED_STATIC_ASSERT(sizeof(KdfCounterWork) == IDEMIP_KDF_COUNTER_WORK_BYTES,
                    "IDEMIP_KDF_COUNTER_WORK_BYTES must span the HMAC and the counter");

// SP 800-108 sec 4: "When using the counter mode, n shall not be larger than 2r-1".
// SP 800-108 sec 4 steps 1 to 4 and SP 800-108 sec 4 steps 6 to 12 name the operands. The key is KIN, the output is
// KOUT, and the fixed input data has the label, the zero octet, the context and the length.
// SP 800-108 sec 6.7: "If key control security is a desired property, then HMAC or KMAC should be used as PRFs".
// SP 800-108 sec 4.1 steps 1 to 5: K(i) is the HMAC of the counter and the fixed input data, and the counter starts
// at 1. The output is the first octets of the blocks. A number of blocks above 2^32 - 1 is an error, because the
// counter has 32 bits.
embed_bool idemip_kdf_counter_derive(uint8_t *work, const uint8_t *key, size_t key_len, const uint8_t *fixed,
                                     size_t fixed_len, uint8_t *out, size_t out_len)
{
    KdfCounterWork *const set = (KdfCounterWork *)(void *)work;
    uint8_t *const hmac = (uint8_t *)(void *)set->hmac;
    if (out_len == 0u || (((uint64_t)out_len - 1u) / IDEMIP_SHA256_LEN) >= 0xFFFFFFFFu)
    {
        return EMBED_FALSE;
    }
    size_t done = 0u;
    uint32_t count = 1u;
    while (done < out_len)
    {
        const size_t left = out_len - done;
        const size_t now = (left < IDEMIP_SHA256_LEN) ? left : IDEMIP_SHA256_LEN;
        idemip_wr32(set->counter, count);
        sha256.hmac_begin(hmac, key, key_len);
        sha256.take(hmac, set->counter, 4u);
        sha256.take(hmac, fixed, fixed_len);
        EMBED_CALL(proxim.read, ProximusCfg, .dst = out + done, .at = sha256.hmac_finish(hmac), .size = now);
        done += now;
        count++;
    }
    return EMBED_TRUE;
}

void idemip_kdf_counter_wipe(uint8_t *work)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = (size_t)IDEMIP_KDF_COUNTER_WORK_BYTES);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_KDF_COUNTER
