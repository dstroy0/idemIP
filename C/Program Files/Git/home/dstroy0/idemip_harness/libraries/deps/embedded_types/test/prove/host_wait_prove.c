/* embedded_types - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception OR LicenseRef-Commercial OR LicenseRef-Educational
 *
 * Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
 * negotiated commercial licensing contract or an educator's license issued to you personally.
 */
/**
 * @file host_wait_prove.c
 * @brief The conversions of host_wait_units.h, on each limit of 2^30 ns at max. The timespec gives back the limit,
 *        and each count of whole units rounds the limit up with no cut of its bits.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-12-12
 *
 * @note A harness for CBMC, which harness.py prove runs. The bound of 2^30 ns is limit_fits of backoff_prove.c.
 */
#include "prove.h"

#include "host_wait_units.h"

int main(void)
{
    const embed_u64 nanoseconds = nondet_u64();

    PROVE_ASSUME(nanoseconds <= ((embed_u64)1u << 30u));
    const struct timespec span = EMBED_CALL(host_wait_timespec, HostWaitLimitCfg, .nanoseconds = nanoseconds);

    PROVE_ASSERT((span.tv_nsec >= 0) && (span.tv_nsec < 1000000000L), "timespec_fits: the rest is below one second");
    PROVE_ASSERT((span.tv_sec >= 0) && (span.tv_sec <= 1), "timespec_fits: the seconds are 1 at max");
    // Explicit casts widen the two fields, which the assertions above hold at zero or more
    PROVE_ASSERT((((embed_u64)span.tv_sec * 1000000000ULL) + (embed_u64)span.tv_nsec) == nanoseconds,
                 "timespec_fits: the seconds and the rest give back the limit");

    const embed_u32 microseconds = EMBED_CALL(host_wait_microseconds, HostWaitLimitCfg, .nanoseconds = nanoseconds);
    // Explicit casts widen the count to 64 bits, so the products have no roll
    PROVE_ASSERT(((embed_u64)microseconds * 1000ULL) >= nanoseconds,
                 "microseconds_fit: the microseconds hold the whole limit");
    PROVE_ASSERT(((embed_u64)microseconds * 1000ULL) < (nanoseconds + 1000ULL),
                 "microseconds_fit: the microseconds add less than one to the limit");

    const embed_u32 milliseconds = EMBED_CALL(host_wait_milliseconds, HostWaitLimitCfg, .nanoseconds = nanoseconds);
    // Explicit casts widen the count to 64 bits, so the products have no roll
    PROVE_ASSERT(((embed_u64)milliseconds * 1000000ULL) >= nanoseconds,
                 "milliseconds_fit: the milliseconds hold the whole limit");
    PROVE_ASSERT(((embed_u64)milliseconds * 1000000ULL) < (nanoseconds + 1000000ULL),
                 "milliseconds_fit: the milliseconds add less than one to the limit");
    PROVE_ASSERT(milliseconds <= 1074u, "milliseconds_fit: the milliseconds are 1074 at max");
    PROVE_ASSERT((nanoseconds == 0u) || (milliseconds >= 1u), "milliseconds_fit: a limit of 1 ns waits 1 ms");
    PROVE_DONE();
    return 0;
}
