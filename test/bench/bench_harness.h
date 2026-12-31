// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The measurement, and nothing else in the measured path.
//
// A bench that defends its timing loop with a function pointer, a volatile store or a memory sink
// is timing those. A function pointer stops the call inlining, so the code measured is not the code
// the library ships; a volatile store adds a load and a store per iteration; a sink accumulates.
// Each is a bottleneck the bench brought with it, and at these durations - a span helper is a
// handful of nanoseconds - they are the whole reading.
//
// What is used instead is an empty asm with a memory clobber. It emits no instruction at all. It
// tells the compiler that memory may have changed and that the value handed to it has escaped, so
// a pure call cannot be hoisted out of the loop and its result cannot be discarded, and the loop is
// left holding the work and the loop counter and nothing else.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#ifndef IDEMIP_BENCH_HARNESS_H
#define IDEMIP_BENCH_HARNESS_H

#include "support/idemip_os.h"

#if defined(__GNUC__) || defined(__clang__)

// The value has escaped: it cannot be folded away and the call producing it cannot be deleted.
#define BENCH_KEEP(v) __asm__ __volatile__("" : : "r,m"(v) : "memory")

// Memory may have changed: what was read before this cannot be reused after it, so a call whose
// arguments are loop-invariant is still made once per iteration.
#define BENCH_CLOBBER() __asm__ __volatile__("" : : : "memory")

#else

// No such barrier here, so the fallback pays for one volatile store per iteration. The nop row in
// the results is what that costs; on a compiler that reaches the arm above it costs nothing.
extern volatile embed_u64 idemip_bench_sink;
#define BENCH_KEEP(v) (idemip_bench_sink = (embed_u64)(v))
#define BENCH_CLOBBER() ((void)0)

#endif

// ---------------------------------------------------------------------------
// Cycles
// ---------------------------------------------------------------------------
// A wall clock reads to about a third of a nanosecond here, which is one tick, so anything costing
// one or two of them reads as noise: the tail mask measured that way came out somewhere between
// 0.27 and 0.47 ns with no order to it, which is a statement about the clock. A cycle counter reads
// the thing itself.
//
// What this counts on x86 is the invariant TSC, which advances at a fixed rate rather than at the
// core's current frequency, so a "cycle" here is a reference tick and not a core clock. That makes
// it steadier for comparing two costs - turbo and thermal drift do not move it - and means it must
// not be read as an instruction count. On AArch64 it is the virtual counter, which is the same kind
// of thing.

#if defined(__x86_64__) || defined(__i386__)
static inline embed_u64 bench_cycles(void)
{
    embed_u32 lo;
    embed_u32 hi;
    // lfence on both sides, so the read does not drift across the work being measured.
    __asm__ __volatile__("lfence; rdtsc; lfence" : "=a"(lo), "=d"(hi)::"memory");
    return ((embed_u64)hi << 32) | (embed_u64)lo;
}
#define BENCH_HAS_CYCLES 1
#elif defined(__aarch64__)
static inline embed_u64 bench_cycles(void)
{
    embed_u64 v;
    __asm__ __volatile__("isb; mrs %0, cntvct_el0" : "=r"(v)::"memory");
    return v;
}
#define BENCH_HAS_CYCLES 1
#else
static inline embed_u64 bench_cycles(void)
{
    return 0u;
}
#define BENCH_HAS_CYCLES 0
#endif

/** A cost is a whole number of these parts of a cycle or of a nanosecond, because one call can cost less than one. */
#define BENCH_PARTS 10000u

/** The parts of one call, from the whole @p total of @p calls. */
static inline embed_u64 bench_each(embed_u64 total, embed_u64 calls)
{
    return ((total * BENCH_PARTS) + (calls / 2u)) / calls;
}

/** The parts of a nanosecond that @p cost parts of a cycle take. The rate is measured once against the wall clock. */
static inline embed_u64 bench_ns(embed_u64 cost)
{
    static embed_u64 per_ms = 0u; // the ticks of the counter in one millisecond
    if (per_ms == 0u)
    {
        const embed_u64 t0 = idemip_os_monotonic_ns();
        const embed_u64 c0 = bench_cycles();
        embed_u64 t1 = t0;
        while (t1 - t0 < 50000000u) // long enough that the clock's own resolution does not decide this
        {
            t1 = idemip_os_monotonic_ns();
        }
        per_ms = ((bench_cycles() - c0) * 1000000u) / (t1 - t0);
        per_ms += (per_ms == 0u) ? 1u : 0u; // a target with no counter
    }
    return ((cost * 1000000u) + (per_ms / 2u)) / per_ms;
}

/** The two fields of a cost: the whole part, and four digits behind the point. */
#define BENCH_COST MMGR_U64, TEXT_LIT("."), TEXT_DIGITS(4u)
#define BENCH_VCOST(cost_) MMGR_VU64((cost_) / BENCH_PARTS), MMGR_VDEC((embed_u32)((cost_) % BENCH_PARTS))

// How many runs to take, and which one to keep. The least of them is the run the scheduler and the
// rest of the host disturbed least, which is the one that is about the code.
#define BENCH_REPEATS 7u

/**
 * Count the cycles of CALL over ITERS iterations, keep the least of BENCH_REPEATS runs, and leave the parts of a cycle
 * per call in OUT. A cost below one cycle per call is a real answer: it means the work pipelined with the loop around
 * it.
 *
 * CALL is written at the call site rather than passed as a pointer, so it inlines exactly as it does in the library.
 * Nothing between the two reads belongs to the bench.
 */
#define BENCH_TIME_CYCLES(OUT, ITERS, CALL)                                                                            \
    do                                                                                                                 \
    {                                                                                                                  \
        embed_u64 bench_best_ = (embed_u64) - 1;                                                                       \
        for (unsigned bench_r_ = 0; bench_r_ < BENCH_REPEATS; bench_r_++)                                              \
        {                                                                                                              \
            BENCH_CLOBBER();                                                                                           \
            const embed_u64 bench_c0_ = bench_cycles();                                                                \
            for (unsigned long bench_i_ = 0; bench_i_ < (ITERS); bench_i_++)                                           \
            {                                                                                                          \
                BENCH_CLOBBER();                                                                                       \
                CALL;                                                                                                  \
            }                                                                                                          \
            const embed_u64 bench_dc_ = bench_cycles() - bench_c0_;                                                    \
            if (bench_dc_ < bench_best_)                                                                               \
            {                                                                                                          \
                bench_best_ = bench_dc_;                                                                               \
            }                                                                                                          \
        }                                                                                                              \
        (OUT) = bench_each(bench_best_, (ITERS));                                                                      \
    } while (0)

#endif // IDEMIP_BENCH_HARNESS_H
