# The Turnstile-Oracle Causal Ring

This paper describes and verifies a decoupled synchronization and storage architecture. The synchronization half is the _turnstile_, a manifold of lanes in `include/embed_turnstile.h`. The storage half is the _ticket ring_, a power-of-two array of slots in `include/embed_ticket_ring.h`. Both are C11 headers of the embedded_types library [ISO C11](#src:ISO-C11). The formalization is the Lean 4 project under `theory/embedded_types` [Lean 4](#src:Lean4), and the model checks are the GenMC clients under `test/prove` [GenMC](#src:GenMC).

Every claim below is one of three types, and the paper names the type each time. A claim is a theorem that Lean checks, or an execution space that GenMC exhausts under a named memory model. Otherwise it is an axiom that the artifact trusts from the target, the host or the caller.

## 1. Introduction

A bounded concurrent queue is usually one object. The Vyukov multi-producer multi-consumer queue [Vyukov](#src:Vyukov) stores a sequence counter beside each slot. A producer claims a slot with a compare-and-swap loop over the enqueue position, then publishes the slot by a release store of the counter. The LMAX Disruptor [Disruptor](#src:Disruptor) couples a ring, a sequence barrier and a wait strategy into one framework.

In both, the proof of the data structure is the proof of the coupling. A slot is correct because the counter next to it says so. The counter is correct because every path that writes the slot also writes the counter.

We take the opposite position. The ring holds no counter and no per-slot sequence. A slot is one stamp word, a machine word, and one job pointer. Every transition of the slot is one compare-and-swap on the stamp. The swap goes from the word with the flag bits of the transitions before it to the word with its own.

The compare-and-swap is not a loop. It succeeds for exactly one caller and fails for every other, and a failure is a result, not a retry. The guard against the writer is outside the ring: the turnstile. A worker enters a turnstile before it touches the ring and leaves after. The entry is one atomic fetch-or on a lane word, the leave is one atomic fetch-add on the same word.

A writer that wants to retire storage swaps a published pointer and _drains_. The drain reads each open lane once, and waits on each lane that a pass holds until that pass ends. The drain is the only wait in the architecture, and the only place where one thread observes the progress of another.

The decoupling buys three things.

- **A small ABI.** The ring exports a stamp, a place, a push and a pop, and two wrappers that put the push and the pop inside a pass. The turnstile exports an entry, a leave, a drain, a lane count and a backoff. There is no wait strategy to configure and no sequence barrier to compose.
- **A small proof.** The proof of the ring treats it as a function from a list of pushes to a ring state. The model has no concurrency, because the turnstile retains each push and each pop inside a pass. The proof of the turnstile treats it as a transition system over one lane word, one open count and one queue word. The two proofs meet at one obligation: a pass is exclusive with respect to the drain that waits for it.
- **A causal log.** Every slot records the stamp of the push that wrote it, and a pop returns that stamp beside the job. The stamp is injective in its two fields. Thus a consumer can tell the ticket that wrote a slot from the ticket it expected. That turns the ring into an append-only record of causal events over its window. A rewind of $k$ events is one pop at the ticket $k$ back, and a damaged stamp is one compare after the pop (Section 3.6).

Section 2 gives the system model, and Section 3 gives the Lean 4 formalization with its theorems. Section 4 gives the verified consumer over the interface, the cellblock memory manager of MMgr. Its Lean proofs import the proofs of the turnstile and take its drain as one whole step. Section 5 gives related work, and Section 6 gives the trust boundary.

## 2. System model and the composite words

### 2.1 Two composite words

The architecture packs its state into two machine words, each one a composite of fields.

The **lane word** is the state of one turnstile lane. From bit 0 up, its fields are:

| bits | field      | meaning                                                                                           |
| ---- | ---------- | ------------------------------------------------------------------------------------------------- |
| 0    | busy       | a pass, a contraction or a growth holds the lane                                                  |
| 1    | closed     | a contraction closed the lane, and it lies at or above the open count                             |
| 2    | sleeper    | a thread sleeps on the word with the futex contract                                               |
| 3 up | generation | one count for each pass end, each close, each release and each takeover, which rolls at the width |

The C defines the fields as `EMBED_TURNSTILE_BUSY_BIT`, `EMBED_TURNSTILE_CLOSED_BIT`, `EMBED_TURNSTILE_SLEEPER_BIT` and `EMBED_TURNSTILE_GENERATION_UNIT`, with the generation shift at 3. Each lane is one `embed_atomic_word`, the atomic word as wide as the machine word. Its alignment is 64 bytes, so that no lane shares a cache line with another:

```
typedef struct
{
    EMBED_ALIGN(64u) embed_atomic_word word; /**< The lane word. */
} EmbedTurnstileLane;
EMBED_STATIC_ASSERT(sizeof(EmbedTurnstileLane) == 64u, "a lane takes one cache line");
```

The **stamp** is the capability that the ring indexes by. It is one atomic machine word: the ticket in the low `EMBED_TICKET_BITS` bits, a 16-bit flag field above it, and the epoch in the high bits. A word of 64 bits has the epoch in bits 48 to 63, the flag field in bits 32 to 47, and the ticket in bits 0 to 31. A word of 32 bits has the epoch in bits 28 to 31, the flag field in bits 12 to 27, and the ticket in bits 0 to 11.

A word of 16 bits has no room for the three fields, and the build stops. Five flag bits are the transitions of the slot state machine. Three hold the check of the job pointer, and seven hold the lane index of the pop. The top bit of the flag field is the reserved bit, and nothing sets it:

```
#define EMBED_TICKET_BITS_32 12u
#define EMBED_TICKET_EPOCH_BITS_32 4u
#define EMBED_TICKET_BITS_64 32u
#define EMBED_TICKET_EPOCH_BITS_64 16u

#define EMBED_TICKET_BITS EMBED_CAT(EMBED_TICKET_BITS_, EMBED_WORD_BITS)
#define EMBED_TICKET_MASK ((((embed_word)1u) << EMBED_TICKET_BITS) - 1u)
#define EMBED_TICKET_FLAG_SHIFT EMBED_TICKET_BITS
#define EMBED_TICKET_FLAG_BITS 16u
#define EMBED_TICKET_FLAG_MASK ((embed_word)0xffffu << EMBED_TICKET_FLAG_SHIFT)
#define EMBED_TICKET_EPOCH_SHIFT (EMBED_TICKET_FLAG_SHIFT + EMBED_TICKET_FLAG_BITS)
#define EMBED_TICKET_EPOCH_BITS EMBED_CAT(EMBED_TICKET_EPOCH_BITS_, EMBED_WORD_BITS)
#define EMBED_TICKET_EPOCH_MASK ((((embed_word)1u) << EMBED_TICKET_EPOCH_BITS) - 1u)
#define EMBED_TICKET_GRANTED_BIT ((embed_word)1u << (EMBED_TICKET_FLAG_SHIFT + 0u))
#define EMBED_TICKET_PUSHED_BIT ((embed_word)1u << (EMBED_TICKET_FLAG_SHIFT + 1u))
#define EMBED_TICKET_POPPED_BIT ((embed_word)1u << (EMBED_TICKET_FLAG_SHIFT + 2u))
#define EMBED_TICKET_REPLAYED_BIT ((embed_word)1u << (EMBED_TICKET_FLAG_SHIFT + 3u))
#define EMBED_TICKET_RELEASED_BIT ((embed_word)1u << (EMBED_TICKET_FLAG_SHIFT + 4u))
#define EMBED_TICKET_CHECK_SHIFT (EMBED_TICKET_FLAG_SHIFT + 5u)
#define EMBED_TICKET_CHECK_MASK ((embed_word)0x7u << EMBED_TICKET_CHECK_SHIFT)
#define EMBED_TICKET_LANE_SHIFT (EMBED_TICKET_FLAG_SHIFT + 8u)
#define EMBED_TICKET_RESERVED_BIT ((embed_word)1u << (EMBED_TICKET_FLAG_SHIFT + 15u))

typedef struct
{
    const embed_word epoch;  /**< The epoch, of which the stamp keeps the low EMBED_TICKET_EPOCH_BITS bits. */
    const embed_word ticket; /**< The ticket, of which the stamp keeps the low EMBED_TICKET_BITS bits. */
} EmbedTicketStampCfg;

EMBED_INLINE embed_word embed_ticket_stamp(const EmbedTicketStampCfg *args)
{
    return ((args->epoch & EMBED_TICKET_EPOCH_MASK) << EMBED_TICKET_EPOCH_SHIFT) | (args->ticket & EMBED_TICKET_MASK);
}
```

The epoch is 16 bits on a word of 64 bits and 4 bits on a word of 32 bits. A compare succeeds only where the ticket and the epoch both match, and the ticket alone distinguishes any two live stamps. The epoch therefore only has to outlast the longest hold of a stamp, which is the bound the grantor retains as part of Axiom A3.

At a 16 µs tick the 16-bit epoch covers one second. The 4-bit epoch covers 16 ticks, so its tick is 1/16 of the longest hold at least. The grantor derives the epoch from `embed_clock_ns` by a shift.

The two words divide the capability between them. The lane word carries the waiter flag (sleeper), the hold flag (busy) and the generation. The stamp carries the epoch, the ticket, and the state of its slot. Two more values complete it and cost nothing, because the turnstile already requires them.

The identity of a worker is the constant address it enters by. `embed_turnstile_enter` takes `address`, an immutable place such as the worker's own state, and selects the start lane from it (`start_shift`). The time of a worker is `embed_clock_ns`, the nanosecond clock that the host defines for the backoff. Every worker can read it at the cost of one call.

A grantor that folds that clock into the epoch field gives every stamp a time order. A consumer that reads a stamp back from a slot (Section 2.2) reads the ticket and the epoch. Through the slot, it also reads the job that a worker at a known address pushed at a known time. The detection of a damaged stamp is the same read-back, Section 3.6.

### 2.2 The ring

A ring is a mask and a pointer to $2^{s}$ slots that the caller owns:

```
typedef struct
{
    embed_atomic_word stamp; /**< The stamp with the flag bits of the transitions that completed. */
    void *job;               /**< The job [BORROWS]. */
} EmbedTicketRingSlot;
EMBED_STATIC_ASSERT(sizeof(EmbedTicketRingSlot) ==
                        2u *
                            ((sizeof(embed_atomic_word) > sizeof(void *)) ? sizeof(embed_atomic_word) : sizeof(void *)),
                    "a slot is two of its wider member: the stamp word and the job pointer");

typedef struct
{
    EMBED_ALIGN(64u) embed_word mask; /**< 2^shift - 1. */
    EmbedTicketRingSlot *slots;       /**< 2^shift slots. */
} EmbedTicketRing;
```

The place of a stamp is its ticket masked to $s$ bits. Every transition of a slot is one compare-and-swap on its stamp word. The expected stamp is the input stamp with the flag bits of the transitions before. The new stamp adds the flag bit of the transition. An input stamp with any flag bit set is invalid, and the expected stamp then carries the reserved bit, which no slot word has:

```
typedef struct
{
    const embed_word stamp; /**< The input stamp, as the caller holds it. */
    const embed_word flags; /**< The flag bits of the transitions before this one. */
} EmbedTicketRingExpectedStampCfg;

EMBED_INLINE embed_word embed_ticket_ring_expected_stamp(const EmbedTicketRingExpectedStampCfg *args)
{
    // Explicit cast converts the invalid-input condition to 1 or 0, for the shift to the reserved bit
    const embed_word invalid_input = (embed_word)((args->stamp & EMBED_TICKET_FLAG_MASK) != 0u);

    return args->stamp | args->flags | (invalid_input << (EMBED_TICKET_FLAG_SHIFT + 15u));
}

typedef struct
{
    EmbedTicketRingSlot *const slot; /**< The slot [BORROWS]. */
    const embed_word expected_stamp; /**< The expected stamp. */
    const embed_word new_stamp;      /**< The new stamp: the expected stamp with the flag bit of the transition. */
    embed_word *const found_stamp;   /**< The stamp that the compare found in the slot [BORROWS]: the expected stamp on
                                        success, the current stamp on failure. */
} EmbedTicketRingTransitionCfg;

EMBED_INLINE embed_bool embed_ticket_ring_transition(const EmbedTicketRingTransitionCfg *args)
{
    embed_word compared_stamp = args->expected_stamp;
    const embed_bool success = EMBED_CALL(embed_atomic_word_swap_if, EmbedAtomicWordSwapIfCfg, &args->slot->stamp,
                                          &compared_stamp, args->new_stamp);

    *args->found_stamp = compared_stamp;
    return success;
}

typedef struct
{
    const EmbedTicketRing *const ring; /**< The ring [BORROWS]. */
    const embed_word stamp;            /**< The input stamp of a granted slot. */
    void *const job;                   /**< The job [BORROWS]. */
    embed_word *const found_stamp;     /**< The stamp that the compare found in the slot [BORROWS]. */
} EmbedTicketRingPushCfg;

EMBED_INLINE embed_bool embed_ticket_ring_push(const EmbedTicketRingPushCfg *args)
{
    EmbedTicketRingSlot *const slot =
        EMBED_CALL(embed_ticket_ring_slot, EmbedTicketRingSlotCfg, args->ring, args->stamp);
    const embed_word expected_stamp = EMBED_CALL(embed_ticket_ring_expected_stamp, EmbedTicketRingExpectedStampCfg,
                                                 args->stamp, EMBED_TICKET_GRANTED_BIT);
    const embed_word new_stamp = expected_stamp | EMBED_TICKET_PUSHED_BIT |
                                 EMBED_CALL(embed_ticket_job_check_bits, EmbedTicketJobCheckBitsCfg, args->job);

    slot->job = args->job;
    return EMBED_CALL(embed_ticket_ring_transition, EmbedTicketRingTransitionCfg, slot, expected_stamp, new_stamp,
                      args->found_stamp);
}

typedef struct
{
    const EmbedTicketRing *const ring; /**< The ring [BORROWS]. */
    const embed_word stamp;            /**< The input stamp of a pushed slot. */
    const unsigned int
        lane_place;   /**< The place of the lane of the pass of the caller, as embed_turnstile_enter returned it. */
    void **const job; /**< The job on success [BORROWS], and NULL on failure. */
    embed_word *const found_stamp; /**< The stamp that the compare found in the slot [BORROWS], with the reserved bit
                                      set where the job pointer failed its check. */
} EmbedTicketRingPopCfg;

EMBED_INLINE embed_bool embed_ticket_ring_pop(const EmbedTicketRingPopCfg *args)
{
    EmbedTicketRingSlot *const slot =
        EMBED_CALL(embed_ticket_ring_slot, EmbedTicketRingSlotCfg, args->ring, args->stamp);
    const embed_word current_stamp = EMBED_CALL(embed_atomic_word_load, EmbedAtomicWordLoadCfg, &slot->stamp);
    const embed_word pushed_stamp = EMBED_CALL(embed_ticket_ring_expected_stamp, EmbedTicketRingExpectedStampCfg,
                                               args->stamp, EMBED_TICKET_GRANTED_BIT | EMBED_TICKET_PUSHED_BIT);
    // Explicit cast converts the state test, check bits aside, to an all-ones or all-zeros mask over the current stamp
    const embed_word valid_mask =
        (embed_word)0u - (embed_word)((current_stamp & ~EMBED_TICKET_CHECK_MASK) == pushed_stamp);
    // Explicit cast converts the lane place to the stamp, and EMBED_TURNSTILE_LANES bounds it at 64
    const embed_word new_stamp =
        current_stamp | EMBED_TICKET_POPPED_BIT | ((embed_word)args->lane_place << EMBED_TICKET_LANE_SHIFT);
    const embed_bool success = EMBED_CALL(
        embed_ticket_ring_transition, EmbedTicketRingTransitionCfg, slot,
        EMBED_CALL(embed_ticket_ring_guarded_stamp, EmbedTicketRingGuardedStampCfg, current_stamp, valid_mask),
        new_stamp, args->found_stamp);

    if (!success)
    {
        *args->job = NULL;
        return EMBED_FALSE;
    }
    return EMBED_CALL(embed_ticket_ring_job_verify, EmbedTicketRingJobVerifyCfg, slot, current_stamp, args->job,
                      args->found_stamp);
}
```

The state sequence of a slot is grant, push, pop, replay, release, one transition each. `embed_ticket_ring_grant` starts from a zero or released word. Then come `embed_ticket_ring_push`, and `embed_ticket_ring_pop` with the lane index of the pass. `embed_ticket_ring_replay` is for a rewind, and the writer calls `embed_ticket_ring_release` after its drain. The push stores the job pointer before its compare-and-swap, which has release semantics. The pop reads it after its own compare-and-swap, which has acquire semantics.

The push also computes a three-bit cyclic redundancy check of the job pointer, the pointer as a polynomial modulo $x^{3} + x + 1$. It stores the check in three flag bits of the new value. The pop and the replay compute it over the pointer they read and compare. A pop can succeed in its compare while its job pointer fails the check. That pop returns no job and marks the reserved bit in the value it reports. Thus no caller runs a corrupted job.

No slot word ever holds the reserved bit, so a caller can tell the fault from contention. The check is a fold by shifts that are multiples of seven, since $x^{7} \equiv 1$, and a three-bit remainder. The fold takes four shifts on a pointer of 64 bits, three on a pointer of 32 bits and two on a pointer of 16 bits. `EMBED_TICKET_JOB_CHECK` turns it off. The shift is at max `EMBED_TICKET_RING_SHIFT_MAX`, the ticket width less one: 31 on a word of 64 bits and 11 on a word of 32 bits. So the mask never reaches the flag field.

### 2.3 The turnstile

A set of turnstiles is `EmbedTurnstiles`. It holds `EMBED_TURNSTILE_LANES` lanes, an open count `top_open_lane` and a queue word `queue_length`. The lane count is 64 by default on a CPU host and on a CUDA device, and 4 on a microcontroller, and a build can set 1 to 64. The open count holds the number of open lanes less one. The queue word counts the workers that found every open lane busy. A set of zeros is at rest with one lane open.

An **entry** by a worker at address $a$ reads the open count $n$ and starts at lane $(a \gg 6) \bmod n$. It tries a fetch-or of the busy bit on each lane in turn. The fetch-or takes the lane where the old value has busy clear. Where the old value has busy set, the fetch-or changed nothing, and the entry spills to the next lane modulo $n$.

Where every open lane was busy, the worker adds one to the queue word and tries to grow the manifold. The growth is a compare-and-swap on lane $n$ from free or from closed to busy. Then it does a compare-and-swap of `top_open_lane` from $n - 1$ to $n$.

A growth that lands gives the worker lane $n$ as its pass. A growth that fails backs off (Section 2.5) and tries again. On its way out of the entry, a worker that was in the queue subtracts one from the queue word. The entry ends with a sequentially consistent fence.

A **leave** on lane $k$ is one fetch-add of `EMBED_TURNSTILE_GENERATION_UNIT - EMBED_TURNSTILE_BUSY_BIT`, which clears busy and adds one to the generation in a single indivisible step. Where the old value had the sleeper bit, the leave clears that bit with a fetch-and and wakes every thread asleep on the word. Where $k$ was the top open lane, the leave contracts the manifold. It does so while the queue word reads zero, more than one lane is open and no pass holds the top lane. A contraction claims the top lane with the same fetch-or an entry uses, swaps `top_open_lane` down by one, and closes the lane with a fetch-add of `EMBED_TURNSTILE_GENERATION_UNIT + EMBED_TURNSTILE_CLOSED_BIT`. The chain of contractions after one leave is the _cascade_.

A **drain** by a writer runs after the writer swaps a published pointer. It issues a sequentially consistent fence, reads the open count, and reads each open lane once into a snapshot. Then it waits on each lane whose snapshot has busy set and closed clear. The wait goes on until busy reads clear or the generation differs from the snapshot.

A pass can begin before the fence of the drain and still hold a lane at the fence. Each such pass is below the open count that the drain reads (Theorem 3.3), so the snapshot covers every such pass. The generation makes each wait end at the end of the pass that the snapshot saw. A later pass on the same lane does not end the wait.

### 2.4 Memory ordering

`EMBED_ATOMIC_ARM` in the compiler directives selects one of four arms, and the atomics header builds on it. On the C11 arm, a load is `memory_order_acquire`, a store is `memory_order_release`, every read-modify-write is `memory_order_acq_rel`, and the fence `EMBED_ATOMIC_ORDERED()` is `atomic_thread_fence(memory_order_seq_cst)`. The GCC and clang builtin arm uses the same orders through `__atomic_*`. The MSVC arm uses the interlocked intrinsics, which are full barriers on x86 and x64, and a full barrier for the fence. The CUDA arm uses the device atomics and `__threadfence()`.

The ordering argument of the architecture is two fences. The entry of a worker ends with a fence after its fetch-or claims a lane, before the pass reads any data of the published pointer. The drain of a writer begins with a fence after the writer swapped the pointer, before the drain reads the open count and the lanes.

Both fences are sequentially consistent, so every execution has one of two orders. In the first, the claim of the worker comes before the fence of the drain. Then the drain reads the lane as busy and waits for the leave of that pass. In the second, the fence of the drain comes before the claim. Then the worker reads the new pointer.

The stamp word itself orders the job pointer. The push stores the job pointer and then performs its compare-and-swap, which has release semantics. The pop performs its compare-and-swap, which has acquire semantics, and then loads the job pointer. A pop that succeeds read the pushed word, so it synchronizes with the push and reads its job pointer.

The drain orders the writer's release against the passes. A writer can observe the popped bit, drain, and release. That writer knows that the pass of that pop ended before the release, because that pass began before the fence of the drain.

GenMC checks this argument on the whole clients. Section 3.7 names the five memory models under which GenMC exhausts the executions of the drain and the resize clients. The C11 model is among them [RC11](#src:RC11). `RC11.lean` proves the two fences of the argument in Lean, on the patterns alone (Section 3.14).

### 2.5 The sleep and the futex contract

A worker that cannot grow the manifold, and a drain that waits on a held lane, back off on the lane word. The backoff retains two locals, the nanosecond at its start and an exponent $k$, and no shared word holds a time. Inside the first unit of $2^{u}$ nanoseconds, with $u$ as `EMBED_TURNSTILE_UNIT_SHIFT`, a step is a processor pause and no call.

From one unit on, a step sets the sleeper bit with a fetch-or. Then it calls the wait of the host on the lane word for at max $2^{u+k}$ nanoseconds. Then $k$ rises by one to at max `EMBED_TURNSTILE_EXPONENT_MAX`. That limit is 20 on a word of 32 or 64 bits and 5 on a word of 16 bits. The start, the clock and the limit are machine words, `embed_word`. The clock rolls at the width of the word, and the backoff takes the difference of two reads, which is correct across the roll.

The host supplies three functions, and the headers declare them without a definition:

```
int embed_word_wait(const EmbedWordWaitCfg *args);
void embed_word_wake(const EmbedWordWakeCfg *args);
embed_word embed_clock_ns(void);
```

The contract of the wait is the futex contract [futex](#src:futex). The compare of the word against `old_value` and the sleep are one step with respect to every wake on the word. A wake ends each sleep on the word. The test host implements it on the Linux futex, on `WaitOnAddress` on Windows, on `__ulock_wait` on macOS, and as a timed sleep elsewhere.

The futex compares 32 bits. On a little-endian host those are the whole lane word of 32 bits, or the low half of a lane word of 64 bits. Those bits hold the three state bits and the low bits of the generation, and every leave, close and takeover changes them (Theorem 3.1, `changes_futex_bits`). A build that defines none of the three functions fails at the link, and the error names them.

## 3. Formal verification in Lean 4

The Lean project is `theory/embedded_types`. It builds with Lean `v4.35.0`, and the proofs workflow fails where any theorem closes with `sorry`.

The bit-level theorems state their claims on `BitVec` at each width that the C admits, and `bv_decide` closes them. `bv_decide` checks the statement on every value of each width through a SAT solver with a verified certificate checker. Induction over an inductive `Reach` relation closes the transition-system theorems. This section lists the definitions and the theorems as the files state them.

### 3.1 The lane word (`Manifold/LaneWord.lean`)

The operations of the C are definitions on `BitVec w`:

```
def busy (w : Nat) : BitVec w := 1
def closed (w : Nat) : BitVec w := 2
def sleeper (w : Nat) : BitVec w := 4
def unit (w : Nat) : BitVec w := 8
def generation {w : Nat} (x : BitVec w) : BitVec w := x >>> 3
def entered {w : Nat} (x : BitVec w) : BitVec w := x ||| busy w
def takes {w : Nat} (x : BitVec w) : Bool := x &&& busy w == 0
def left {w : Nat} (x : BitVec w) : BitVec w := x + (unit w - busy w)
def shut {w : Nat} (x : BitVec w) : BitVec w := x + (unit w + closed w)
def takenOver {w : Nat} (x : BitVec w) : BitVec w := x + (unit w - closed w)
def flagged {w : Nat} (x : BitVec w) : BitVec w := x ||| sleeper w
def unflagged {w : Nat} (x : BitVec w) : BitVec w := x &&& ~~~(sleeper w)
def low {w : Nat} (x : BitVec w) : BitVec w := x &&& 0xFFFFFFFF
```

The lane word is an `embed_atomic_word`: 64 bits on a word of 64 bits, and 32 bits below it. Each theorem below holds on both widths.

- `entry_takes`: $\forall x,\; x \land 1 = 0 \Rightarrow \mathrm{entered}(x) = x + \mathrm{busy} \;\land\; \mathrm{entered}(x) \land \neg\mathrm{busy} = x$. An entry on a free word sets exactly the busy bit and leaves every other field, the generation among them, as it was.
- `entry_refused`: $\forall x,\; x \land 1 = 1 \Rightarrow \mathrm{entered}(x) = x \land \neg\mathrm{takes}(x)$. An entry on a busy word changes nothing.
- `leave`: a leave on a word with busy set clears busy, retains the closed and sleeper bits, and adds one to the generation.
- `close`: a close on a word with busy set and closed clear sets closed, retains busy and the sleeper bit, and adds one to the generation.
- `takeover`: a takeover on a word with both bits set leaves the two low bits at busy alone. It retains the sleeper bit, and adds one to the generation.
- `changes_futex_bits`: $\forall x,\; (x \land 1 = 1 \Rightarrow \mathrm{low}(\mathrm{left}(x)) \neq \mathrm{low}(x)) \land (x \land 3 = 1 \Rightarrow \mathrm{low}(\mathrm{shut}(x)) \neq \mathrm{low}(x)) \land (x \land 3 = 3 \Rightarrow \mathrm{low}(\mathrm{takenOver}(x)) \neq \mathrm{low}(x))$. Every operation that ends a hold, applied to a word in the state it applies to, changes the 32 bits that the futex compares.
- `sleeper_not_over` and `end_over`: the sleeper bit alone does not make a snapshot read as over, and a leave does.
- `pass`: $\forall x,\; x \land 1 = 0 \Rightarrow \mathrm{left}(\mathrm{entered}(x)) = x + \mathrm{unit} \land \mathrm{left}(\mathrm{entered}(x)) \land 1 = 0$. One pass adds exactly one unit to the word and returns the lane free.
- `roll`: $\forall x,\; x + \mathrm{unit} \cdot 2^{w-3} = x$. The generation rolls after $2^{w-3}$ counts: $2^{61}$ at 64 bits and $2^{29}$ at 32 bits.
- `classes` and `class_two_never`: the two low bits give the three lane states of `Open.lean` (free, held, closed), and no operation reaches the fourth class, closed with busy clear.

Theorem 1 below is the conjunction that the architecture needs from this file: **a lane word is exclusive**. Where a worker's fetch-or returns a value with busy clear, no other fetch-or returned busy clear between that worker's entry and its leave. `entry_refused` holds for every intermediate value, and `leave` is the only operation that clears busy on a held lane. This is a property of the atomic read-modify-write on one word, which the target guarantees (Axiom A1) and the Lean file states per operation.

### 3.2 The open count and the manifold (`Manifold/Open.lean`)

The manifold is a state with an open count `count`, a high-water mark `high`, and a lane function:

```
inductive Lane where
  | free | pass | held | sealing | closed
  | growing (fromClosed : Bool)

structure State where
  count : Nat
  high : Nat
  lane : Nat → Lane
```

`Step max` is an inductive relation with one constructor for each atomic operation of the C. They are the fetch-or of an entry and the fetch-add of a leave. They are the fetch-or of a contraction, and its swap of the open count that lands or fails. They are the fetch-add that closes a sealing lane, and the compare-and-swap of a growth from free or from closed. Last is the swap of the open count that lands or fails.

Other steps can come between any two of them. `Reach max` is the reflexive-transitive closure from `rest`, the set of zeros.

The file proves an invariant `Inv max s` for every reachable state, and from it:

- `start_in_range`, `start_shift`: $\forall a\, n,\; 0 < n \Rightarrow (a \gg 6) \bmod n < n$, and the C expression `(address >> 6) % n` is that start.
- `spill_lane`, `spill_reaches`: the next lane of the C is 0 after the top, and else the lane above. It visits $(f + j) \bmod n$ at step $j$, so a spill from any start reaches each lane below $n$ within $n$ steps.
- `cascade_bounded`: $\forall c,\; 1 \le c \Rightarrow 1 \le \mathrm{cascade}(c) \le c$. The cascade of contractions after a leave ends within $c - 1$ steps and never closes the last lane.
- `passes_below_open` (**Theorem 3.3**): for every reachable state $s$,
  $$(\forall l,\; s.\mathrm{lane}(l) = \mathrm{pass} \Rightarrow l < s.\mathrm{count}) \;\land\; (\forall l,\; s.\mathrm{lane}(l) = \mathrm{held} \Rightarrow l < s.\mathrm{count}),$$
  $$(\forall l,\; s.\mathrm{lane}(l) = \mathrm{closed} \Rightarrow s.\mathrm{count} \le l) \;\land\; 1 \le s.\mathrm{count} \le \mathrm{max}.$$

Theorem 3.3 makes the snapshot of the drain complete. The drain reads the open count after its fence, and every lane that a pass can hold is below that value.

### 3.3 The queue word (`Manifold/Queue.lean`)

The queue word counts the workers between their addition and their subtraction. `queue_counts` proves $s.\mathrm{word} = s.\mathrm{waiting} \land 0 \le s.\mathrm{word}$ for every reachable state. `empty_at_zero` proves that a word read at or below zero has no worker in the queue. That is the condition under which a leave contracts. `entry_balanced` proves that the entry of the C, with its local flag `queued`, adds at max once and subtracts only its own addition. Thus an entry that takes a lane leaves the queue word as it found it.

### 3.4 The drain and the sleeps (`Manifold/Drain.lean`, `Manifold/Wake.lean`)

The drain file models one lane with a holder, an ended set, and the busy, closed and generation fields. Its invariant is that a holder implies busy set and closed clear, and closed implies busy. The theorems:

- `held_until_end`: start from a state where pass $p$ holds the lane. Each later state has $p$ in the lane with busy set, closed clear and the same generation, or $p$ is at its end.
- `over_means_ended`: a drain that read $p$ in the lane and later reads the lane over, where $\mathrm{over}(\mathit{snapshot}, \mathit{now}) = \neg \mathit{now}.\mathrm{busy} \lor \mathit{now}.\mathrm{generation} \neq \mathit{snapshot}.\mathrm{generation}$, saw $p$ end.
- `drain_lane_complete`: let $p$ be the holder at the fence of the drain, and $t$ a later read. Let $u$ be a read at which $t$ was free or closed, or $\mathrm{over}(t, u)$. Then the pass $p$ is at its end at $u$.
- `enter_word`, `leave_word`, `close_word`, `release_word`, `takeover_word` and `sleeper_word`: `ofWord` reads a lane state from a lane word of 32 or 64 bits. Each operation of `LaneWord.lean` on the word is the step of the drain file on that state. By `over_word`, the test of the drain on those states is the test on the words.

The generation of the drain file is the field of the lane word, and it rolls at the width of that field. That is $2^{29}$ values on a word of 32 bits. The theorems hold with the roll, because no step counts the generation while a pass holds the lane. A roll back to the value that the drain read only keeps the drain on the lane until the next end.

With Theorem 3.3, the loop of the drain over the open lanes ends with every pass of the fence at its end. This is the correctness of the drain as a grace period in the sense of read-copy update [RCU](#src:RCU). After the drain returns, no pass that began before the fence can still read the old pointer.

The wake file models the sleeper bit, a pending clear and an owed wake. Its theorem `no_lost_wake` looks at every reachable state and a thread asleep on a value $t$. The word is still at $t$ with busy set, or a fetch-add owes the thread a clear and a wake, or the wake is out. So no state has a sleeper asleep on a word that moved with no wake owed or out. The theorem is safety. It does not prove that the clear that a fetch-add owes runs: that clear is the next step of the thread that did the fetch-add, and the wake file does not hold that thread. `Compose.lean` holds it, and proves the clear under weak fairness (below). The theorem rests on the futex contract (Axiom A2): the compare and the sleep of the host are one step with respect to the wake.

The start of each sleep clears the mark of the wake that is out, so the third case is a wake after that sleep. A thread can sleep again after a wake. The model has one sleeper. The wake of the host wakes every thread asleep on the word, and the fetch-or of another sleeper is a step of the model. So each sleeper gets the theorem. The C clears the bit after a fetch-add that saw it, and after a growth that took a word with it, and a wake follows each clear. The model takes a clear only where a fetch-add saw the bit or the word has it. A clear in any other state finds the bit clear and no wake owed, and the model leaves it out.

**The manifold as one model (`Manifold/Compose.lean`).** The files above each model one word. `Compose.lean` puts them in one state: the lanes and the open count of `Open.lean`, the queue word of `Queue.lean`, and the word and the sleeper of one watched lane from `Wake.lean`. Each lane also has its state of `Drain.lean`, and each pass takes a new id from a count. The state also holds a state of `Integrated.lean` (Section 3.12), the ring, with each pass by its id as a worker of that file. Each of $k$ workers has a place in the C. Each step of a worker is one atomic operation of the entry or the leave: a try of the spill, the addition to the queue, the two compare-and-swaps of a growth, the fetch-add of the leave, the reads of the open count and the queue word, and the claim, the swap and the close of a contraction.

- `step_open`, `step_queue` and `step_wake`: each step is a step of each of the three models, or leaves that model as it was. So `reach_open`, `reach_queue` and `reach_wake` project each reachable state to a reachable state of each model, and each theorem of the three files holds in the composition.
- `holders_apart` and `holder_agrees`: two workers that hold one lane are one worker, and each worker holds its lane in the state that its place names. A pass, a growth and a contraction each hold the lane that they take.
- `pass_below_open`: each worker in a pass holds a lane below the open count.
- `queue_counts_workers` and `empty_read_no_worker`: the queue word is the count of the workers in the queue, so a leave that reads 0 finds no worker in the queue at that read.
- `watched_busy` and `no_lost_wake`: the busy bit of the watched word is set where the lane is not free. A sleeper asleep on the lane has a wake owed or out, or the word is still its value and the lane is not free.
- `pending_owed`, `pending_cleared` and `moved_word_woken`: the worker whose fetch-add saw the sleeper bit goes to a place whose one step is the clear and the wake, and it stays there until it takes that step. The sleepers take the steps of `Wake.SleeperStep`, and `Wake.lean` proves that each of them keeps the mark of a fetch-add and sets at most the bit. A run is weakly fair for the clear where each worker in that place takes its step at some later state. In such a run, a fetch-add that saw the bit ends in a clear with the wake out, and a sleeper asleep on a word that moved has the wake out at that state or at a later one. No theorem proves that a pass or a leave ends.
- `step_drain`, `drain_follows` and `drain_sees_end`: each step is a step of `Drain.lean` on each lane, or leaves that lane as it was. So between two states of the whole, each lane follows in `Drain.lean`, and `drain_lane_complete` holds on each lane with the growths, the contractions and the sleeps as steps between the fence of the drain, its read and the end of its wait.
- `step_ring` and `reach_ring`: the grant, the push, the pop, the replay, the release and the kill are the steps of `Integrated.PassStep`, and they change only the ring. An entry and a growth are the entry of `Integrated.lean` on the ring. A leave is its leave, or its free where the supervisor killed the pass. So each step is a step of `Integrated.lean` on the ring, or leaves the ring as it was. The ring of each reachable state is a reachable state of `Integrated.lean`, and each theorem of Section 3.12 holds of it. `ring_follows` carries the theorems over later states.
- `pass_in_ring` and `ring_in_pass`: a worker in a pass on a lane is a pass of the ring on that lane, live or killed, by the id that the lane records. A pass of the ring on a lane is the pass that the lane records, and the lane is in a pass.
- `contraction_reachable`: the steps reach a state where a worker grew the manifold, left it and closed the lane again, while another worker holds a pass. The lane of the drain records the end of the first pass.
- `free_reachable`: the steps reach a state where a pass popped a slot, the supervisor killed it, and the free ended its pass.

### 3.5 The backoff (`Manifold/Backoff.lean`)

The shift of the C moves one left by the unit shift plus the exponent. `shift_defined` proves that this shift is below the width of the word for every exponent the C reaches. Thus the C has a defined result. `limit_below_infinite` proves that each limit is below `EMBED_WAIT_INFINITE`. `limit_fits` bounds every wait at $2^{30}$ nanoseconds. The CBMC harness `backoff_prove.c` checks the ceiling of each target on the C: $2^{30}$ nanoseconds on a CPU host, $2^{15}$ on a word of 16 bits and $2^{20}$ on a device.

`elapsed_rolls` and `elapsed_true` prove that the difference of two reads of the clock is the true time wherever that time is below one roll. `no_call_in_unit` and `wait_from_unit` prove that a step inside the first unit makes no call and a step from one unit on waits with the limit of $k$. The CBMC harness `host_wait_prove.c` checks each host conversion of `test/support/host_wait_units.h` on each limit up to $2^{30}$ ns. The timespec gives back the limit. The microseconds and the milliseconds round it up, and no bit of the count is cut. `update_is_next` proves that the branchless increment `exponent += (exponent < EMBED_TURNSTILE_EXPONENT_MAX)` is the function `nextK`.

### 3.6 The ticket ring (`TicketRing.lean`)

The stamp and the place are definitions on `BitVec` and on `Nat`:

```
def stampValue (t epoch ticket : Nat) : Nat := epoch * 2 ^ (t + 16) + ticket
def stamp (w t : Nat) (epoch ticket : BitVec w) : BitVec w :=
  ((epoch &&& Flags.epochMask w t) <<< (t + 16)) ||| (ticket &&& Flags.ticketMask w t)
def ticketOf (w t : Nat) (s : BitVec w) : BitVec w := s &&& Flags.ticketMask w t
def epochOf (t : Nat) (s : BitVec w) : BitVec w := s >>> (t + 16)
def place (shift ticket : Nat) : Nat := ticket % 2 ^ shift
```

**Theorem 1 (non-aliasing).** Take a word of any width $n = h + 16 + b$, an epoch $e < 2^{h}$ and a ticket $t < 2^{b}$. Then `stamp_value_ticket`, `stamp_value_epoch`, `stamp_value_fits` and `stamp_value_injective` state

$$\mathrm{stamp}(e, t) \bmod 2^{b} = t \;\land\; \lfloor \mathrm{stamp}(e, t) / 2^{b+16} \rfloor = e \;\land\; \mathrm{stamp}(e, t) < 2^{n},$$
$$\forall e_1\, t_1\, e_2\, t_2,\; \mathrm{stamp}(e_1, t_1) = \mathrm{stamp}(e_2, t_2) \Rightarrow e_1 = e_2 \land t_1 = t_2.$$

On each row of the C, `stamp_is_value` proves that the stamp word is that number, and `stamp_ticket`, `stamp_epoch`, `stamp_flags_clear` and `stamp_injective` state the same facts on the word. Each field keeps only its own bits, so a wide epoch or ticket sets no flag bit.

The theorems `place_lt`, `place_wrap`, `place_roll`, `place_mask` and `window_distinct` state

$$\forall s\, t,\; \mathrm{place}(s, t) < 2^{s},$$
$$\forall s\, t,\; \mathrm{place}(s, t + 2^{s}) = \mathrm{place}(s, t),$$
$$\forall b\, s\, t,\; s \le b \Rightarrow \mathrm{place}(s, t \bmod 2^{b}) = \mathrm{place}(s, t),$$
$$\forall s\, t,\; t \land (2^{s} - 1) = \mathrm{place}(s, t),$$
$$\forall s\, t_1\, t_2,\; t_1 < t_2 \land t_2 - t_1 < 2^{s} \Rightarrow \mathrm{place}(s, t_1) \neq \mathrm{place}(s, t_2).$$

The last of these is the non-aliasing theorem: two tickets fewer than $2^{s}$ apart are at places of their own. The ring itself is a function from places to slots, and the pushes of a list are a fold:

```
def push (shift : Nat) (r : Ring) (ticket job : Nat) : Ring :=
  fun p => if p = place shift ticket then ⟨ticket, job⟩ else r p
def pop (shift : Nat) (r : Ring) (ticket : Nat) : Slot := r (place shift ticket)
def pushes (shift : Nat) (r : Ring) : List (Nat × Nat) → Ring
  | [] => r
  | (t, j) :: rest => pushes shift (push shift r t j) rest
```

`pop_push` proves $\mathrm{pop}(\mathrm{push}(r, t, j), t) = \langle t, j \rangle$, `pop_push_other` proves that a push at another place leaves a pop as it was, and `pop_pushes` proves

$$\forall l\, t\, j,\; (t, j) \in l \;\land\; \mathrm{Pairwise}_{\neq}(l) \Rightarrow \mathrm{pop}(\mathrm{pushes}(r, l), t) = \langle t, j \rangle,$$

where $\mathrm{Pairwise}_{\neq}(l)$ states that any two members of $l$ have tickets at distinct places.

**Theorem 2 (schedule confluence of a window).** `pop_pushes` quantifies over every list $l$ whose tickets are at distinct places, and puts no condition on the order of $l$. Any two interleavings of the pushes of one window are two such lists with the same members. The theorem gives the same pop for every ticket of the window under both. The ring state after a window is therefore a function of the set of pushes and not of their schedule. Every schedule projects to the same ring, and that is the confluence the architecture claims.

Two pushes to one place do not occur, because the grantor retains the depth of the ring below $2^{s}$ (Axiom A3). A pop never interleaves with the push of its own ticket. The turnstile retains each inside a pass, and the drain of the producer orders the two (Section 2.4).

**Theorem 3 (bounded rewind).** A rewind of $k$ tickets from a current ticket $c$ is one pop at $\mathrm{stamp}(e, c - k)$, and the artifact needs no second operation for it. For $k < 2^{s}$, `window_distinct` puts $c - k$ at a place of its own among the live tickets. `place_wrap` and `place_roll` make the place the same across the wrap of the ring and the roll of the ticket at its width. `pop_pushes` gives the pop the job that the push of $c - k$ wrote. The pop is $O(1)$: one shift, one mask, two loads.

The echoed stamp confirms the rewind landed, by `stamp_injective`. A ticket outside the window can overwrite a slot, and then the slot carries that ticket's stamp and not $c - k$. The retention window $W$ is $2^{s}$ by `place_lt`. An undo over the window is the same pop applied $k$ times, each one an instance of `pop_pushes`.

**Theorem 4 (single-event upset containment).** `place_lt` holds for every natural number $t$, with no hypothesis on $t$. A single-event upset can flip any bit of the ticket field of a stamp. That stamp still indexes a slot below $2^{s}$, because the mask of the C is the modulus (`place_mask`). The slot access is therefore in bounds for every value of the stamp word, flipped or not.

Detection is the read-back and the claim, Section 3.9. `flip_changes` proves that any nonzero mask changes a stamp. Thus a flip in the stamp field of a slot always fails the compare against the stamp the consumer holds. A flip in the consumer's own ticket can land on the live slot of another ticket. `collision_detected` proves that this flip collides with that ticket's owner at the claim, and one of the two fails.

`pop_stamp_free_of_job` proves that the stamp of a pop does not depend on the job. The job pointer has its own three-bit check in the stamp, Section 3.10. Thus a single-bit flip there, or an adjacent double, fails the read, and no caller runs the job.

### 3.7 Model checks (`test/prove`)

Five GenMC clients run under the sequentially consistent, TSO, RC11, IMM and ARMv8 models. GenMC exhausts every execution the model allows. It reports a failed assertion, a data race or a liveness violation. The host of the clients gives each word a count of wakes of its own, as a futex does, and each thread a clock of its own.

The ticket ring client grants and pushes one slot. Then it runs two workers that pop the same stamp inside passes, while a writer drains and releases. The two workers collide as the owner and a worker with a flipped ticket do. The client asserts four facts:

- exactly one pop succeeds and reads the job the push stored
- the failed pop finds the popped bit
- the release succeeds only after a pop did
- the final word carries the flags of the sequence, the lane index of the pop, and the fields of the stamp

The drain client runs two workers through a set of one lane on one start lane. Meanwhile a writer swaps a published word and drains. The second worker finds the lane busy and grows the set. The client asserts three facts:

- a worker that reads the old word reads it before the writer releases it
- no thread stays asleep with no wake to come
- each lane is free or closed at the end

The resize client runs two workers through two passes each, so each growth races each contraction. The client asserts two facts:

- each pass holds a lane below the open count
- at the end, each lane below the open count is free

The resize drain client runs one worker through two passes and one worker through one pass while a writer drains. The second pass of the first worker races the growth and the contraction of the second worker, while the drain reads the lanes. The client asserts the facts of the resize client, and that the drain ends.

The atomics client runs one writer and one reader for each operation that writes a word: the store, the exchange, the compare-and-swap, the fetch-add, the fetch-or and the fetch-and. The writer writes a plain word, then signals with the operation on a flag. The reader does the same operation on the flag, and the reader of the store uses the load. The turnstile calls no store and no exchange. It reaches the fetch-or only with a fence after it, or on one word alone. So this client holds the order of each operation by itself. The client asserts that a reader that finds the signal reads the plain word as its writer wrote it.

A client that passes under one model and fails under another names the order that the code needs. All five clients pass under all five models.

The mutant arm checks that the clients see each fence and each order of the C11 arm. Each mutant is a copy of `include/` with one change: the fence after the claim of an entry, after a growth or before the read of a drain removed, the read of the open count moved ahead of the fence of the drain, each fence made acquire and release, or the order of one operation made relaxed. GenMC runs the clients on each mutant under RC11, and one client must fail. A client fails on each of the twelve mutants: the drain client on each change to a fence, and the atomics client on each change to an order. So no fence and no order of the C11 arm is one that no client checks.

Seven CBMC harnesses state theorems of the Lean proofs on the C functions: the stamp, the flag matrix, the stored count, the lane word, the backoff, the atomics and the units of the host waits. CBMC checks each assertion on each input that the assumptions of the harness leave, on each word width that the harness names. A second run of each harness asserts that its end is unreachable, and that run must fail. So no harness holds on an empty set of inputs.

The match arm compiles `match_values.c` on five rows: the host, the host with AVX2, x86 with no vector register, and the host with a word of 32 bits and of 16 bits. The program writes the constants of the headers and the results of the C functions on 2000 values of one generator. `MatchValues.lean` writes the same lines from the Lean definitions, and each line must match. So the run fails where a Lean definition no longer gives the value of the C.

### 3.8 Coarse-grained refinement

Every theorem of Sections 3.1 to 3.6 makes its claim over steps that are atomic operations of the C. They are a fetch-or, a fetch-add, a compare-and-swap, and a load after a fence. The consumer of the turnstile does not reason at that grain. It reasons at the grain of a _pass_: an entry, some work, a leave. Theorem 3.3 and `drain_lane_complete` together say that a drain ends with every pass of its fence at its end. That is the one fact a consumer needs: the step "enter, work, leave" is indivisible with respect to the drain.

A consumer therefore takes the pass as its smallest transition. It proves its own invariants by induction over sequences of passes and drains, and it gets the turnstile's proof when it imports it. Section 4 shows a consumer that does exactly this.

### 3.9 The claim of a slot (`Claim.lean`)

A worker acts on a slot only after one read-modify-write on it succeeds. The push is a compare-and-swap from empty to the stamp. The claim is a compare-and-swap from the stamp to the stamp with a consumed mark and the id of the pass. Each succeeds for one caller and fails for every other, which is the contract of `cas` in `Atomic.lean`. The CBMC harness `atomic_prove.c` checks that contract on the compare-and-swap of each width. The model is a slot with three states and two operations:

```
inductive Slot where
  | empty
  | pushed (stamp : Nat)
  | consumed (stamp : Nat) (pass : Nat)

def push (slot : Slot) (stamp : Nat) : Slot × Bool :=
  match slot with
  | .empty => (.pushed stamp, true)
  | _ => (slot, false)

def claim (slot : Slot) (stamp pass : Nat) : Slot × Bool :=
  match slot with
  | .pushed t => if t = stamp then (.consumed stamp pass, true) else (slot, false)
  | _ => (slot, false)
```

The theorems:

- `flip_changes` and `bit_flip_changes`: $\forall x\, m,\; m \neq 0 \Rightarrow x \oplus m \neq x$, and $\forall x\, i,\; i < n \Rightarrow x \oplus 2^{i} \neq x$ on the word of $n$ bits of each row, by `bv_decide`. Any flip in a stamp field fails the stamp compare.
- `pop_stamp_free_of_job`: the stamp that a pop returns is the same after any change to any job in the ring.
- `push_once`, `claim_pushed`, `claim_other_fails`, `claim_once`: a push lands on an empty slot alone. A claim with the stamp of a pushed slot lands, and a claim with another stamp fails. After one claim lands, no claim lands.
- `claims_at_max_one`: $\forall \mathit{slot}\, l,\; \mathrm{count}(\mathrm{claims}(\mathit{slot}, l)) \le 1$. Any sequence of claims on one slot lands at max once, so no job runs twice.
- `collision_detected`: with $c_1 = \mathrm{claim}(\mathrm{pushed}(s), s, p)$ and $c_2 = \mathrm{claim}(c_1.\mathrm{slot}, s, q)$, $\forall s\, p\, q,\; c_1.\mathrm{landed} \land \neg\, c_2.\mathrm{landed}$. The owner of a ticket and a worker whose flipped ticket landed on the same slot collide; the second claim fails and raises the fault.
- `claim_in_pass` and `claim_drained`: a claim step is a step of a combined state, one lane of `Drain.lean` and one slot. The step exists only where the lane's holder is the pass that claims. So a consumed slot names a pass that held the lane at the claim, and `over_means_ended` applies to that pass. A drain that read the lane held then waits until the claimant's pass ends.
- `drain_waits_while_held`: $\forall s\, u\, p,\; \mathrm{Inv}(s) \land s.\mathrm{holder} = p \land \mathrm{Follows}(s, u) \land \neg u.\mathrm{ended}(p) \Rightarrow \neg\,\mathrm{over}(s, u)$. The drain never reads a lane over while the pass it read there has not ended. This is the liveness condition of the drain stated as a theorem: the drain terminates exactly when every pass of its fence terminates.

The claim binds the identity to the gate. The lane that a worker holds is the one its constant address selected, `entry_takes` gives that lane one holder, and the claim step requires that holder. A flipped worker therefore claims from inside its own pass, on its own lane. Its collision with the owner is a collision of two claims on one slot, which `claim_once` resolves to one success.

The C runs this protocol. Every transition of `embed_ticket_ring.h` is the compare-and-swap of Section 2.2, and the pop writes the lane index into the word. The abstract `claim` of this file is the pop transition with the lane as the pass id.

### 3.10 The flag matrix (`Flags.lean`)

The flag field is the slot state machine, and `Flags.lean` is its matrix. Every cell is a `bv_decide` theorem over the word of each row, 32 and 64 bits, with $b$ the ticket width of the row:

- `set_retains_fields`, `set_retains_others`: a transition preserves the ticket, the epoch, and every other flag bit. $\forall x\, f,\; f \land \mathrm{flagMask} = f \Rightarrow \mathrm{fields}(x \lor f) = \mathrm{fields}(x)$.
- `set_once`: $\forall x\, f,\; f \neq 0 \land x \land f = 0 \Rightarrow x \lor f \neq x$. The word after a transition differs from the word before, so the compare-and-swap that expects the word before succeeds exactly once, and a repeat fails.
- `states_distinct`, `states_retain_fields`: the five state words granted, pushed, popped, replayed, released are pairwise distinct along the sequence and each preserves the fields of the stamp.
- `independent`: two flag bits set in either order give one word, and each stays set. Sixteen flags are sixteen independent one-success gates on one word.
- `lane_recorded`: $\forall s\, l,\; l < 128 \Rightarrow (\mathrm{statePopped}(s, l) \land \mathrm{laneMask}) \gg (b + 8) = l$. The lane index of the pop is recoverable from the popped word.
- `corruption_refuses`: $\forall x\, m,\; m \neq 0 \Rightarrow x \oplus m \neq x$. Any bit flip in a slot word fails the next transition.
- `states_reserved_clear`, `invalid_input_refuses`, `valid_input_expects`: no state word has the reserved bit. An input stamp with a flag bit set expects a value with the reserved bit, so its transition fails on every state word. An input stamp with a clear flag field expects exactly the stamp with the prior flags. So a flip in any bit of a held stamp fails the transition. A flip in the ticket or the epoch expects another stamp's word, and a flip in the flag field expects the reserved bit.
- `guarded_refuses`: a transition can read the current value first and fail its state test. It then expects the current value with the reserved bit inverted. That value differs from every current value, the zero word of an empty slot among them. The pop, the replay and the release have this form. The caller does not know the lane and check bits of the current value in advance.

- `job_flip_changes_check`: on a pointer of $p$ bits, $p \in \{16, 32, 64\}$, $\forall j\, i,\; i < p \Rightarrow \mathrm{check}(j \oplus 2^{i}) \neq \mathrm{check}(j)$, where $\mathrm{check}$ is the three-bit cyclic redundancy check of the C, the pointer as a polynomial modulo $x^{3} + x + 1$. `job_double_flip`: $\forall j\, i\, d,\; 0 < d \land i + d < p \Rightarrow (\mathrm{check}(j \oplus 2^{i} \oplus 2^{i+d}) \neq \mathrm{check}(j) \iff d \bmod 7 \neq 0)$. The check detects a double-bit error exactly where the two places are not a multiple of seven apart. That covers every adjacent multi-cell upset. `check_recorded`: the pushed and the popped words carry the check the push stored, where the pop reads it.

Theorem 4 is therefore complete for the whole slot:

- a flip in the slot word fails the next transition on it (`corruption_refuses`)
- a flip in a held stamp fails every transition from it (`invalid_input_refuses` with `fields_tell_tickets`)
- a single-bit or adjacent double-bit flip in the job pointer fails the check at the read (`job_flip_changes_check`, `job_double_flip`)

The suite exercises the last two directly. It flips each bit of a held stamp in turn and asserts that the pop fails on every one. It flips each bit of a stored job pointer, and asserts that the pop and the replay refuse the job and mark the reserved bit. It flips every pair of bits, and asserts refusal exactly where the two are not a multiple of seven apart.

### 3.11 The device arm (`Device.lean`)

Under nvcc, one definition of every atomic, turnstile and ring function compiles into the host pass and the device pass. The device pass takes arm 1 of the atomics: `atomicOr`, `atomicAnd`, `atomicAdd`, `atomicExch`, `atomicCAS` and `__threadfence`. `Device.lean` models each primitive as one read-modify-write that returns the old value, and proves that the device arm instantiates every model above with its own constants:

- `or_is_entered`, `or_is_flagged`, `and_is_unflagged`, `add_is_left`, `add_is_shut`: the device fetch-or, fetch-and and fetch-add on a lane word are exactly `entered`, `flagged`, `unflagged`, `left` and `shut` of `LaneWord.lean`. Each returns the old value. Every lane word theorem of Section 3.1 therefore holds on the device.
- `cas_is_cas`: the device compare-and-swap is the `cas` of `Atomic.lean`, so the contract of `cas` holds on the device, and with it every one-success theorem of the claim and the flag matrix. `cas_is_transition` states a flag transition on the device as one `atomicCAS` from the expected value to the new value. `raise_is_cas_loop` states one round of the raise loop on the device as `raiseRound`.
- `lane_is_256`: the lane on a device is 256 bits on every word width. The CBMC harness `backoff_prove.c` runs on a device target. There it checks the unit shift of 0 and the ceiling of a wait, $2^{20}$ ns.

The transition systems of Sections 3.2 to 3.4, 3.9 and 3.12 take each operation as one step and never name an arm. Thus they hold on the device by the instantiation above. What remains for the device is Axiom A1 in its device form. `__threadfence` orders the writes before it ahead of the reads after it at device scope, as the sequentially consistent fence does on the host. The proofs of the host arms rest on the same axiom, and not on a weaker one. The device suite exercises the lane's device arm where a CUDA part is present.

The litmus tests of `test/prove/ptx` check that axiom under the PTX memory model of ISA 7.5, in the cat model of Dat3M. Each test writes the device arm as PTX: a load is `ld.relaxed.sys` (the volatile read) and then `fence.sc.gpu` (the fence of `__threadfence`), a store is the fence and then `st.relaxed.sys`, and each read-modify-write is a relaxed `atom` at device scope between two fences. One test holds each pattern of the turnstile: the entry and the drain, the leave and the drain, the swap of a growth and the drain, and two entries on one lane. The model forbids the outcome of each fenced test. It allows the outcome of each copy with no fence, and of the entry and the drain with `fence.acq_rel.gpu` in place of `fence.sc.gpu`. So the fences forbid the outcomes, and the device arm needs the sequentially consistent fence. The tests take the mapping of a volatile access to a relaxed access at system scope, and of `__threadfence` to `fence.sc.gpu`, from the PTX ISA and the CUDA ABI. They check that mapping under the model, and not the code that nvcc emits.

`LaneWord.lean` also gains `fewer_ends_move`: $\forall x\, n,\; n \neq 0 \land n < 2^{w-3} \Rightarrow \mathrm{generation}(x + n \cdot \mathrm{unit}) \neq \mathrm{generation}(x)$. Fewer passes than the roll always move the generation. Thus the drain's misread of Section 6 needs exactly the roll count of passes between its two reads of one lane, and not one fewer.

### 3.12 The integrated algorithm (`Integrated.lean`)

The proofs above take one brick at a time: a word, a lane, a slot. `Integrated.lean` composes them with the one actor that the bricks do not contain, the supervisor, and proves the whole. The state has three parts:

- every lane word, as the state of `Drain.lean`
- every slot, in the state sequence of `embed_ticket_ring.h`: empty, granted, pushed, popped, replayed or released. A granted slot has a stamp, and a pushed slot also has whether its job pointer passes the check. A popped slot has the lane of the pass that popped and whether the job ran, and a replay and a release retain that record.
- every worker, as idle, in a pass on a lane, dead on a lane it still holds, or gone
- the counter of the grantor, which holds the next ticket

The steps are the nine of the algorithm:

```
inductive Step (n : Nat) : State → State → Prop where
  | enter {s : State} (w l : Nat) (hn : l < n) (hw : s.worker w = .idle) (hl : (s.lane l).busy = false)
      (fresh : (s.lane l).ended w = false) :
      Step n s ((s.setLane l (laneEntered (s.lane l) w)).setWorker w (.inPass l))
  | grant {s : State} (w l at_ : Nat) (hw : s.worker w = .inPass l)
      (hs : s.slot at_ = .empty ∨ ∃ st l' r, s.slot at_ = .released st l' r) :
      Step n s { s.setSlot at_ (.granted s.next) with next := s.next + 1 }
  | push {s : State} (w l at_ stamp : Nat) (intact : Bool) (hw : s.worker w = .inPass l)
      (hs : s.slot at_ = .granted stamp) :
      Step n s (s.setSlot at_ (.pushed stamp intact))
  | pop {s : State} (w l at_ stamp : Nat) (intact : Bool) (hw : s.worker w = .inPass l)
      (hs : s.slot at_ = .pushed stamp intact) :
      Step n s (s.setSlot at_ (.popped stamp l intact))
  | replay {s : State} (w l at_ stamp l' : Nat) (ran : Bool) (hw : s.worker w = .inPass l)
      (hs : s.slot at_ = .popped stamp l' ran) :
      Step n s (s.setSlot at_ (.replayed stamp l' ran))
  | release {s : State} (at_ stamp l : Nat) (ran : Bool)
      (hs : s.slot at_ = .popped stamp l ran ∨ s.slot at_ = .replayed stamp l ran) :
      Step n s (s.setSlot at_ (.released stamp l ran))
  | leave {s : State} (w l : Nat) (hw : s.worker w = .inPass l) :
      Step n s ((s.setLane l (laneLeft (s.lane l) w)).setWorker w .idle)
  | kill {s : State} (w l : Nat) (hw : s.worker w = .inPass l) : Step n s (s.setWorker w (.dead l))
  | free {s : State} (w l : Nat) (hw : s.worker w = .dead l) :
      Step n s ((s.setLane l (laneLeft (s.lane l) w)).setWorker w .gone)
```

The model has $n$ lanes, with `EMBED_TURNSTILE_LANES` as $n$. An entry takes a lane below $n$, as the spill of `Open.lean` does.

The entry and the two leaves are the entry and leave steps of `Drain.lean` on the lane word, by `entered_is_step` and `left_is_step`. Thus every lane of the integrated state gets `held_until_end` and `drain_lane_complete` (`lane_invariant`).

The grant, the push, the pop and the replay each run inside a pass, as the functions `embed_ticket_ring_pass_*` run them. The grant gives the slot the next ticket of the counter, and the counter moves on. The writer releases after its drain. The pop records the lane and sets `ran` to the check, so a job runs only where its pointer passed. The kill leaves the lane word alone, which is what a kill does to hardware state. The free is the supervisor's `embed_turnstile_leave` with the lane index that the popped word recorded.

The file proves an invariant `Inv` for every reachable state. A worker in a pass or dead holds the lane its state names. A lane with a holder has that holder in a pass or dead. A busy lane has a holder, and each lane word satisfies the drain invariant. From it:

- `refused_never_runs`: where a pop gives $\mathrm{ran} = \mathrm{false}$, the push of that slot had a job that failed the check. The pop step is the only step that produces a popped slot, and it copies the check into $\mathrm{ran}$. `single_flip_never_runs` joins it to `job_flip_changes_check`: a single-bit error in the pointer is a failed check, and a failed check never runs.
- `popped_moves` and `replayed_moves`: a popped slot moves on only to its replay or its release, and a replayed slot only to its release. Each keeps its stamp, its lane and its check, so a pop has one replay at max.
- `grant_once`: in each reachable state, the stamps of the slots are below the counter of the grantor and no two slots hold one. So a grantor that counts grants each ticket once, which is that part of Axiom A3 as a theorem.
- `popped_never_pushed_again`: a ticket that a pop took is never granted or pushed again in any later state. So a pop takes the job of each ticket once at max.
- `popped_ticket_never_granted_again`: the counter of the model counts the grants and has no bound, but the word of the C holds only the ticket, the count modulo $2^{t}$. This theorem states the property above on that ticket. It needs two hypotheses: each live stamp is one of the last $2^{t}$ grants, and fewer than $2^{t}$ grants follow the pop. The first is the depth bound of Axiom A3. The epoch of the stamp extends the second from a count of grants to a time.
- `pop_reachable`: the steps reach a popped slot from rest, so the theorems on popped slots hold of reachable states.
- `lane_identifies_worker`: $\forall w\, l,\; s.\mathrm{worker}(w) \in \{\mathrm{inPass}(l), \mathrm{dead}(l)\} \Rightarrow s.\mathrm{lane}(l).\mathrm{holder} = w \;\land\; \forall w',\; s.\mathrm{worker}(w') \in \{\mathrm{inPass}(l), \mathrm{dead}(l)\} \Rightarrow w' = w$. The lane names the worker and no two workers share a lane, which is the telemetry the supervisor reads from a popped word.
- `popped_lane_was_held`: at the pop, the worker that popped held the lane that the popped slot records.
- `free_ends_pass`: after the free of a dead worker on lane $l$, the lane reads free, and the worker is at its end. Also $\mathrm{over}(\mathit{before}, \mathit{after}) = \mathrm{true}$ for the lane word. A drain that read the lane held by the dead worker reads it over. The supervisor can recover from the kill because the slot records the lane index.
- `drain_completes`: where every worker is idle or gone, no lane has a holder and none is busy. Thus a drain reads every lane over and ends.
- `reach_below` and `busy_below_count`: each lane that a worker holds and each busy lane stays below $n$. So each lane that a drain reads over and each lane index that a pop records is below `EMBED_TURNSTILE_LANES`.

This file has no growth and no contraction. `Compose.lean` holds a state of this file, and each of its steps is a step of this file or keeps that state (Section 3.4). So each theorem above holds in the model with the growths, the contractions and the sleeps. The lane words of this file have only the passes. The claim and the close of a contraction are on the lanes of the drain in `Compose.lean`, and `drain_sees_end` holds there.

This is the whole algorithm as deployed. Workers grant, push and pop inside their passes, and the check refuses what it can see. The supervisor kills what misbehaves and frees its lane from the record in the slot. The drain always ends after the supervisor acts. The unbounded parts, how many workers and how long they run, are parameters of the state and never of a theorem.

### 3.13 The configuration of each target (`Config.lean`)

`embed_compiler_directives.h` selects `EMBED_TARGET`, the class of the target, from `EMBED_VECTOR_REGISTER_BITS` and the device pass of CUDA. The device pass of CUDA is a device. Each other target with a vector register is a host, and a target with none is an embedded target. Where the build does not set them, `embed_turnstile.h` selects `EMBED_TURNSTILE_LANES` and `EMBED_TURNSTILE_UNIT_SHIFT` from the class. The two passes of a CUDA build compile one set, so the device takes the lane count of the host. A lane takes one cache line, so 64 lanes take 4 KiB, and an embedded target cannot give that to each set.

| class    | `EMBED_TURNSTILE_LANES` | `EMBED_TURNSTILE_UNIT_SHIFT` |
| -------- | ----------------------- | ---------------------------- |
| host     | 64                      | 10                           |
| device   | 64                      | 0                            |
| embedded | 4                       | 0                            |

`Widths.lean` states the class as `target`, and the selection as `turnstileLanes` and `unitShift`. `target_classes` proves the class of each target. `turnstile_lanes_hold` proves that each arm meets the assertion of `embed_turnstile.h`, from 1 to 64, and the assertion of `embed_ticket_ring.h`, at max 128. `targets_select` proves the table. `Config.lean` puts the values of each target into each model that reads them:

- `open_configured`: the open count of Section 3.2 at the lane count of the target. Each pass and each held lane is below the open count, and the open count is from 1 to the lane count.
- `backoff_configured`: the backoff of Section 3.5 at the unit shift of the target. The shift of the C is below the width of the word, and each limit is below `EMBED_WAIT_INFINITE` and at max $2^{30}$ ns.
- `integrated_configured`: the integrated model of Section 3.12 at the lane count of the target. Each busy lane is below the lane count, and `lane_recorded` of the flag matrix reads the index of that lane back from the popped word.
- `microcontroller_configured`: 4 lanes, an open count at max 4, each busy lane below 4, and a ceiling of $2^{20}$ ns on each wait.

So each theorem of the open count, the backoff, the integrated model and the flag matrix holds with the values that each target builds with.

### 3.14 The memory order of the C11 arm (`RC11.lean`)

The models above take each atomic operation as one step of a sequentially consistent run. `RC11.lean` checks that assumption for the patterns of the turnstile under RC11 [RC11](#src:RC11). Each pattern is a test: two threads of the operations of the C11 arm, with the memory order of that arm, and a bad outcome that no sequentially consistent run gives.

An execution of a test is a graph. Each read takes its value from one write to its location (`rf`), and the writes of each location have a total order with the initial write first (`mo`). `candidates` gives each such graph. `consistent` holds the four axioms of RC11: `hb ; eco?` is irreflexive, no write comes between a read-modify-write and the write that it reads, `psc` is acyclic, and `po ∪ rf` is acyclic. The kernel decides each theorem over each candidate of its test. `valuesExact` checks that each read-modify-write writes the value that its operation gives on each value that it can read. A relaxed access stands for each access that the test does not order. A plain access in a race has no defined behavior in C11, so an outcome that RC11 forbids with the relaxed access is one that the C cannot give either.

- `entry_drain_forbidden`: the fetch-or of an entry, the fence and the read of the pointer, against the store of the pointer, the fence of the drain and its read of the lane. No consistent graph gives the old pointer to the pass and the free lane to the drain. Only `psc` refuses it, through the two fences.
- `entry_drain_acq_rel_allowed` and `entry_drain_unfenced_allowed`: with acquire and release fences, or with no fence, a consistent graph gives that outcome. So the entry and the drain need the sequentially consistent fence.
- `grow_drain_forbidden`, `grow_drain_acq_rel_allowed` and `grow_drain_unfenced_allowed`: the same for the compare-and-swap of a growth on the open count, against the read of the count by the drain.
- `leave_drain_forbidden`: a pass reads its data and leaves with the fetch-add. Where the drain reads that leave, its later write over the data is not what the pass read. The release of the fetch-add and the acquire of the read of the lane forbid it. `leave_drain_relaxed_forbidden`: RC11 forbids it with relaxed accesses and no fence too, because `po ∪ rf` is acyclic. The PTX model of Section 3.11 allows that relaxed copy, so on the device the fences of the leave forbid it.
- `lane_once_forbidden`: of two fetch-ors on one free lane, at most one reads the lane free. Atomicity refuses the other graph.

These theorems hold the patterns, and not the whole C: the clients of Section 3.7 hold the whole C under GenMC.

## 4. Case study: the cellblock memory manager over the turnstile

The verified consumer is `locus_carcerum`, the cellblock of the MMgr memory manager. A cellblock is a caller's storage in two tiers that grow toward each other. The two boundaries are the two halves of one atomic word. A take moves its own half by one fetch-add inside a pass through the cellblock's turnstiles. A writer compacts, grows or moves the cellblock, and works alone. The C is one `EmbedTurnstiles` as the last member of the cellblock state, zero at rest:

```
typedef struct
{
    uint8_t *base;
    size_t size;
    embed_atomic_usize bounds;
    ...
    embed_atomic_word closed;
    embed_atomic_usize sink;
    EmbedTurnstiles turnstiles;
} SeriesCellularum;
```

A pass (`carcer_attempted`) enters the turnstiles at the address of the caller's own word and reads the closed bit. Where the bit is clear, it works on the cellblock. Otherwise, it works on a sink word. Then it leaves:

```
const unsigned int at = embed_turnstile_enter(&series->turnstiles, (embed_atomic_uptr_value)(uintptr_t)missed);
const size_t closed = carcer_all((embed_atomic_word_load(&series->closed) & CARCER_CLOSED) != 0u);
...
const uintptr_t answer = work(series, context, permit);
embed_turnstile_leave(&series->turnstiles, at);
```

A writer (`carcer_shut`) takes the closed bit with a fetch-or, backs off on it with `embed_turnstile_backoff_step` while another writer holds it, issues the fence, and drains:

```
EMBED_ATOMIC_ORDERED();
embed_turnstiles_drain(&series->turnstiles);
carcer_settled(series);
```

The proof of the cellblock is the Lean project `theory/locus_carcerum` of MMgr, and its lakefile requires `EmbeddedTypes`, the project of Section 3. Four of its files are the refinement of Section 3.8 made concrete.

- `Order.lean` imports `EmbeddedTypes.Manifold.Open` and `EmbeddedTypes.Manifold.Drain`. It carries `passes_below_open` as `pass_lane_below_open` and `drain_lane_complete` as `drain_ends_pass`. It states the C11 fence rule for the two sequentially consistent fences of the pass and the drain as the two hypotheses of an execution. Its theorem `drain_or_closed` is the disjunction the consumer needs. The pass reads the closed bit set, or the drain reads the pass's lane busy and waits it out. Its theorem `unfenced_admits` shows a store-buffered execution without the fences, and that execution violates the disjunction, so the fences are necessary and not decorative.
- `Pass.lean` imports `EmbeddedTypes.Manifold.Drain`. Its `drained` step takes every pass idle as its hypothesis, and `drained_lane` discharges that hypothesis from `drain_lane_complete`. Its theorem `alone_exclusive` states that while a writer works alone no pass works on the cellblock, by induction over `Reach` with the pass as one whole step.
- `Sleep.lean` imports `EmbeddedTypes.Manifold.Backoff`. `wait_bounded` carries `limit_fits`. A sleeper on the closed word has a gate on the closed bit, as in the C. `gated_woken` proves that this sleeper is never asleep with the writer at rest. `ungated_sleeps` shows the lost wake that the gate prevents.
- `Futex.lean` proves the host contract that Section 2.5 trusts, against the model wait that GenMC runs. `real_in_model` and `model_in_real` state that the real wait and the model reach the same states. `whole_in_low` states that a model on the 32-bit compare holds every host. `low_sleeps` states that a model on the whole word misses a sleep that Linux takes.

The cellblock is a memory manager and not a kernel, but it is the composition the architecture promises. It holds page-sized storage with a persistent and a temporary tier, and a scheduler of passes over it. It holds a writer that retires storage behind a drain. Sequential induction over passes proves all of it, with the turnstile theorems imported and not restated.

A fault handler or an inter-process channel over the ring composes the same way. The events are the list of pushes of Section 3.6, and the retirement of storage is the drain. The sleep of a waiter is the futex contract, and `Futex.lean` proves it sound against the model.

## 5. Related work

**Vyukov's bounded MPMC queue** [Vyukov](#src:Vyukov) stores a sequence number in each cell. A producer loads the enqueue position and loads the sequence of the cell. When the sequence matches, it claims the cell with a compare-and-swap on the position. Then it stores the payload and publishes by a release store of the sequence.

The queue needs no external guard and admits concurrent producers and consumers on distinct cells. The cost is one compare-and-swap loop per operation and one atomic per cell. The proof of the queue is the proof of the cell protocol.

The ticket ring has no per-slot atomic and no loop. It moves the loop into the entry of the turnstile, where a spill over the lanes replaces a retry over the position. It moves the per-slot sequence into the stamp that the push records. The ring does not admit two producers to one slot at all. It requires the grantor to retain the window.

**The LMAX Disruptor** [Disruptor](#src:Disruptor) is a ring with a monotonic sequence, a sequence barrier and a wait strategy. Its slots are objects that it allocates in advance. Its claim is a compare-and-swap or a single-writer increment on the cursor, and its consumers track the cursor through the barrier.

The turnstile has no cursor. The only shared counters are the open count and the queue word of the manifold, and a reader never reads a producer's position. The Disruptor's wait strategies are a configuration surface. The turnstile has one backoff, which the theorems of Section 3.5 bound, and one host contract.

**The Linux printk ring buffer** [printk](#src:printk) is a lockless ring with a descriptor ring and a data ring. Its state transitions on descriptors are compare-and-swap operations, and it tolerates a writer that dies mid-record. The ticket ring does not tolerate a dead holder. A pass that never leaves holds its lane, and the drain waits without end (Section 6). The printk design pays for that tolerance in the descriptor protocol. The ticket ring pays for its simplicity in the trust it places in the caller.

**`io_uring`** [`io_uring`](#src:io-uring) is a pair of single-producer single-consumer rings between a process and the kernel. It has head and tail indices and a mask over a power of two. The mask over a power of two is the same device as `place_mask`. `io_uring` has one producer and one consumer per ring by construction. The ticket ring admits many of each, and the turnstile pays for that.

**seL4** [seL4](#src:seL4) is a verified kernel with a proof of functional correctness from the specification to the binary. The artifact here is not a kernel and makes no such claim. Its proofs are of a data structure and a synchronization primitive. Section 4 shows a memory manager refined onto them with the turnstile theorems imported whole.

**MCS locks** [MCS](#src:MCS) give each waiter its own cache line and hand the lock down a queue. The turnstile gives each lane its own cache line, but a lane is not a lock. Many passes proceed at once on distinct lanes, and the only thread that waits for a pass is a drain. In that respect the turnstile is closer to read-copy update [RCU](#src:RCU). The drain is the grace period, and the lane word is the per-reader state that the grace period waits on.

## 6. Limitations and conclusion

The trust boundary of the architecture is three axioms, one per source, and the paper names each where it uses it.

- **Axiom A1, the atomics of the target.** Each `embed_atomic_*` operation is one indivisible step with the memory order of its arm, and the sequentially consistent fence orders as C11 states. A target with none of the four arms fails the build at `#error`. The Lean model takes each operation as one step and does not model the compiler or the hardware. Its steps are sequentially consistent, and the Lean files are written by hand from the control flow of the C. So a missing fence, a relaxed load, or two reads in the wrong order in `include/embed_turnstile.h` do not show in a Lean theorem. GenMC checks those on the host, under the memory models of Section 3.7, and the mutants of Section 3.7 show that a client fails where one of them is missing. `RC11.lean` proves in Lean that the fences of the entry, the growth and the drain forbid the outcomes that the sequentially consistent steps leave out, on those patterns (Section 3.14). The litmus tests of Section 3.11 check the fences of the device arm under the PTX model.
- **Axiom A2, the wait of the host.** `embed_word_wait` compares and sleeps as one step with respect to `embed_word_wake`, and a wake ends every sleep on the word. The Lean theorem `no_lost_wake` and the GenMC liveness check both assume this contract. `no_lost_wake` is safety: it proves that a sleeper on a moved word has a wake owed or out. `moved_word_woken` adds that the wake comes, in a run that is weakly fair for the clear. The end of the sleep at that wake is the contract itself. A host whose wait is a timed sleep, the fallback arm, retains safety and loses the bound on the sleep.
- **Axiom A3, the depth bound.** The grantor of tickets retains the number of tickets between the oldest unpopped and the newest granted below $2^{s}$, and grants each ticket once. `window_distinct` and `pop_pushes` are conditional on it. The ring detects a violation only through the stamp (below), and the turnstile does not detect it at all. For a grantor that takes its tickets from a counter, the grant of each ticket once is a theorem, `grant_once` of Section 3.12. The depth bound stays an axiom.

Three facts that read like limits are theorems, and the paper states them as such rather than as limits.

- **Which worker runs a job.** The host orders the queue, and the stamp carries that order in its epoch and ticket, the causal and temporal link of a job. The slot records them on every transition, so a worker is interchangeable with any other. A fault can change a worker's ticket into another live ticket: then the worker pops that job, and its owner finds the popped bit. The job ran once, under the stamp that the host assigned it, and the only result is which fungible worker ran it. `collision_detected` and `claims_at_max_one` are the whole of what the architecture has to say, and they are enough.
- **A pass that does not leave.** `drain_waits_while_held` states the liveness condition of the drain exactly. The drain returns when every pass of its fence is at its end, and not before. That is the contract a reader signs at the gate.
- **The generation.** `roll` gives the period of the generation and `fewer_ends_move` proves that any count of passes short of it moves the generation. A drain's read of a lane is therefore exact at every count below $2^{w-3}$ passes between two reads, which is the bound, stated.

The check cannot see two upsets: a double flip a multiple of seven places apart, and a triple that cancels modulo the polynomial. The ring does not refuse those, and the pop returns a corrupted pointer as a success. The response to those is the supervisor of Section 3.12. It kills the worker that misbehaves and frees its lane from the lane index in the popped word. `drain_completes` proves the system drains after it does. The telemetry the supervisor needs, which worker, which ticket, when, is in the slot word.

The one limit of the artifact is inter-process use. The Lean model of the wait does not distinguish a shared mapping from one process. The Linux futex gives the contract across processes for a shared mapping, and the lane words and the slots must be in that mapping. That is the host's property, Axiom A2, and not a theorem here.

In sum, the turnstile and the ticket ring separate the guard from the storage, so that a proof can take each on its own. The lane word, the open count, the queue word, the backoff, the drain and the sleeps are theorems of Lean 4. Their transition system has the atomic operations of the C as its steps. The stamp, the place, the window, the pushes and the claim of the ring are theorems over a function from places to slots. The window theorem makes the ring a causal log, a rewind one pop, and an upset one compare or one failed claim.

The flag matrix makes every transition of a slot one compare-and-swap. That compare-and-swap succeeds once and fails on any corruption, in the word or in the hand. The two proofs meet at one obligation: a pass is exclusive with respect to the drain. GenMC checks that obligation under five memory models, and a verified memory manager takes it as one whole step. Everything beyond that is an axiom, named.
