import EmbeddedTypes.Manifold.Backoff
import LocusCarcerum.Litmus

/-!
# LocusCarcerum, the sleeper bit on the closed word

A pass that finds the cellblock closed backs off. It reads the closed word and sets the sleeper bit with one
fetch-or. Then it waits on the word for the value it read with that bit set (`embed_turnstile_backoff_step`). The wait is the futex
contract of `Futex.lean`: the kernel compares and sleeps in one step. A writer opens with one fetch-and that takes
the trim bits, then a second fetch-and that clears the closed bit and the sleeper bit. It wakes the word where
the value the second fetch-and returned had the sleeper bit (`carcer_opened`).

The backoff step is embedded_types', and its bound comes from its proof: each wait lasts at max
`Manifold.Backoff.limitNs`, which `wait_bounded` carries here from `Manifold.Backoff.limit_fits`.

One writer and one sleeper on the word's two bits. The writer shuts, takes the word, opens, and wakes. The sleeper
reads, sets the bit, and either sleeps or returns at the futex's compare. The `gated` sleeper sleeps only where the
value it read has the closed bit: a value read open has no writer to wake it.

The theorems:

- `gated_woken`: with the gate, a cellblock open with the writer at rest has no sleeper asleep. Every sleep ends at
  the open that ends the closed period it began in.
- `ungated_sleeps`: without the gate, the sleeper reads the word open, sets the bit and sleeps, with the writer at
  rest and no wake to come. The sleep lasts its whole timeout.

- `lost_wake_forbidden` and `lost_wake_relaxed_forbidden`: RC11 forbids the lost wake on the closed word, with the
  orders of the C and with relaxed accesses. `no_lost_wake_rc11` states it for each consistent execution.

The model is sequentially consistent, as `Trim.lean` is. Each of its accesses is to the one closed word, and
`lost_wake_relaxed_forbidden` decides under RC11 that the weak orders of C11 give no lost wake there.
-/

namespace LocusCarcerum.Sleep

open EmbeddedTypes.Manifold

/-- A sleep on the closed word lasts at max the backoff's limit for its shift and exponent, on each word width. That
fits a nanosecond count of 2^30 and so every host wait's argument. -/
theorem wait_bounded (w s k : Nat) (hw : w ∈ Backoff.words) (hs : s ≤ Backoff.shiftMost) (hk : k ≤ Backoff.kMost w) :
    Backoff.limitNs s k ≤ 2 ^ 30 :=
  Backoff.limit_fits w s k hw hs hk

/-- The closed word's two bits. -/
structure Word where
  closed : Bool
  sleepers : Bool
  deriving DecidableEq, Repr

/-- The writer: at rest, with the closed bit in hand, with the bit and the trim bits taken, or opened with a wake to make. -/
inductive Writer where
  | rest
  | holding
  | took
  | waking (wake : Bool)
  deriving DecidableEq, Repr

/-- The sleeper: before its read, with the word read, with the bit set, asleep, or returned. -/
inductive Sleeper where
  | idle
  | read (r : Word)
  | flagged (r : Word)
  | asleep
  | done
  deriving DecidableEq, Repr

structure State where
  word : Word
  writer : Writer
  sleeper : Sleeper
  deriving DecidableEq, Repr

section

variable (gated : Bool)

inductive Step : State → State → Prop where
  /-- The writer's shut: the closed bit taken where it was clear. -/
  | shut {s : State} (hw : s.writer = .rest) (hc : s.word.closed = false) :
      Step s { s with word := { s.word with closed := true }, writer := .holding }
  /-- The open's first fetch-and: the trim bits taken, which these two bits do not hold. -/
  | take {s : State} (hw : s.writer = .holding) : Step s { s with writer := .took }
  /-- The open's second fetch-and: both bits cleared, and a wake owed where the value it returned had the sleeper
  bit. -/
  | open_ {s : State} (hw : s.writer = .took) :
      Step s { s with word := ⟨false, false⟩, writer := .waking s.word.sleepers }
  /-- The wake: every sleep on the word ends where a wake is owed. -/
  | wake {s : State} {w : Bool} (hw : s.writer = .waking w) :
      Step s { s with writer := .rest,
                      sleeper := if w && s.sleeper = .asleep then .done else s.sleeper }
  /-- The sleeper reads the word; with the gate, a value read open ends the backoff with no sleep. -/
  | read {s : State} (hs : s.sleeper = .idle) :
      Step s { s with sleeper := if gated && !s.word.closed then .done else .read s.word }
  /-- The sleeper's fetch-or of the sleeper bit. -/
  | flag {s : State} {r : Word} (hs : s.sleeper = .read r) :
      Step s { s with word := { s.word with sleepers := true }, sleeper := .flagged r }
  /-- The futex's compare and sleep, one step: asleep where the word holds the value read with the bit set. -/
  | wait {s : State} {r : Word} (hs : s.sleeper = .flagged r) :
      Step s { s with sleeper := if s.word = { r with sleepers := true } then .asleep else .done }

def start : State := ⟨⟨false, false⟩, .rest, .idle⟩

inductive Reach : State → Prop where
  | start : Reach start
  | step {s s' : State} : Reach s → Step gated s s' → Reach s'

end

/-- The writer holds the closed bit: shut, or with the word taken. -/
def Holds (w : Writer) : Prop := w = .holding ∨ w = .took

/-- The invariant with the gate. A sleeper with the word read holds a closed value. The closed bit holds exactly
while the writer holds it. An asleep sleeper has both bits set on the word, or a wake owed to it. -/
structure Inv (s : State) : Prop where
  readClosed : ∀ r, (s.sleeper = .read r ∨ s.sleeper = .flagged r) → r.closed = true
  closedHeld : s.word.closed = true → Holds s.writer
  heldClosed : Holds s.writer → s.word.closed = true
  asleepCovered : s.sleeper = .asleep → (s.word.closed = true ∧ s.word.sleepers = true) ∨ s.writer = .waking true

theorem inv_start : Inv start where
  readClosed := by intro r h; simp [start] at h
  closedHeld := by intro h; simp [start] at h
  heldClosed := by intro h; simp [start, Holds] at h
  asleepCovered := by intro h; simp [start] at h

theorem inv_step {s s' : State} (hs : Inv s) (st : Step true s s') : Inv s' := by
  cases st with
  | shut hw hc =>
    refine ⟨hs.readClosed, fun _ => Or.inl rfl, fun _ => rfl, ?_⟩
    intro ha
    rcases hs.asleepCovered ha with ⟨hcl, _⟩ | hwk
    · rw [hc] at hcl; cases hcl
    · rw [hw] at hwk; cases hwk
  | take hw =>
    refine ⟨hs.readClosed, fun _ => Or.inr rfl, fun _ => hs.heldClosed (Or.inl hw), ?_⟩
    intro ha
    rcases hs.asleepCovered ha with h | hwk
    · exact Or.inl h
    · rw [hw] at hwk; cases hwk
  | open_ hw =>
    refine ⟨hs.readClosed, fun h => by simp at h, fun h => by simp [Holds] at h, ?_⟩
    intro ha
    rcases hs.asleepCovered ha with ⟨_, hsl⟩ | hwk
    · right; simp only [hsl]
    · rw [hw] at hwk; cases hwk
  | @wake w hw =>
    have hopen : s.word.closed = false := by
      cases hc : s.word.closed with
      | false => rfl
      | true =>
        rcases hs.closedHeld hc with h | h <;> rw [hw] at h <;> cases h
    refine ⟨?_, (fun h => by rw [hopen] at h; cases h), (fun h => by simp [Holds] at h), ?_⟩
    · intro r hr
      by_cases hsa : s.sleeper = .asleep
      · cases w <;> simp [hsa] at hr
      · have : s.sleeper = .read r ∨ s.sleeper = .flagged r := by cases w <;> simpa [hsa] using hr
        exact hs.readClosed r this
    · intro ha
      by_cases hsa : s.sleeper = .asleep
      · rcases hs.asleepCovered hsa with ⟨hcl, _⟩ | hwk
        · rw [hopen] at hcl; cases hcl
        · rw [hw] at hwk; cases hwk; simp [hsa] at ha
      · simp [hsa] at ha
  | read hsl =>
    refine ⟨?_, hs.closedHeld, hs.heldClosed, ?_⟩
    · intro r hr
      cases hc : s.word.closed with
      | true => simp [hc] at hr; subst hr; exact hc
      | false => simp [hc] at hr
    · intro ha
      cases hc : s.word.closed <;> simp [hc] at ha
  | @flag r hsl =>
    refine ⟨?_, hs.closedHeld, hs.heldClosed, ?_⟩
    · intro r' hr'
      simp at hr'
      subst hr'
      exact hs.readClosed r (Or.inl hsl)
    · intro ha; simp at ha
  | @wait r hsl =>
    have hrc := hs.readClosed r (Or.inr hsl)
    refine ⟨?_, hs.closedHeld, hs.heldClosed, ?_⟩
    · intro r' hr'
      by_cases he : s.word = { r with sleepers := true } <;> simp [he] at hr'
    · intro ha
      by_cases he : s.word = { r with sleepers := true }
      · left; rw [he]; exact ⟨hrc, rfl⟩
      · simp [he] at ha

theorem inv_reach {s : State} (h : Reach true s) : Inv s := by
  induction h with
  | start => exact inv_start
  | step _ st ih => exact inv_step ih st

/-- With the gate, a cellblock open with the writer at rest has no sleeper asleep. -/
theorem gated_woken {s : State} (h : Reach true s) (hw : s.writer = .rest) (hc : s.word.closed = false) :
    s.sleeper ≠ .asleep := by
  intro ha
  rcases (inv_reach h).asleepCovered ha with ⟨hcl, _⟩ | hwk
  · rw [hc] at hcl; cases hcl
  · rw [hw] at hwk; cases hwk

/-- Without the gate: the sleeper reads the word open, sets the bit and sleeps, the writer at rest. -/
theorem ungated_sleeps : Reach false ⟨⟨false, true⟩, .rest, .asleep⟩ := by
  have h1 : Reach false ⟨⟨false, false⟩, .rest, .read ⟨false, false⟩⟩ :=
    Reach.step Reach.start (Step.read (gated := false) (s := start) rfl)
  have h2 : Reach false ⟨⟨false, true⟩, .rest, .flagged ⟨false, false⟩⟩ :=
    Reach.step h1 (Step.flag (gated := false) (r := ⟨false, false⟩) rfl)
  have h3 := Reach.step h2 (Step.wait (gated := false) (r := ⟨false, false⟩) rfl)
  simpa using h3

/-! ## The closed word as the C holds it

`series->closed` is one machine word of w bits, `embed_atomic_word`. `CARCER_CLOSED` is bit 0 and
`CARCER_CLOSED_SLEEPERS` is bit 1. The trim bits lie above them. `view` reads the two bits of the model from the
word. The theorems below put each step of the C on its step of the model, on each word width:

- `gate_is_read`: the C's `sleep_allowed` is the closed bit of the value read, as `Step.read` with the gate reads it.
- `flag_is_step`: the fetch-or of `CARCER_CLOSED_SLEEPERS` sets the sleeper bit of the model and changes no other
  bit of the word. That is `Step.flag`.
- `wait_is_step`: the C waits on the value read with the sleeper bit set. Where the word holds that value at the
  compare, the model's word holds the read with the sleeper bit set. That is the sleep of `Step.wait`.
- `c_sleep_gated`: each sleep of the C is a sleep of the gated model, from a read with the closed bit. So
  `gated_woken` holds of the C.

The harness `test/prove/locus_carcerum_sleep_prove.c` proves on the C that each call of `embed_word_wait` from
`carcer_passed` and `carcer_shut` meets the conditions of `c_sleep_gated`. -/

/-- `CARCER_CLOSED`. -/
def closedBit (w : Nat) : BitVec w := 1#w

/-- `CARCER_CLOSED_SLEEPERS`. -/
def sleeperBit (w : Nat) : BitVec w := 2#w

/-- The two bits of the model in a word of the C. -/
def view (x : BitVec w) : Word := ⟨(x &&& closedBit w) != 0, (x &&& sleeperBit w) != 0⟩

/-- The C's gate, `(closed_word & CARCER_CLOSED) != 0`, is the closed bit of the value that `Step.read` reads. -/
theorem gate_is_read (x : BitVec w) : ((x &&& closedBit w) != 0) = (view x).closed := rfl

/-- The fetch-or of the sleeper bit leaves the closed bit as it was. -/
theorem flag_keeps_closed (w : Nat) (hw : w ∈ Backoff.words) (x : BitVec w) :
    ((x ||| sleeperBit w) &&& closedBit w) = (x &&& closedBit w) := by
  simp only [Backoff.words, List.mem_cons, List.mem_nil_iff, or_false] at hw
  rcases hw with rfl | rfl | rfl <;> simp only [closedBit, sleeperBit] <;> bv_decide

/-- The fetch-or of the sleeper bit sets it. -/
theorem flag_sets_sleeper (w : Nat) (hw : w ∈ Backoff.words) (x : BitVec w) :
    ((x ||| sleeperBit w) &&& sleeperBit w) != 0 := by
  simp only [Backoff.words, List.mem_cons, List.mem_nil_iff, or_false] at hw
  rcases hw with rfl | rfl | rfl <;> simp only [sleeperBit, bne_iff_ne, ne_eq] <;> bv_decide

/-- The fetch-or of the sleeper bit changes no bit of the word but the sleeper bit. -/
theorem flag_keeps_others (w : Nat) (hw : w ∈ Backoff.words) (x : BitVec w) :
    ((x ||| sleeperBit w) &&& ~~~(sleeperBit w)) = (x &&& ~~~(sleeperBit w)) := by
  simp only [Backoff.words, List.mem_cons, List.mem_nil_iff, or_false] at hw
  rcases hw with rfl | rfl | rfl <;> simp only [sleeperBit] <;> bv_decide

/-- The fetch-or of `CARCER_CLOSED_SLEEPERS` is `Step.flag` on the model's two bits, and it changes no other bit. -/
theorem flag_is_step (w : Nat) (hw : w ∈ Backoff.words) (x : BitVec w) :
    view (x ||| sleeperBit w) = { view x with sleepers := true } ∧
      ((x ||| sleeperBit w) &&& ~~~(sleeperBit w)) = (x &&& ~~~(sleeperBit w)) := by
  refine ⟨?_, flag_keeps_others w hw x⟩
  simp only [view, flag_keeps_closed w hw x, flag_sets_sleeper w hw x]

/-- The C waits on the value read with the sleeper bit set. Where the word holds that value at the compare, the
model's word holds the read with the sleeper bit set. So the model sleeps at `Step.wait` too. -/
theorem wait_is_step (w : Nat) (hw : w ∈ Backoff.words) (read now : BitVec w) (h : now = read ||| sleeperBit w) :
    view now = { view read with sleepers := true } := by
  rw [h]
  exact (flag_is_step w hw read).1

/-- Each sleep of the C is a sleep of the gated model. The value read has the closed bit, which the gate requires.
The word at the compare holds the read with the sleeper bit set, which the sleep of `Step.wait` requires. -/
theorem c_sleep_gated (w : Nat) (hw : w ∈ Backoff.words) (read now : BitVec w)
    (hgate : ((read &&& closedBit w) != 0) = true) (hnow : now = read ||| sleeperBit w) :
    (view read).closed = true ∧ view now = { view read with sleepers := true } :=
  ⟨by rw [← gate_is_read]; exact hgate, wait_is_step w hw read now hnow⟩

/-! ## Under RC11

The model takes each step as one step of a sequentially consistent run. `Litmus.lean` checks that assumption for the
lost wake under RC11. Each access of the test is to the closed word, bit 0 the closed bit and bit 1 the sleeper bit.
The word starts closed, as the shut of the writer leaves it. The test holds the second fetch-and of the open alone.
The first fetch-and takes the trim bits and leaves the closed bit and the sleeper bit as they are. -/

open Litmus in
/-- The word starts closed. The writer opens with a fetch-and that clears the closed bit and the sleeper bit. The
sleeper reads the word, sets the sleeper bit with a fetch-or, and the futex compares the word. The updates have the
mode `rmw`, and the read of the sleeper the mode `load`. The kernel compares with a relaxed read. -/
def lostWake (rmw load : EmbeddedTypes.RC11.Mode) : List Act :=
  [.init 0 1, .rmw 1 0 rmw (.andWith 0xFFFFFFFFFFFFFFFC), .load 2 0 load, .rmw 2 0 rmw (.orWith 2), .load 2 0 .rlx]

/-- The lost wake, as the C tests it. The sleeper read the word closed. The futex compare finds the value it read
with the sleeper bit, and so the sleeper sleeps. The fetch-and of the open read no sleeper bit, and so the writer
makes no wake. -/
def lostWakeBad (r : Nat → Nat) : Bool :=
  r 2 &&& 1 != 0 && r 1 &&& 2 == 0 && r 4 == (r 2 ||| 2)

/-- With the orders of the C, RC11 forbids the lost wake. A consistent execution exists, and the values of each
consistent execution meet the operations of the test. -/
theorem lost_wake_forbidden :
    Litmus.forbiddenBy (lostWake .acqRel .acq) lostWakeBad = true ∧ Litmus.runsBy (lostWake .acqRel .acq) = true ∧
      Litmus.exact (lostWake .acqRel .acq) = true := by
  decide +kernel

/-- RC11 forbids the lost wake with relaxed accesses too. The open and the fetch-or of the sleeper each read the
closed word, and atomicity forbids two updates that read one write. So the order of one word alone forbids it. -/
theorem lost_wake_relaxed_forbidden :
    Litmus.forbiddenBy (lostWake .rlx .rlx) lostWakeBad = true ∧ Litmus.runsBy (lostWake .rlx .rlx) = true ∧
      Litmus.exact (lostWake .rlx .rlx) = true := by
  decide +kernel

/-- No consistent execution of the C gives the lost wake, with any values that meet its operations. -/
theorem no_lost_wake_rc11 {X : EmbeddedTypes.RC11.Exec}
    (hX : X ∈ EmbeddedTypes.RC11.candidates (Litmus.events (lostWake .acqRel .acq)))
    (hc : EmbeddedTypes.RC11.consistent (Litmus.events (lostWake .acqRel .acq)) X = true) {v : Nat → Nat}
    (hv : Litmus.solves (lostWake .acqRel .acq) X v) :
    lostWakeBad (Litmus.readsOf (lostWake .acqRel .acq) X v) = false :=
  Litmus.forbidden_sound lost_wake_forbidden.1 lost_wake_forbidden.2.2 hX hc hv

end LocusCarcerum.Sleep

