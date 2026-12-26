import EmbeddedTypes.Manifold.Open
import EmbeddedTypes.Manifold.Drain
import EmbeddedTypes.RC11

/-!
# LocusCarcerum, the orderings the drain rests on

`Pass.lean` and `Trim.lean` interleave whole steps. Under C11 the steps are atomic operations with orderings, and
the facts below carry those proofs over. The turnstiles themselves are embedded_types', and so are their proofs: this
file imports `EmbeddedTypes.Manifold.Open`, `EmbeddedTypes.Manifold.Drain` and `EmbeddedTypes.RC11` and builds on them.

The closed word. Every write to it is a read-modify-write: the fetch-or of a shut and of a give, the fetch-and and
the compare-exchange of an open. C11 gives the writes to one object one modification order. A read-modify-write
reads the last value before its own write in it ([atomics.order], the read-modify-write rule). The steps of
`Trim.lean` on the closed word are therefore one order of whole steps, as the model takes them.

The drain. A pass claims its lane with a fetch-or on the lane word, then a sequentially consistent fence, then loads
the closed bit (`embed_turnstile_enter`, `carcer_attempted`). A writer fetch-ors the closed bit, then a sequentially
consistent fence, then loads `open` and each open lane word (`carcer_shut`, `embed_turnstiles_drain`). The lanes of
passes are below `open`: `Manifold.Open.passes_below_open`, carried here as `pass_lane_below_open`, and the drain's
wait on one such lane ends with the pass ended: `Manifold.Drain.drain_lane_complete`, carried here as
`drain_ends_pass`.

The give and the walk. A give stores its cell's header free, then a sequentially consistent fence, then loads the
closed word and the boundary (`carcer_given`). A writer fetch-ors the closed bit, then a sequentially consistent
fence, then reads the headers of its walk (`carcer_shut`).

`EmbeddedTypes.RC11` decides each of the two patterns under RC11, the model of C11 of Lahav, Vafeiadis, Kang, Hur and
Dreyer (PLDI 2017). Each test takes the operations of the C11 arm with their orders: the load with acquire, the store
with release, the fetch-or with acquire and release, and `EMBED_ATOMIC_ORDERED` as a sequentially consistent fence.
The kernel decides each theorem over every candidate execution of its test.

- `pass_shut_forbidden`. No consistent execution has the pass read the closed bit clear and the drain read the lane
  free. So the pass reads the closed bit set, or the drain reads the lane busy and waits the pass out. That is the
  step that `Pass.lean` takes as whole.

- `give_shut_forbidden`. No consistent execution has the give read the closed bit clear and the walk read the header
  busy. So the give reads the closed bit set and leaves the trim to the writer, or the walk reads the header free and
  trims the cell. That is the step that `Boundary.lean` takes as whole.

- `pass_shut_acq_rel_allowed`, `pass_shut_unfenced_allowed`, `give_shut_acq_rel_allowed` and
  `give_shut_unfenced_allowed`. With each fence an acquire and release fence, or with no fence, a consistent execution
  gives the bad outcome. So each pattern needs the sequentially consistent fence.

`EmbeddedTypes.RC11.consistent` reads the thread, the kind, the location and the mode of each event, and not its
operation. So the test of the shut holds for the fetch-and of an open in the same place. A give that reads the
closed bit clear after a writer opened reads the open's release with its acquire load. Its load of the boundary
after that reads the boundary that the writer stored before its open.
-/

namespace LocusCarcerum.Order

open EmbeddedTypes.Manifold
open EmbeddedTypes.RC11

/-- A pass's lane is below the open count the drain reads: the drain's loop over the lanes below `open` reaches
every lane a pass holds. -/
theorem pass_lane_below_open (max : Nat) (h : 1 ≤ max) {s : Open.State} (r : Open.Reach max s) (l : Nat)
    (hl : s.lane l = .pass) : l < s.count :=
  (Open.passes_below_open max h r).1 l hl

/-- The drain's wait on a lane a pass held at the fence ends with that pass over. The lane reads free or closed,
or the drain reads it until the pass is over. -/
theorem drain_ends_pass {s t u : Drain.State} (p : Nat) (i : Drain.Inv s) (hp : s.holder = some p)
    (ft : Drain.Follows s t) (fu : Drain.Follows t u)
    (hdone : t.busy = false ∨ t.closed = true ∨ Drain.over t u = true) : u.ended p = true :=
  Drain.drain_lane_complete p i hp ft fu hdone

/-! ## The tests

Location 0 is the lane word or the header of a cell, and location 1 is the closed word. Events 0 and 1 are the
initial writes. The outcome names each read by its index. -/

/-- The pass and the shut, with the fence `f` of each thread. Thread 1 is the pass: the fetch-or of its entry, the
fence, and the load of the closed word. Thread 2 is the writer: the fetch-or of the closed bit, the fence of its
drain, and the load of the lane word. -/
def passShut (f : Option Mode) : List Event :=
  [init 0, init 1, upd 1 0 1 .acqRel (.fetchOr 1)] ++ (f.map (fn 1 ·)).toList ++
    [rd 1 1 .acq, upd 2 1 1 .acqRel (.fetchOr 1)] ++ (f.map (fn 2 ·)).toList ++ [rd 2 0 .acq]

/-- The bad outcome of the pass and the shut. The pass takes the lane and reads the closed bit clear. The writer
takes the closed bit and reads the lane free. -/
def passShutBad (f : Option Mode) : List (Nat × Nat) :=
  match f with
  | some _ => [(2, 0), (4, 0), (5, 0), (7, 0)]
  | none => [(2, 0), (3, 0), (4, 0), (5, 0)]

/-- The give and the shut, with the fence `f` of each thread. Thread 1 is the give: the store of the header free, the
fence, and the load of the closed word. Thread 2 is the writer: the fetch-or of the closed bit, the fence, and the
load of the header in its walk. -/
def giveShut (f : Option Mode) : List Event :=
  [init 0, init 1, wr 1 0 1 .rel] ++ (f.map (fn 1 ·)).toList ++
    [rd 1 1 .acq, upd 2 1 1 .acqRel (.fetchOr 1)] ++ (f.map (fn 2 ·)).toList ++ [rd 2 0 .acq]

/-- The bad outcome of the give and the shut. The give reads the closed bit clear. The writer takes the closed bit
and reads the header busy. -/
def giveShutBad (f : Option Mode) : List (Nat × Nat) :=
  match f with
  | some _ => [(4, 0), (5, 0), (7, 0)]
  | none => [(3, 0), (4, 0), (5, 0)]

theorem pass_shut_forbidden :
    forbidden (passShut (some .sc)) (passShutBad (some .sc)) = true ∧ runs (passShut (some .sc)) = true ∧
      valuesExact (passShut (some .sc)) = true := by
  decide +kernel

theorem pass_shut_acq_rel_allowed :
    allowed (passShut (some .acqRel)) (passShutBad (some .acqRel)) = true ∧
      valuesExact (passShut (some .acqRel)) = true := by
  decide +kernel

theorem pass_shut_unfenced_allowed :
    allowed (passShut none) (passShutBad none) = true ∧ valuesExact (passShut none) = true := by
  decide +kernel

theorem give_shut_forbidden :
    forbidden (giveShut (some .sc)) (giveShutBad (some .sc)) = true ∧ runs (giveShut (some .sc)) = true ∧
      valuesExact (giveShut (some .sc)) = true := by
  decide +kernel

theorem give_shut_acq_rel_allowed :
    allowed (giveShut (some .acqRel)) (giveShutBad (some .acqRel)) = true ∧
      valuesExact (giveShut (some .acqRel)) = true := by
  decide +kernel

theorem give_shut_unfenced_allowed :
    allowed (giveShut none) (giveShutBad none) = true ∧ valuesExact (giveShut none) = true := by
  decide +kernel

end LocusCarcerum.Order
