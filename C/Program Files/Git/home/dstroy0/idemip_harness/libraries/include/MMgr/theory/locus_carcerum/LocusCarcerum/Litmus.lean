import EmbeddedTypes.RC11

/-!
# LocusCarcerum, tests of RC11 where each update writes what its operation gives

`EmbeddedTypes.RC11` gives each event a fixed value. Its `valuesExact` holds only where each update writes one value
on each value that it can read. Two updates on one word that each read the other do not meet it. This file computes
the value of each write in each candidate execution from the write that it reads. Each test then states its bad
outcome as a test on the values that the reads return, the test that the C makes.

A test is a list of actions (`Act`). `RC11.candidates` and `RC11.consistent` take the events of the actions. They
read the thread, the kind, the location and the mode of each event, and no value. In a candidate, `written` gives the
value of each write: the constant of an initial write or a store, or the operation of an update on the value of the
write that it reads. So an initial write can hold a value other than 0.

- `unique`. Where each update reads a write before it in the order of its location (`orderedB`), one assignment of
  values at most meets the operations of the test (`solves`).
- `forbidden_sound`. Where `forbiddenBy` and `exact` hold, no consistent execution, with any values that meet the
  operations, gives the bad outcome.
- `allowed_sound`. Where `allowedBy` holds, a consistent execution with values that meet the operations gives it.

A compare-and-swap here is an update that writes its new value. `casSure` requires each other write to its location to
be a store of the expected value. So in each execution the compare finds the expected value, and the C writes there.
-/

namespace LocusCarcerum.Litmus

open EmbeddedTypes.RC11

/-- The operation of an update, and the value that it writes on the value that it reads. -/
inductive Rmw where
  | orWith (k : Nat)
  | andWith (k : Nat)
  | add (k : Nat)
  | cas (expected new : Nat)
  deriving DecidableEq

def Rmw.apply : Rmw → Nat → Nat
  | .orWith k, v => v ||| k
  | .andWith k, v => v &&& k
  | .add k, v => v + k
  | .cas _ n, _ => n

/-- An action of a test. Thread 0 holds the writes of the initial values, each with its value. -/
inductive Act where
  | init (loc v : Nat)
  | load (t loc : Nat) (m : Mode)
  | store (t loc v : Nat) (m : Mode)
  | rmw (t loc : Nat) (m : Mode) (f : Rmw)
  | fence (t : Nat) (m : Mode)

/-- The event of an action. The value of an update is 0 here, and `written` gives it. -/
def Act.event : Act → Event
  | .init l _ => EmbeddedTypes.RC11.init l
  | .load t l m => EmbeddedTypes.RC11.rd t l m
  | .store t l v m => EmbeddedTypes.RC11.wr t l v m
  | .rmw t l m _ => EmbeddedTypes.RC11.upd t l 0 m .none
  | .fence t m => EmbeddedTypes.RC11.fn t m

/-- The constant that a write writes: the value of a store or of an initial write. -/
def Act.const : Act → Nat
  | .init _ v => v
  | .store _ _ v _ => v
  | _ => 0

/-- The operation of an update. -/
def Act.rmw? : Act → Option Rmw
  | .rmw _ _ _ f => some f
  | _ => none

/-- The events of a test. -/
def events (T : List Act) : List Event := T.map Act.event

/-- The action at index `i`. -/
def act (T : List Act) (i : Nat) : Act := T.getD i (.fence 0 .rlx)

/-- The write that event `i` reads in the candidate `X`. -/
def src (T : List Act) (X : Exec) (i : Nat) : Nat := X.rf.getD i T.length

/-- The place of event `i` in the order of its location. The initial write has place 0. -/
def rank (X : Exec) (i : Nat) : Nat := X.rank.getD i 0

/-- The value that the action at `i` writes, where `v` gives the value of each write. -/
def expected (T : List Act) (X : Exec) (v : Nat → Nat) (i : Nat) : Nat :=
  match (act T i).rmw? with
  | some f => f.apply (v (src T X i))
  | none => (act T i).const

/-- The values `v` meet the operations of the test in the candidate `X`. -/
def solves (T : List Act) (X : Exec) (v : Nat → Nat) : Prop := ∀ i, i < T.length → v i = expected T X v i

def solvesB (T : List Act) (X : Exec) (v : Nat → Nat) : Bool :=
  (List.range T.length).all fun i => v i == expected T X v i

/-- Each update reads a write of the test that comes before it in the order of its location. -/
def orderedB (T : List Act) (X : Exec) : Bool :=
  (List.range T.length).all fun i =>
    (act T i).rmw?.isNone || (decide (src T X i < T.length) && decide (rank X (src T X i) < rank X i))

/-- The value of each write, from the writes before it. `k` bounds the count of updates in the chain. -/
def wval (T : List Act) (X : Exec) : Nat → Nat → Nat
  | 0, i => (act T i).const
  | k + 1, i =>
    match (act T i).rmw? with
    | some f => f.apply (wval T X k (src T X i))
    | none => (act T i).const

/-- The value of each write in the candidate `X`. -/
def written (T : List Act) (X : Exec) (i : Nat) : Nat := wval T X T.length i

/-- The value that each event reads, where `v` gives the value of each write. An event that reads no write of the
test reads 0. -/
def readsOf (T : List Act) (X : Exec) (v : Nat → Nat) (i : Nat) : Nat :=
  if src T X i < T.length then v (src T X i) else 0

/-- Each other write to the location of a compare-and-swap is a store of its expected value. -/
def casSure (T : List Act) : Bool :=
  (List.range T.length).all fun i =>
    match act T i with
    | .rmw _ l _ (.cas e _) =>
      (List.range T.length).all fun j =>
        j == i || !(act T j).event.isWrite || (act T j).event.loc != l ||
          ((act T j).rmw?.isNone && (act T j).const == e)
    | _ => true

/-- In each consistent candidate, each update reads a write before it, and `written` meets the operations. -/
def exact (T : List Act) : Bool :=
  casSure T && (candidates (events T)).all fun X =>
    (orderedB T X && solvesB T X (written T X)) || !consistent (events T) X

/-- No consistent candidate gives the bad outcome, and a candidate whose values meet the operations gives it. -/
def forbiddenBy (T : List Act) (bad : (Nat → Nat) → Bool) : Bool :=
  (candidates (events T)).all (fun X => !bad (readsOf T X (written T X)) || !consistent (events T) X) &&
    (candidates (events T)).any fun X =>
      bad (readsOf T X (written T X)) && orderedB T X && solvesB T X (written T X)

/-- A consistent candidate whose values meet the operations gives the bad outcome. -/
def allowedBy (T : List Act) (bad : (Nat → Nat) → Bool) : Bool :=
  (candidates (events T)).any fun X =>
    bad (readsOf T X (written T X)) && consistent (events T) X && orderedB T X && solvesB T X (written T X)

/-- A consistent candidate exists. -/
def runsBy (T : List Act) : Bool := (candidates (events T)).any (consistent (events T))

/-! ## The proofs -/

theorem solvesB_iff {T : List Act} {X : Exec} {v : Nat → Nat} : solvesB T X v = true ↔ solves T X v := by
  simp [solvesB, solves, List.all_eq_true]

theorem ordered_at {T : List Act} {X : Exec} (h : orderedB T X = true) {i : Nat} (hi : i < T.length) {f : Rmw}
    (hf : (act T i).rmw? = some f) : src T X i < T.length ∧ rank X (src T X i) < rank X i := by
  simp only [orderedB, List.all_eq_true, List.mem_range] at h
  have := h i hi
  simp [hf] at this
  exact this

/-- Where each update reads a write before it in its order, two assignments that meet the operations agree. -/
theorem unique {T : List Act} {X : Exec} (ho : orderedB T X = true) {v w : Nat → Nat} (hv : solves T X v)
    (hw : solves T X w) (i : Nat) (hi : i < T.length) : v i = w i := by
  rw [hv i hi, hw i hi]
  unfold expected
  rcases hf : (act T i).rmw? with _ | f
  · rfl
  · obtain ⟨hs, hlt⟩ := ordered_at ho hi hf
    show f.apply (v (src T X i)) = f.apply (w (src T X i))
    rw [unique ho hv hw (src T X i) hs]
termination_by rank X i
decreasing_by exact hlt

/-- The reads of two assignments that meet the operations agree. -/
theorem reads_unique {T : List Act} {X : Exec} (ho : orderedB T X = true) {v w : Nat → Nat} (hv : solves T X v)
    (hw : solves T X w) : readsOf T X v = readsOf T X w := by
  funext i
  unfold readsOf
  split
  · exact unique ho hv hw _ (by assumption)
  · rfl

/-- `exact` gives, for each consistent candidate, the order of the updates and the values of `written`. -/
theorem exact_at {T : List Act} (he : exact T = true) {X : Exec} (hX : X ∈ candidates (events T))
    (hc : consistent (events T) X = true) : orderedB T X = true ∧ solves T X (written T X) := by
  simp only [exact, Bool.and_eq_true, List.all_eq_true, Bool.or_eq_true, Bool.not_eq_true'] at he
  rcases he.2 X hX with h | h
  · exact ⟨h.1, solvesB_iff.mp h.2⟩
  · rw [hc] at h
    cases h

/-- Where `forbiddenBy` and `exact` hold, no consistent execution gives the bad outcome, with any values that meet the
operations of the test. -/
theorem forbidden_sound {T : List Act} {bad : (Nat → Nat) → Bool} (hf : forbiddenBy T bad = true)
    (he : exact T = true) {X : Exec} (hX : X ∈ candidates (events T)) (hc : consistent (events T) X = true)
    {v : Nat → Nat} (hv : solves T X v) : bad (readsOf T X v) = false := by
  obtain ⟨ho, hw⟩ := exact_at he hX hc
  rw [reads_unique ho hv hw]
  simp only [forbiddenBy, Bool.and_eq_true, List.all_eq_true, Bool.or_eq_true, Bool.not_eq_true'] at hf
  rcases hf.1 X hX with h | h
  · exact h
  · rw [hc] at h
    cases h

/-- Where `allowedBy` holds, a consistent execution with values that meet the operations gives the bad outcome. -/
theorem allowed_sound {T : List Act} {bad : (Nat → Nat) → Bool} (ha : allowedBy T bad = true) :
    ∃ X ∈ candidates (events T), consistent (events T) X = true ∧ solves T X (written T X) ∧
      bad (readsOf T X (written T X)) = true := by
  simp only [allowedBy, List.any_eq_true, Bool.and_eq_true] at ha
  obtain ⟨X, hX, ⟨⟨⟨hb, hc⟩, _⟩, hs⟩⟩ := ha
  exact ⟨X, hX, hc, solvesB_iff.mp hs, hb⟩

end LocusCarcerum.Litmus
