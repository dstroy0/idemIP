import LocusCarcerum.Packed
import LocusCarcerum.Word

/-!
# LocusCarcerum, the two tiers on the word of the C

`Packed.lean` holds the end `E` and the top `T` as two numbers with no bound. `Word.lean` holds them as the two
halves of one word of `M * M` values, and proves the arithmetic of one bump on it. This file joins the two. A state
here holds the word itself, and its steps are the steps of the C on the word: a bump up adds its need to the word, a
bump down adds the complement of its need shifted into the high half, each modulo the word, and the settle stores
the word again. The overruns and the ends of the chains stay as `Packed.lean` holds them.

`abs` maps a state here to the state of `Packed.lean`: the end is the low half of the word, and the top the high half.

- `abs_bumpUp`, `abs_bumpDown` and `abs_settle`. Each step on the word maps to the step of `Packed.lean` on the
  state that `abs` gives. A bump up needs the end and its need below the half, which is the bound of the caps of the
  C (`up_guard`). A bump down needs its need at or below the top, as `Packed.lean` does. The settle needs the size
  of the cellblock below the half.
- `refines`. Each round on the word maps to a round of `Packed.lean`.
- `round_then_settle`. From rest, a round of bumps on the word and then a settle is at rest again, and the chains
  never cross. This is `Packed.round_then_settle` on the word of the C.
-/

namespace LocusCarcerum.PackedWord

open LocusCarcerum

/-- The state on the word: the size of the cellblock, the word, the two overruns and the two ends of the chains. -/
structure State where
  S : Nat
  w : Nat
  OE : Nat
  OT : Nat
  eP : Nat
  tQ : Nat
deriving Repr, DecidableEq

/-- The state of `Packed.lean` that a state on the word stands for. The end is the low half, and the top the high
half. -/
def abs (M : Nat) (s : State) : Packed.State :=
  ⟨s.S, Word.low M s.w, Word.high M s.w, s.OE, s.OT, s.eP, s.tQ⟩

/-- The initial state over `S` bytes: the end at 0 and the top at `S`. -/
def initial (M S : Nat) : State := ⟨S, Word.encode M 0 S, 0, 0, 0, S⟩

/-- A bump up of need `n`: the fetch-add of `n` on the word. The word before it gives the end and the top that the
bump reads. -/
def bumpUp (M n : Nat) (s : State) : State :=
  if Word.low M s.w + n ≤ Word.high M s.w then
    { s with w := (s.w + n) % (M * M), eP := Word.low M s.w + n }
  else
    { s with w := (s.w + n) % (M * M), OE := s.OE + n }

/-- A bump down of need `n`: the fetch-add of `n` shifted into the high half and negated, modulo the word. -/
def bumpDown (M n : Nat) (s : State) : State :=
  if Word.low M s.w ≤ Word.high M s.w - n then
    { s with w := (s.w + (M * M - n * M)) % (M * M), tQ := Word.high M s.w - n }
  else
    { s with w := (s.w + (M * M - n * M)) % (M * M), OT := s.OT + n }

/-- The settle: the store of the word with each boundary pulled back by its overrun, and the overruns cleared. -/
def settle (M : Nat) (s : State) : State :=
  { s with w := Word.encode M (Word.low M s.w - s.OE) (Word.high M s.w + s.OT), OE := 0, OT := 0 }

/-! ## Each step maps to its step -/

/-- A word of `M * M` values is the encoding of its two halves. -/
theorem word_halves (M w : Nat) : w = Word.encode M (Word.low M w) (Word.high M w) := by
  unfold Word.encode Word.low Word.high
  rw [Nat.mul_comm (w / M) M]
  exact (Nat.div_add_mod w M).symm

/-- The high half of a word below `M * M` is below `M`. -/
theorem high_lt (M w : Nat) (hw : w < M * M) : Word.high M w < M := by
  unfold Word.high
  exact Nat.div_lt_of_lt_mul hw

/-- The low half of a word is below `M`, for a half of at least one value. -/
theorem low_lt (M w : Nat) (hM : 0 < M) : Word.low M w < M := Nat.mod_lt w hM

theorem abs_initial (M S : Nat) (hS : 0 < M) : abs M (initial M S) = Packed.initial S := by
  simp [abs, initial, Packed.initial, Word.low_encode M 0 S hS, Word.high_encode M 0 S hS]

/-- A bump up whose end and need stay below the half maps to the bump up of `Packed.lean`, and the word stays below
`M * M`. -/
theorem abs_bumpUp (M n : Nat) (s : State) (hw : s.w < M * M) (h : Word.low M s.w + n < M) :
    abs M (bumpUp M n s) = Packed.bumpUp n (abs M s) ∧ (bumpUp M n s).w < M * M := by
  have hT := high_lt M s.w hw
  have he : s.w + n = Word.encode M (Word.low M s.w + n) (Word.high M s.w) := by
    have := word_halves M s.w
    unfold Word.encode at this ⊢
    omega
  have hsmall : s.w + n < M * M := by
    rw [he]
    unfold Word.encode
    have h2 : (Word.high M s.w + 1) * M ≤ M * M := Nat.mul_le_mul_right M hT
    rw [Nat.add_mul, Nat.one_mul] at h2
    omega
  have hmod : (s.w + n) % (M * M) = s.w + n := Nat.mod_eq_of_lt hsmall
  obtain ⟨hl, hh⟩ := Word.bumpUp_no_carry M (Word.low M s.w) (Word.high M s.w) n h
  rw [← word_halves M s.w] at hl hh
  unfold bumpUp Packed.bumpUp abs
  split <;> simp_all

/-- A bump down of need `n` at or below the top maps to the bump down of `Packed.lean`, and the word stays below
`M * M`. -/
theorem abs_bumpDown (M n : Nat) (s : State) (hw : s.w < M * M) (hn : n ≤ Word.high M s.w) :
    abs M (bumpDown M n s) = Packed.bumpDown n (abs M s) ∧ (bumpDown M n s).w < M * M := by
  have hT := high_lt M s.w hw
  have hM : 0 < M := by omega
  have hE := low_lt M s.w hM
  obtain ⟨hl, hh⟩ := Word.bumpDown_borrow_leaves M (Word.low M s.w) (Word.high M s.w) n hE (by omega)
  rw [← word_halves M s.w, Word.bumpDown_within M (Word.high M s.w) n hT hn] at hh
  rw [← word_halves M s.w] at hl
  have hlt : (s.w + (M * M - n * M)) % (M * M) < M * M := Nat.mod_lt _ (Nat.mul_pos hM hM)
  unfold bumpDown Packed.bumpDown abs
  split <;> simp_all

/-- The settle of a state in the invariant, with the size of the cellblock below the half, maps to the settle of
`Packed.lean`, and the word stays below `M * M`. -/
theorem abs_settle (M : Nat) (s : State) (hI : Packed.Inv (abs M s)) (hS : s.S < M) :
    abs M (settle M s) = Packed.settle (abs M s) ∧ (settle M s).w < M * M := by
  obtain ⟨h1, h2, h3, h4, _, _⟩ := hI
  simp only [abs] at h1 h2 h3 h4
  have hE : Word.low M s.w - s.OE < M := by omega
  have hT : Word.high M s.w + s.OT < M := by omega
  refine ⟨?_, ?_⟩
  · simp [settle, abs, Packed.settle, Word.low_encode _ _ _ hE, Word.high_encode _ _ _ hE]
  · show Word.encode M _ _ < M * M
    unfold Word.encode
    have h5 : (Word.high M s.w + s.OT + 1) * M ≤ M * M := Nat.mul_le_mul_right M hT
    rw [Nat.add_mul, Nat.one_mul] at h5
    omega

/-- The guard of a bump up from the caps of the C. The end that the bump finds is the end `pre` that it read, at or
below `max`, and the needs that `between` bumps in flight added. `Word.in_flight_within`, with `Word.caps_64` and
`Word.caps_32`, bounds the sum below the half. -/
theorem up_guard (M max max_need lanes pre between n : Nat) (s : State) (hE : Word.low M s.w = pre + between)
    (hpre : pre ≤ max) (hbetween : between ≤ lanes * max_need) (hn : n ≤ max_need)
    (hcap : max + (lanes + 1) * max_need < M) : Word.low M s.w + n < M := by
  rw [hE]
  exact Word.in_flight_within M max max_need lanes pre between n hpre hbetween hn hcap

/-! ## Rounds -/

/-- The steps of a round on the word: bumps up whose end and need stay below the half, and bumps down at or below
the top, each of a positive need. -/
inductive Round (M : Nat) : State → State → Prop
  | refl (s : State) : Round M s s
  | up (s s' : State) (n : Nat) (hn : 0 < n) (hg : Word.low M s'.w + n < M) (h : Round M s s') :
      Round M s (bumpUp M n s')
  | down (s s' : State) (n : Nat) (hn : 0 < n) (hnT : n ≤ Word.high M s'.w) (h : Round M s s') :
      Round M s (bumpDown M n s')

/-- Each round on the word maps to a round of `Packed.lean`, and the size of the cellblock stays as it was. -/
theorem refines (M : Nat) (s s' : State) (hw : s.w < M * M) (h : Round M s s') :
    Packed.Round (abs M s) (abs M s') ∧ s'.w < M * M ∧ s'.S = s.S := by
  induction h with
  | refl => exact ⟨.refl _, hw, rfl⟩
  | up s2 n hn hg _ ih =>
    obtain ⟨hr, hw2, hS⟩ := ih
    obtain ⟨he, hw3⟩ := abs_bumpUp M n s2 hw2 hg
    refine ⟨?_, hw3, ?_⟩
    · rw [he]; exact .up _ _ n hn hr
    · rw [← hS]; unfold bumpUp; split <;> rfl
  | down s2 n hn hnT _ ih =>
    obtain ⟨hr, hw2, hS⟩ := ih
    obtain ⟨he, hw3⟩ := abs_bumpDown M n s2 hw2 hnT
    refine ⟨?_, hw3, ?_⟩
    · rw [he]; exact .down _ _ n hn hnT hr
    · rw [← hS]; unfold bumpDown; split <;> rfl

/-- The theorem on the word of the C. From rest, with the size of the cellblock below the half, a round of bumps on
the word and then a settle is at rest again, and the chains never cross. -/
theorem round_then_settle (M : Nat) (s s' : State) (hw : s.w < M * M) (hS : s.S < M) (hR : Packed.Rest (abs M s))
    (h : Round M s s') :
    Packed.Rest (abs M (settle M s')) ∧ (settle M s').w < M * M ∧ s'.eP ≤ s'.tQ := by
  obtain ⟨hr, _, hS'⟩ := refines M s s' hw h
  have hI := Packed.inv_round _ _ hR.1 hr
  obtain ⟨he, hw'⟩ := abs_settle M s' hI (by rw [hS']; exact hS)
  obtain ⟨hrest, hcross⟩ := Packed.round_then_settle _ _ hR hr
  exact ⟨by rw [he]; exact hrest, hw', hcross⟩

/-- The initial word is at rest and below `M * M`, where the size of the cellblock is below the half. -/
theorem initial_rest (M S : Nat) (hS : S < M) :
    Packed.Rest (abs M (initial M S)) ∧ (initial M S).w < M * M := by
  refine ⟨by rw [abs_initial M S (by omega)]; exact Packed.rest_initial S, ?_⟩
  show Word.encode M 0 S < M * M
  unfold Word.encode
  have h5 : (S + 1) * M ≤ M * M := Nat.mul_le_mul_right M hS
  rw [Nat.add_mul, Nat.one_mul] at h5
  omega

end LocusCarcerum.PackedWord
