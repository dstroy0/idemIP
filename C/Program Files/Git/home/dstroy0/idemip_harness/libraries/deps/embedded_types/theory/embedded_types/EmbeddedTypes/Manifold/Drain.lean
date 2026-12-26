import EmbeddedTypes.Manifold.LaneWord

/-!
# embedded_types, the drain of the manifold

A writer swaps a published pointer, then drains. The drain reads the open count after its fence, then each open
lane. The drain skips a lane whose read has busy clear or closed set: no pass holds such a lane. On each other lane
it retains the generation it read, and waits until busy reads clear or the generation moves.

`Open.passes_below_open` puts each pass below the open count. This file holds one lane. Its steps are each operation
on the lane word. Those are an entry, a leave, the claim of a contraction, its close, and its release. Also the claim
of a grower on a free lane, and its takeover of a closed lane. Also its adoption of the lane as its pass at its swap,
its give-back, and the sleeper bit set and cleared.

A pass has an id, and the lane records it while the pass holds the lane.

The generation is the field of the lane word from bit 3 up, and `LaneWord.counted` counts it, as each operation of
`LaneWord.lean` does. It rolls at the width of the field, and the theorems hold with the roll. No step counts the
generation while a pass holds the lane. So the drain never reads a lane over while the pass that it read holds it. A
roll back to the value that the drain read only keeps the drain on the lane until the next end.

- `held_until_end`. From a state where pass p holds the lane, each later state has p in the lane, or has p ended.
  While p is in the lane, the lane has the busy bit, no closed bit and the same generation.

- `over_means_ended`. So a drain that read p in the lane, and later reads the lane over, saw p end.

- `drain_lane_complete`. The drain as the C runs it: its fence, then its read of the lane. Where that read is free
  or closed, there is no wait. Otherwise it reads until the lane is over. The drain ends with each pass of the fence
  ended.
-/

namespace EmbeddedTypes.Manifold.Drain

structure State where
  /-- The width of the lane word. No step changes it. -/
  width : Nat
  busy : Bool
  closed : Bool
  /-- The generation field of the lane word, which `LaneWord.counted` counts and which rolls at its width. -/
  generation : BitVec width
  /-- The pass that holds the lane, none where it is free or a contraction or a grower holds it. -/
  holder : Option Nat
  /-- The passes that ended. -/
  ended : Nat → Bool

inductive Step : State → State → Prop where
  /-- An entry: the fetch-or takes the lane where busy was clear. -/
  | enter {s : State} (p : Nat) (h : s.busy = false) (fresh : s.ended p = false) :
      Step s { s with busy := true, holder := some p }
  /-- An entry, a claim or a compare-and-swap on a busy lane changes nothing. -/
  | refused {s : State} (h : s.busy = true) : Step s s
  /-- A leave: busy cleared, the generation counted, the pass ended. -/
  | leave {s : State} (p : Nat) (h : s.holder = some p) :
      Step s { s with busy := false, generation := LaneWord.counted s.generation, holder := none,
                      ended := fun q => if q = p then true else s.ended q }
  /-- A contraction's claim, or a grower's claim, of a free lane. -/
  | claim {s : State} (h : s.busy = false) : Step s { s with busy := true, holder := none }
  /-- A contraction's close, or a grower's give-back of a closed lane: busy retained, closed set, the generation
  counted. -/
  | shut {s : State} (hb : s.busy = true) (h : s.holder = none) :
      Step s { s with closed := true, generation := LaneWord.counted s.generation }
  /-- A contraction's release, or a grower's give-back of a free lane: busy and closed cleared, the generation
  counted. -/
  | free {s : State} (hb : s.busy = true) (h : s.holder = none) :
      Step s { s with busy := false, closed := false, generation := LaneWord.counted s.generation }
  /-- A grower's takeover of a closed lane: busy retained, closed cleared, the generation counted. -/
  | takeover {s : State} (hc : s.closed = true) (h : s.holder = none) :
      Step s { s with closed := false, generation := LaneWord.counted s.generation }
  /-- A grower's swap of the open count lands, and the lane it holds is its pass. The word does not change. -/
  | adopt {s : State} (p : Nat) (hb : s.busy = true) (hc : s.closed = false) (h : s.holder = none)
      (fresh : s.ended p = false) : Step s { s with holder := some p }
  /-- The sleeper bit set or cleared: busy, closed and the generation retained. -/
  | sleeper {s : State} : Step s s

/-- The states that follow a state through zero or more steps. -/
inductive Follows : State → State → Prop where
  | refl (s : State) : Follows s s
  | step {s t u : State} : Follows s t → Step t u → Follows s u

/-- A lane with a holder is busy and not closed, and a closed lane is busy. -/
def Inv (s : State) : Prop := (s.holder.isSome → s.busy = true ∧ s.closed = false) ∧ (s.closed = true → s.busy = true)

theorem step_inv {s t : State} (i : Inv s) (st : Step s t) : Inv t := by
  obtain ⟨ih, ic⟩ := i
  cases st with
  | enter p h =>
    refine ⟨fun _ => ⟨rfl, ?_⟩, fun _ => rfl⟩
    cases e : s.closed
    · rfl
    · rw [ic e] at h; cases h
  | refused => exact ⟨ih, ic⟩
  | leave => exact ⟨fun h => by simp at h, fun h => by simp at *; exact absurd h (by
      obtain ⟨_, hc⟩ := ih (by simp [*]); simp [hc])⟩
  | claim => exact ⟨fun h => by simp at h, fun _ => rfl⟩
  | shut hb h => exact ⟨fun hh => by simp [h] at hh, fun _ => hb⟩
  | free hb h => exact ⟨fun hh => by simp [h] at hh, fun hh => by simp at hh⟩
  | takeover hc h => exact ⟨fun hh => by simp [h] at hh, fun hh => by simp at hh⟩
  | adopt p hb hc h => exact ⟨fun _ => ⟨hb, hc⟩, fun hh => by simp [hc] at hh⟩
  | sleeper => exact ⟨ih, ic⟩

/-- Where pass p holds the lane, each later state has p in the lane, busy, not closed, at the same generation, or
has p ended. -/
theorem held_until_end {s u : State} (p : Nat) (i : Inv s) (hp : s.holder = some p) (f : Follows s u) :
    Inv u ∧ ((u.holder = some p ∧ u.busy = true ∧ u.closed = false ∧ u.generation.toNat = s.generation.toNat) ∨
      u.ended p = true) := by
  induction f with
  | refl => exact ⟨i, Or.inl ⟨hp, (i.1 (by simp [hp])).1, (i.1 (by simp [hp])).2, rfl⟩⟩
  | step _ st ih =>
    obtain ⟨it, held | done⟩ := ih
    · obtain ⟨hh, hb, hc, hg⟩ := held
      refine ⟨step_inv it st, ?_⟩
      cases st with
      | enter q h => rw [hb] at h; cases h
      | refused => exact Or.inl ⟨hh, hb, hc, hg⟩
      | leave q h =>
        rw [hh] at h
        cases h
        right
        simp
      | claim h => rw [hb] at h; cases h
      | shut _ h => rw [hh] at h; cases h
      | free _ h => rw [hh] at h; cases h
      | takeover _ h => rw [hh] at h; cases h
      | adopt _ _ _ h => rw [hh] at h; cases h
      | sleeper => exact Or.inl ⟨hh, hb, hc, hg⟩
    · refine ⟨step_inv it st, Or.inr ?_⟩
      cases st with
      | leave q h =>
        simp only
        split
        · rfl
        · exact done
      | _ => exact done

/-- The drain's test: busy clear, or the generation moved from the one it read. The compare is on the field as the C
reads it, so a generation that rolls back to the value read is not over. -/
def over (snapshot now : State) : Bool := !now.busy || now.generation.toNat != snapshot.generation.toNat

/-- A drain that read pass p in the lane, and reads the lane over later, saw p end. -/
theorem over_means_ended {s u : State} (p : Nat) (i : Inv s) (hp : s.holder = some p) (f : Follows s u)
    (ho : over s u = true) : u.ended p = true := by
  obtain ⟨_, held | done⟩ := held_until_end p i hp f
  · obtain ⟨_, hb, _, hg⟩ := held
    simp [over, hb, hg] at ho
  · exact done

/-- An ended pass stays ended. -/
theorem ended_stays {s u : State} (p : Nat) (f : Follows s u) (h : s.ended p = true) : u.ended p = true := by
  induction f with
  | refl => exact h
  | step _ st ih =>
    cases st with
    | leave q _ =>
      simp only
      split
      · rfl
      · exact ih
    | _ => exact ih

/-! ## The steps on the bits of the word

`ofWord` reads a lane state from a lane word of `LaneWord.lean`: the busy bit, the closed bit and the generation field.
Each theorem below takes one operation of `LaneWord.lean` on a word of 32 or 64 bits. The operation moves the state
that the word gives to the state that the new word gives, by one step of this file. So the theorems of this file hold
of the lane word of the C, with its roll. -/

/-- The lane state of lane word x, with a holder and the passes that ended. -/
def ofWord (w : Nat) (x : BitVec w) (holder : Option Nat) (ended : Nat → Bool) : State :=
  { width := w, busy := x &&& LaneWord.busy w != 0, closed := x &&& LaneWord.closed w != 0,
    generation := LaneWord.generation x, holder := holder, ended := ended }

/-- The goal on the fields of two lane states, on each word width: the width in place, each operation and each field
unfolded, then `bv_decide` on each field. A count of the generation stays folded: a step that counts it rewrites the
generation of the new word first, with the theorem of `LaneWord.lean` for that operation. -/
macro "word_fields " hw:ident : tactic =>
  `(tactic| (words_cases $hw:ident <;>
             simp only [ofWord, State.mk.injEq, heq_eq_eq, LaneWord.entered, LaneWord.left, LaneWord.shut,
               LaneWord.takenOver, LaneWord.flagged, LaneWord.unflagged, LaneWord.generation, LaneWord.busy,
               LaneWord.closed, LaneWord.sleeper, LaneWord.unit, bne_iff_ne, ne_eq, bne_eq_false_iff_eq, true_and,
               and_true] <;>
             (repeat' apply And.intro) <;> first | rfl | bv_decide))

/-- The fetch-or of an entry on a word with busy clear is the step `enter`. -/
theorem enter_word (w : Nat) (hw : w ∈ LaneWord.words) (x : BitVec w) (h : x &&& 1 = 0) (p : Nat)
    (e : Nat → Bool) (fresh : e p = false) :
    Step (ofWord w x none e) (ofWord w (LaneWord.entered x) (some p) e) := by
  have hstate :
      ofWord w (LaneWord.entered x) (some p) e = { ofWord w x none e with busy := true, holder := some p } := by
    word_fields hw
  have hb : (ofWord w x none e).busy = false := by word_fields hw
  rw [hstate]
  exact Step.enter p hb fresh

/-- The fetch-add of a leave on a word that its pass holds is the step `leave`. -/
theorem leave_word (w : Nat) (hw : w ∈ LaneWord.words) (x : BitVec w) (h : x &&& 1 = 1) (p : Nat)
    (e : Nat → Bool) :
    Step (ofWord w x (some p) e) (ofWord w (LaneWord.left x) none (fun q => if q = p then true else e q)) := by
  have hstate : ofWord w (LaneWord.left x) none (fun q => if q = p then true else e q) =
      { ofWord w x (some p) e with
          busy := false, generation := LaneWord.counted (LaneWord.generation x), holder := none,
          ended := (fun q => if q = p then true else e q) } := by
    obtain ⟨_, _, _, hg⟩ := LaneWord.leave w hw x h
    simp only [ofWord, hg]
    word_fields hw
  rw [hstate]
  exact Step.leave p rfl

/-- The fetch-add of a close on a word that a contraction holds, with no closed bit, is the step `shut`. -/
theorem close_word (w : Nat) (hw : w ∈ LaneWord.words) (x : BitVec w) (h : x &&& 3 = 1) (e : Nat → Bool) :
    Step (ofWord w x none e) (ofWord w (LaneWord.shut x) none e) := by
  have hstate : ofWord w (LaneWord.shut x) none e =
      { ofWord w x none e with closed := true, generation := LaneWord.counted (LaneWord.generation x) } := by
    obtain ⟨_, _, _, hg⟩ := LaneWord.close w hw x h
    simp only [ofWord, hg]
    word_fields hw
  have hb : (ofWord w x none e).busy = true := by word_fields hw
  rw [hstate]
  exact Step.shut hb rfl

/-- The fetch-add of a release on a word that a contraction holds, with no closed bit, is the step `free`. -/
theorem release_word (w : Nat) (hw : w ∈ LaneWord.words) (x : BitVec w) (h : x &&& 3 = 1) (e : Nat → Bool) :
    Step (ofWord w x none e) (ofWord w (LaneWord.left x) none e) := by
  have hstate : ofWord w (LaneWord.left x) none e =
      { ofWord w x none e with
          busy := false, closed := false, generation := LaneWord.counted (LaneWord.generation x) } := by
    obtain ⟨_, _, _, hg⟩ := LaneWord.leave w hw x (by words_cases hw <;> bv_decide)
    simp only [ofWord, hg]
    word_fields hw
  have hb : (ofWord w x none e).busy = true := by word_fields hw
  rw [hstate]
  exact Step.free hb rfl

/-- The compare-and-swap of a grower's takeover on a closed word is the step `takeover`. -/
theorem takeover_word (w : Nat) (hw : w ∈ LaneWord.words) (x : BitVec w) (h : x &&& 3 = 3) (e : Nat → Bool) :
    Step (ofWord w x none e) (ofWord w (LaneWord.takenOver x) none e) := by
  have hstate : ofWord w (LaneWord.takenOver x) none e =
      { ofWord w x none e with closed := false, generation := LaneWord.counted (LaneWord.generation x) } := by
    obtain ⟨_, _, hg⟩ := LaneWord.takeover w hw x h
    simp only [ofWord, hg]
    word_fields hw
  have hc : (ofWord w x none e).closed = true := by word_fields hw
  rw [hstate]
  exact Step.takeover hc rfl

/-- The sleeper bit set or cleared is the step `sleeper`: the lane state does not change. -/
theorem sleeper_word (w : Nat) (hw : w ∈ LaneWord.words) (x : BitVec w) (holder : Option Nat) (e : Nat → Bool) :
    Step (ofWord w x holder e) (ofWord w (LaneWord.flagged x) holder e) ∧
      Step (ofWord w x holder e) (ofWord w (LaneWord.unflagged x) holder e) := by
  have hf : ofWord w (LaneWord.flagged x) holder e = ofWord w x holder e := by word_fields hw
  have hu : ofWord w (LaneWord.unflagged x) holder e = ofWord w x holder e := by word_fields hw
  rw [hf, hu]
  exact ⟨Step.sleeper, Step.sleeper⟩

/-- Two fields of one width differ as numbers where they differ as fields. -/
theorem toNat_bne {w : Nat} (a b : BitVec w) : (a.toNat != b.toNat) = (a != b) := by
  by_cases h : a = b
  · subst h
    simp
  · have hn : a.toNat ≠ b.toNat := fun e => h (BitVec.eq_of_toNat_eq e)
    rw [bne_iff_ne.mpr hn, bne_iff_ne.mpr h]

/-- The drain's test on the state of a word is the test `LaneWord.over` on the word. -/
theorem over_word (w : Nat) (hw : w ∈ LaneWord.words) (s x : BitVec w) (hs hx : Option Nat) (es ex : Nat → Bool) :
    over (ofWord w s hs es) (ofWord w x hx ex) = LaneWord.over s x := by
  simp only [over, ofWord, LaneWord.over, LaneWord.busy, LaneWord.generation, toNat_bne]
  words_cases hw <;> bv_decide

/-- The drain on one lane, as the C runs it. Pass p holds the lane at the fence of the drain, state s. The drain
reads the lane later, at state t. Where that read has no busy bit or has the closed bit, the drain does not wait.
Otherwise it reads the lane until it is over, at state u. In each case p ended at u.

With `Open.passes_below_open`, each pass at the fence is below the open count that the drain reads. So the loop of
the drain over the open lanes ends with each pass of the fence ended. -/
theorem drain_lane_complete {s t u : State} (p : Nat) (i : Inv s) (hp : s.holder = some p) (ft : Follows s t)
    (fu : Follows t u) (hdone : t.busy = false ∨ t.closed = true ∨ over t u = true) : u.ended p = true := by
  obtain ⟨it, held | done⟩ := held_until_end p i hp ft
  · obtain ⟨hh, hb, hc, _⟩ := held
    rcases hdone with hfree | hclosed | hover
    · rw [hb] at hfree
      cases hfree
    · rw [hc] at hclosed
      cases hclosed
    · exact over_means_ended p it hh fu hover
  · exact ended_stays p fu done

end EmbeddedTypes.Manifold.Drain
