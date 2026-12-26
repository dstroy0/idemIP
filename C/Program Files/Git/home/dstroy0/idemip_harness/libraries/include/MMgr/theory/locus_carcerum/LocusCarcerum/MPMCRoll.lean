import EmbeddedTypes.TicketRing
import LocusCarcerum.MPMCQueue

/-!
# LocusCarcerum, the turns of the MPMC queue in the words of Folly

`MPMCQueue.lean` holds each ticket and each turn as a natural number with no bound, as the source does. Folly holds
less. `pushTicket_` and `popTicket_` are `uint64_t`. `turn(ticket, cap)` is `uint32_t(ticket / cap)`, and the enqueue
waits for `turn * 2` and the dequeue for `turn * 2 + 1`, each in `uint32_t`. `TurnSequencer.h` shifts a turn left by
`kTurnShift`, 6, in a word of 32 bits, and so it keeps 26 bits of each turn. A waiter stops where the turn of the slot
equals its own turn in those 26 bits. It returns `PAST` where `sturn - current_sturn`, in 32 bits, is at least
`UINT32_MAX / 2`.

This file proves that the 26 bits do not alias a lap. The bound is the number of threads that hold a ticket and have
not completed their turn.

- `Lap` is an invariant beside `Inv`. A ticket at or above its counter has a turn of the slot at or below its own. A
  ticket below its counter has a thread that holds it. A thread that holds a ticket has not passed its turn, and a
  thread that completed its turn has.
- `lag`. In each state of a run, the turn of a slot is at or below the turn of each thread that waits on it. The
  difference is at max `2 * live.length + 1`, where `live` holds each thread with a ticket and no completed turn.
  Each lap between the two turns has a ticket that a live thread holds, and no thread holds two tickets.
- `c_turn_agrees`. With `2 * live.length + 1 < 2 ^ 25`, the compare of the 26 bits is the compare of the turns, and
  the test of `PAST` does not stop a waiter.
- `ticket_roll`. For a capacity of `2 ^ k` with `k + 25 ≤ 64`, a ticket that rolls at 64 bits gives the slot and the
  26 bits of the turn that the ticket with no roll gives. This is `TicketRing.place_roll`.

The model indexes a slot with `t % q`. Folly multiplies the ticket by a stride before the modulus. The stride and the
capacity have no common factor, and so the map of the slots is one to one.
-/

namespace LocusCarcerum.MPMCQueue

open EmbeddedTypes

variable {α : Type}

/-- The ticket of a thread that has a ticket and has not completed its turn. -/
def Phase.pending : Phase α → Option Nat
  | .ticket t => some t
  | .waited t => some t
  | .wrote t => some t
  | .read t _ => some t
  | _ => none

theorem pending_ticket (p : Phase α) (t : Nat) (h : p.pending = some t) : p.ticketOf = some t := by
  cases p <;> simp_all [Phase.pending, Phase.ticketOf]

theorem pending_of (p : Phase α) (t : Nat) (h : p.ticketOf = some t) (hd : ∀ r, p ≠ .done t r) :
    p.pending = some t := by
  cases p <;> simp_all [Phase.pending, Phase.ticketOf]

theorem inside_pending (p : Phase α) (t : Nat) (h : p.inside = some t) : p.pending = some t := by
  cases p <;> simp_all [Phase.pending, Phase.inside]

theorem want_enq (q t : Nat) (v : α) : want q (Kind.enq v) t = 2 * (t / q) := by simp [want, Kind.isEnq]

theorem want_deq (q t : Nat) : want q (Kind.deq : Kind α) t = 2 * (t / q) + 1 := by simp [want, Kind.isEnq]

theorem want_le (q t : Nat) (k : Kind α) : 2 * (t / q) ≤ want q k t ∧ want q k t ≤ 2 * (t / q) + 1 := by
  cases k <;> simp [want, Kind.isEnq]

/-- Two tickets of one slot and one lap are one ticket. -/
theorem slot_lap (q t e : Nat) (hs : t % q = e % q) (hl : t / q = e / q) : t = e := by
  have h1 := Nat.div_add_mod t q
  have h2 := Nat.div_add_mod e q
  rw [hs, hl] at h1
  omega

/-- Of two tickets of one slot, the lower one has the lower lap. -/
theorem slot_lt (q t e : Nat) (hs : t % q = e % q) (hlt : t < e) : t / q < e / q := by
  have h1 := Nat.div_add_mod t q
  have h2 := Nat.div_add_mod e q
  apply Nat.lt_of_not_le
  intro h
  have := Nat.mul_le_mul_left q h
  omega

/-- Two threads that want one turn of one slot have one kind and one ticket. -/
theorem want_inj (q t e : Nat) (k j : Kind α) (hs : t % q = e % q) (hw : want q k t = want q j e) :
    k.isEnq = j.isEnq ∧ t = e := by
  have hl : t / q = e / q := by
    cases k <;> cases j <;> simp [want, Kind.isEnq] at hw <;> omega
  refine ⟨?_, slot_lap q t e hs hl⟩
  cases k <;> cases j <;> simp [want, Kind.isEnq] at hw ⊢ <;> omega

/-- The ticket of lap `l` on slot `i`. -/
theorem lap_ticket (q l i : Nat) (hi : i < q) : (q * l + i) % q = i ∧ (q * l + i) / q = l := by
  have hq : 0 < q := by omega
  refine ⟨?_, ?_⟩
  · rw [Nat.mul_add_mod, Nat.mod_eq_of_lt hi]
  · rw [Nat.mul_add_div hq, Nat.div_eq_of_lt hi, Nat.add_zero]

/-! ## The invariant of the laps -/

/-- The invariant of the laps.

* A ticket of an enqueue at or above `pushTicket` has a turn of its slot at or below its own. A ticket of a dequeue at
  or above `popTicket` likewise.
* Each ticket below a counter has a thread of its kind that holds it.
* A thread that holds a ticket and has not completed its turn has the turn of its slot at or below its own. A thread
  that completed its turn has the turn of its slot above its own. -/
structure Lap (q : Nat) (s : State α) : Prop where
  freshE : ∀ e, s.push ≤ e → s.turn (e % q) ≤ 2 * (e / q)
  freshD : ∀ d, s.pop ≤ d → s.turn (d % q) ≤ 2 * (d / q) + 1
  holdE : ∀ e, e < s.push → ∃ w v, (s.threads w).kind = .enq v ∧ (s.threads w).phase.ticketOf = some e
  holdD : ∀ d, d < s.pop → ∃ w, (s.threads w).kind = .deq ∧ (s.threads w).phase.ticketOf = some d
  below : ∀ w t, (s.threads w).phase.pending = some t → s.turn (t % q) ≤ want q (s.threads w).kind t
  past : ∀ w t r, (s.threads w).phase = .done t r → want q (s.threads w).kind t < s.turn (t % q)

section Steps

variable (q : Nat)

/-- A step that moves a thread from one phase with a ticket to the next keeps the invariant. The counters and the
turns stay as they are. -/
theorem lap_advance (s s' : State α) (hl : Lap q s) (u t : Nat) (p' : Phase α)
    (hpend : (s.threads u).phase.pending = some t) (hp' : p'.pending = some t) (hpush : s'.push = s.push)
    (hpop : s'.pop = s.pop) (hturn : s'.turn = s.turn)
    (hth : s'.threads = update s.threads u ⟨(s.threads u).kind, p'⟩) : Lap q s' := by
  have htu := pending_ticket _ t hpend
  have htp := pending_ticket _ t hp'
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro e he; rw [hpush] at he; rw [hturn]; exact hl.freshE e he
  · intro d hd; rw [hpop] at hd; rw [hturn]; exact hl.freshD d hd
  · intro e he
    rw [hpush] at he
    obtain ⟨w, v, hk, ht⟩ := hl.holdE e he
    refine ⟨w, v, ?_⟩
    rw [hth]
    by_cases hw : w = u
    · subst hw; rw [htu] at ht; simp_all
    · simp [hw, hk, ht]
  · intro d hd
    rw [hpop] at hd
    obtain ⟨w, hk, ht⟩ := hl.holdD d hd
    refine ⟨w, ?_⟩
    rw [hth]
    by_cases hw : w = u
    · subst hw; rw [htu] at ht; simp_all
    · simp [hw, hk, ht]
  · intro w t' h
    rw [hth] at h ⊢
    rw [hturn]
    by_cases hw : w = u
    · subst hw
      simp at h ⊢
      rw [hp'] at h
      cases h
      exact hl.below w t hpend
    · simp [hw] at h ⊢; exact hl.below w t' h
  · intro w t' r h
    rw [hth] at h ⊢
    rw [hturn]
    by_cases hw : w = u
    · subst hw; simp at h; rw [h] at hp'; simp [Phase.pending] at hp'
    · simp [hw] at h ⊢; exact hl.past w t' r h

/-- A completion of a turn keeps the invariant, where the new turn of the slot stays at or below each fresh ticket of
the slot. -/
theorem lap_complete [DecidableEq α] (s s' : State α) (hs : Inv q s) (hl : Lap q s) (u t : Nat) (r : Option α)
    (hin : (s.threads u).phase.inside = some t) (hpush : s'.push = s.push) (hpop : s'.pop = s.pop)
    (hturn : s'.turn = update s.turn (t % q) (want q (s.threads u).kind t + 1))
    (hth : s'.threads = update s.threads u ⟨(s.threads u).kind, .done t r⟩)
    (hE : ∀ e, s.push ≤ e → e % q = t % q → want q (s.threads u).kind t + 1 ≤ 2 * (e / q))
    (hD : ∀ d, s.pop ≤ d → d % q = t % q → want q (s.threads u).kind t + 1 ≤ 2 * (d / q) + 1) : Lap q s' := by
  have hpend := inside_pending _ t hin
  have htu := pending_ticket _ t hpend
  have hat := hs.turnIn u t hin
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro e he
    rw [hpush] at he
    rw [hturn]
    by_cases hi : e % q = t % q
    · rw [hi, update_same]; exact hE e he hi
    · simp [update, hi]; exact hl.freshE e he
  · intro d hd
    rw [hpop] at hd
    rw [hturn]
    by_cases hi : d % q = t % q
    · rw [hi, update_same]; exact hD d hd hi
    · simp [update, hi]; exact hl.freshD d hd
  · intro e he
    rw [hpush] at he
    obtain ⟨w, v, hk, ht⟩ := hl.holdE e he
    refine ⟨w, v, ?_⟩
    rw [hth]
    by_cases hw : w = u
    · subst hw; rw [htu] at ht; cases ht; simp [hk, Phase.ticketOf]
    · simp [hw, hk, ht]
  · intro d hd
    rw [hpop] at hd
    obtain ⟨w, hk, ht⟩ := hl.holdD d hd
    refine ⟨w, ?_⟩
    rw [hth]
    by_cases hw : w = u
    · subst hw; rw [htu] at ht; cases ht; simp [hk, Phase.ticketOf]
    · simp [hw, hk, ht]
  · intro w t' h
    rw [hth] at h ⊢
    by_cases hw : w = u
    · subst hw; simp [Phase.pending] at h
    · simp [hw] at h ⊢
      rw [hturn]
      have hb := hl.below w t' h
      by_cases hi : t' % q = t % q
      · rw [hi, update_same]
        rw [hi, hat] at hb
        rcases Nat.lt_or_eq_of_le hb with hlt | heq
        · omega
        · exfalso
          obtain ⟨hk, hte⟩ := want_inj q t t' _ _ hi.symm heq
          subst hte
          exact hs.uniq w u t hw hk.symm (pending_ticket _ t h) htu
      · simp [update, hi]; exact hb
  · intro w t' r' h
    rw [hth] at h ⊢
    rw [hturn]
    by_cases hw : w = u
    · subst hw
      simp at h ⊢
      obtain ⟨rfl, _⟩ := h
      simp
    · simp [hw] at h ⊢
      have hp := hl.past w t' r' h
      by_cases hi : t' % q = t % q
      · rw [hi, update_same]; rw [hi, hat] at hp; omega
      · simp [update, hi]; exact hp

/-- The FAA of an enqueue keeps the invariant. -/
theorem lap_enqFAA (s : State α) (hl : Lap q s) (u : Nat) (v : α) (hk : (s.threads u).kind = .enq v)
    (hp : (s.threads u).phase = .idle) : Lap q (step q s u) := by
  have e : step q s u = { s with
      push := s.push + 1
      ghost := s.ghost ++ [v]
      log := s.log ++ enqPoints s v
      threads := update s.threads u ⟨.enq v, .ticket s.push⟩ } := by
    simp only [step, hk, hp]
  rw [e]
  have hnone : ∀ t, (s.threads u).phase.ticketOf ≠ some t := by simp [hp, Phase.ticketOf]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro e he; exact hl.freshE e (by simp at he; omega)
  · exact hl.freshD
  · intro e he
    simp at he
    by_cases heq : e = s.push
    · subst heq; exact ⟨u, v, by simp [Phase.ticketOf]⟩
    · obtain ⟨w, v', hkw, htw⟩ := hl.holdE e (by omega)
      have hw : w ≠ u := fun h => hnone e (h ▸ htw)
      exact ⟨w, v', by simp [hw, hkw, htw]⟩
  · intro d hd
    obtain ⟨w, hkw, htw⟩ := hl.holdD d hd
    have hw : w ≠ u := fun h => hnone d (h ▸ htw)
    exact ⟨w, by simp [hw, hkw, htw]⟩
  · intro w t h
    by_cases hw : w = u
    · subst hw
      simp [Phase.pending] at h ⊢
      subst h
      rw [want_enq]
      exact hl.freshE _ (Nat.le_refl _)
    · simp [hw] at h ⊢; exact hl.below w t h
  · intro w t r h
    by_cases hw : w = u
    · subst hw; simp at h
    · simp [hw] at h ⊢; exact hl.past w t r h

/-- The FAA of a dequeue keeps the invariant. -/
theorem lap_deqFAA (s : State α) (hl : Lap q s) (u : Nat) (hk : (s.threads u).kind = .deq)
    (hp : (s.threads u).phase = .idle) : Lap q (step q s u) := by
  have e : step q s u = { s with
      pop := s.pop + 1
      log := s.log ++ deqPoints s
      threads := update s.threads u ⟨.deq, .ticket s.pop⟩ } := by
    simp only [step, hk, hp]
  rw [e]
  have hnone : ∀ t, (s.threads u).phase.ticketOf ≠ some t := by simp [hp, Phase.ticketOf]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · exact hl.freshE
  · intro d hd; exact hl.freshD d (by simp at hd; omega)
  · intro e he
    obtain ⟨w, v', hkw, htw⟩ := hl.holdE e he
    have hw : w ≠ u := fun h => hnone e (h ▸ htw)
    exact ⟨w, v', by simp [hw, hkw, htw]⟩
  · intro d hd
    simp at hd
    by_cases heq : d = s.pop
    · subst heq; exact ⟨u, by simp [Phase.ticketOf]⟩
    · obtain ⟨w, hkw, htw⟩ := hl.holdD d (by omega)
      have hw : w ≠ u := fun h => hnone d (h ▸ htw)
      exact ⟨w, by simp [hw, hkw, htw]⟩
  · intro w t h
    by_cases hw : w = u
    · subst hw
      simp [Phase.pending] at h ⊢
      subst h
      rw [want_deq]
      exact hl.freshD _ (Nat.le_refl _)
    · simp [hw] at h ⊢; exact hl.below w t h
  · intro w t r h
    by_cases hw : w = u
    · subst hw; simp at h
    · simp [hw] at h ⊢; exact hl.past w t r h

/-- Each step keeps the invariant of the laps. -/
theorem step_lap [DecidableEq α] (s : State α) (hs : Inv q s) (hl : Lap q s) (u : Nat) : Lap q (step q s u) := by
  cases hk : (s.threads u).kind with
  | enq v =>
    cases hp : (s.threads u).phase with
    | idle => exact lap_enqFAA q s hl u v hk hp
    | ticket t =>
      by_cases ht : s.turn (t % q) = 2 * (t / q)
      · refine lap_advance q s _ hl u t (.waited t) (by simp [hp, Phase.pending]) rfl ?_ ?_ ?_ ?_ <;>
          simp [step, hk, hp, ht]
      · have e : step q s u = s := by simp [step, hk, hp, ht]
        rw [e]; exact hl
    | waited t =>
      refine lap_advance q s _ hl u t (.wrote t) (by simp [hp, Phase.pending]) rfl ?_ ?_ ?_ ?_ <;>
        simp [step, hk, hp]
    | wrote t =>
      have hin : (s.threads u).phase.inside = some t := by simp [hp, Phase.inside]
      have hat := hs.turnIn u t hin
      rw [hk, want_enq] at hat
      have hg := hs.enqT u v t hk (by simp [hp, Phase.ticketOf])
      have htp : t < s.push := hs.len ▸ get_lt hg
      refine lap_complete q s _ hs hl u t none hin (by simp [step, hk, hp]) (by simp [step, hk, hp]) ?_ ?_ ?_ ?_
      · simp [step, hk, hp, want_enq]
      · simp [step, hk, hp]
      · intro e he hi
        rw [hk, want_enq]
        have := slot_lt q t e hi.symm (by omega)
        omega
      · intro d hd hi
        rw [hk, want_enq]
        have := hl.freshD d hd
        rw [hi, hat] at this
        omega
    | read t x =>
      have e : step q s u = s := by simp [step, hk, hp]
      rw [e]; exact hl
    | done t r =>
      have e : step q s u = s := by simp [step, hk, hp]
      rw [e]; exact hl
  | deq =>
    cases hp : (s.threads u).phase with
    | idle => exact lap_deqFAA q s hl u hk hp
    | ticket t =>
      by_cases ht : s.turn (t % q) = 2 * (t / q) + 1
      · refine lap_advance q s _ hl u t (.waited t) (by simp [hp, Phase.pending]) rfl ?_ ?_ ?_ ?_ <;>
          simp [step, hk, hp, ht]
      · have e : step q s u = s := by simp [step, hk, hp, ht]
        rw [e]; exact hl
    | waited t =>
      cases hv : s.val (t % q) with
      | some v =>
        refine lap_advance q s _ hl u t (.read t v) (by simp [hp, Phase.pending]) rfl ?_ ?_ ?_ ?_ <;>
          simp [step, hk, hp, hv]
      | none =>
        have e : step q s u = s := by simp [step, hk, hp, hv]
        rw [e]; exact hl
    | read t v =>
      have hin : (s.threads u).phase.inside = some t := by simp [hp, Phase.inside]
      have hat := hs.turnIn u t hin
      rw [hk, want_deq] at hat
      have htp : t < s.pop := hs.deqT u t hk (by simp [hp, Phase.ticketOf])
      refine lap_complete q s _ hs hl u t (some v) hin (by simp [step, hk, hp]) (by simp [step, hk, hp]) ?_ ?_ ?_ ?_
      · simp [step, hk, hp, want_deq]
      · simp [step, hk, hp]
      · intro e he hi
        rw [hk, want_deq]
        have := hl.freshE e he
        rw [hi, hat] at this
        omega
      · intro d hd hi
        rw [hk, want_deq]
        have := slot_lt q t d hi.symm (by omega)
        omega
    | wrote t =>
      have e : step q s u = s := by simp [step, hk, hp]
      rw [e]; exact hl
    | done t r =>
      have e : step q s u = s := by simp [step, hk, hp]
      rw [e]; exact hl

theorem run_lap [DecidableEq α] (s : State α) (hs : Inv q s) (hl : Lap q s) (sched : List Nat) :
    Lap q (run q s sched) := by
  induction sched generalizing s with
  | nil => exact hl
  | cons u rest ih => exact ih _ (step_inv q s hs u) (step_lap q s hs hl u)

/-- The start keeps the invariant of the laps. -/
theorem start_lap (calls : Nat → Kind α) : Lap q (start calls) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩ <;> intros <;> simp_all [start, Phase.pending]

end Steps

/-! ## The lag of a turn -/

/-- A list with no repeat whose members are all in `live` is no longer than `live`. -/
theorem nodup_length_le : ∀ (l live : List Nat), l.Nodup → (∀ w ∈ l, w ∈ live) → l.length ≤ live.length
  | [], _, _, _ => Nat.zero_le _
  | a :: rest, live, hn, hm => by
    rw [List.nodup_cons] at hn
    have ha : a ∈ live := hm a (by simp)
    have ih := nodup_length_le rest (live.erase a) hn.2 (fun w hw => by
      have hne : w ≠ a := fun h => hn.1 (h ▸ hw)
      exact (List.mem_erase_of_ne hne).2 (hm w (by simp [hw])))
    rw [List.length_erase_of_mem ha] at ih
    have := List.length_pos_of_mem ha
    simp
    omega

section Lag

variable [DecidableEq α] (q : Nat)

/-- A lap of a slot strictly between the turn of the slot and the lap of a live ticket has a live thread that holds
its ticket of that slot. -/
theorem holder (s : State α) (hs : Inv q s) (hl : Lap q s) (hq : 0 < q) (u t l : Nat)
    (hu : (s.threads u).phase.pending = some t) (hlo : s.turn (t % q) / 2 < l) (hhi : l < t / q) :
    ∃ w, w ≠ u ∧ (∃ t', (s.threads w).phase.pending = some t') ∧
      (s.threads w).phase.ticketOf = some (q * l + t % q) := by
  have hi : t % q < q := Nat.mod_lt t hq
  obtain ⟨hslot, hlap⟩ := lap_ticket q l (t % q) hi
  have htu := pending_ticket _ t hu
  have hlt : q * l + t % q < t := by
    have h1 := Nat.div_add_mod t q
    have := Nat.mul_lt_mul_of_pos_left hhi hq
    omega
  have hne : ∀ w, (s.threads w).phase.ticketOf = some (q * l + t % q) → w ≠ u := by
    intro w hw h
    subst h
    rw [htu] at hw
    have := Option.some.inj hw
    omega
  by_cases he : q * l + t % q < s.push
  · obtain ⟨w, v, hk, ht⟩ := hl.holdE _ he
    refine ⟨w, hne w ht, ⟨_, pending_of _ _ ht ?_⟩, ht⟩
    intro r hd
    have := hl.past w _ r hd
    rw [hk, want_enq, hslot, hlap] at this
    omega
  · have hd : q * l + t % q < s.pop := by
      cases hk : (s.threads u).kind with
      | enq v =>
        have hg := hs.enqT u v t hk htu
        have := hs.len ▸ get_lt hg
        omega
      | deq =>
        have := hs.deqT u t hk htu
        omega
    obtain ⟨w, hk, ht⟩ := hl.holdD _ hd
    refine ⟨w, hne w ht, ⟨_, pending_of _ _ ht ?_⟩, ht⟩
    intro r hdn
    have := hl.past w _ r hdn
    rw [hk, want_deq, hslot, hlap] at this
    omega

/-- The live holders of the laps between the turn of a slot and the lap of a live ticket: one thread for each lap,
each one other than the thread of the ticket, and no thread twice. -/
theorem holders (s : State α) (hs : Inv q s) (hl : Lap q s) (hq : 0 < q) (u t : Nat)
    (hu : (s.threads u).phase.pending = some t) :
    ∀ k, s.turn (t % q) / 2 + 1 + k ≤ t / q → ∃ ws : List Nat, ws.length = k ∧ ws.Nodup ∧
      ∀ w ∈ ws, w ≠ u ∧ (∃ t', (s.threads w).phase.pending = some t') ∧
        ∃ l, l < s.turn (t % q) / 2 + 1 + k ∧ (s.threads w).phase.ticketOf = some (q * l + t % q) := by
  intro k
  induction k with
  | zero => intro _; exact ⟨[], rfl, List.nodup_nil, by simp⟩
  | succ k ih =>
    intro hk
    obtain ⟨ws, hlen, hnd, hws⟩ := ih (by omega)
    obtain ⟨w, hwu, hwp, hwt⟩ :=
      holder q s hs hl hq u t (s.turn (t % q) / 2 + 1 + k) hu (by omega) (by omega)
    have hi : t % q < q := Nat.mod_lt t hq
    have hnot : w ∉ ws := by
      intro hm
      obtain ⟨_, _, l, hl', ht⟩ := hws w hm
      rw [hwt] at ht
      have h := Option.some.inj ht
      have h1 := (lap_ticket q l (t % q) hi).2
      have h2 := (lap_ticket q (s.turn (t % q) / 2 + 1 + k) (t % q) hi).2
      rw [h] at h2
      omega
    refine ⟨w :: ws, by simp [hlen], List.nodup_cons.2 ⟨hnot, hnd⟩, ?_⟩
    intro x hx
    rcases List.mem_cons.1 hx with rfl | hx
    · exact ⟨hwu, hwp, _, by omega, hwt⟩
    · obtain ⟨h1, h2, l, hl', ht⟩ := hws x hx
      exact ⟨h1, h2, l, by omega, ht⟩

/-- The lag of a turn. In a state of a run, a thread that holds a ticket and has not completed its turn has the turn
of its slot at or below its own turn. The difference is at max `2 * live.length + 1`, where `live` holds each thread
with a ticket and no completed turn. -/
theorem lag (s : State α) (hs : Inv q s) (hl : Lap q s) (hq : 0 < q) (live : List Nat)
    (hlive : ∀ w t', (s.threads w).phase.pending = some t' → w ∈ live) (u t : Nat)
    (hu : (s.threads u).phase.pending = some t) :
    s.turn (t % q) ≤ want q (s.threads u).kind t ∧
      want q (s.threads u).kind t - s.turn (t % q) ≤ 2 * live.length + 1 := by
  refine ⟨hl.below u t hu, ?_⟩
  have hw := want_le q t (s.threads u).kind
  have hulive := hlive u t hu
  have hpos := List.length_pos_of_mem hulive
  by_cases hk : s.turn (t % q) / 2 + 1 ≤ t / q
  · obtain ⟨ws, hlen, hnd, hws⟩ := holders q s hs hl hq u t hu (t / q - (s.turn (t % q) / 2 + 1)) (by omega)
    have hnot : u ∉ ws := fun hm => (hws u hm).1 rfl
    have hall : ∀ w ∈ u :: ws, w ∈ live := by
      intro w hm
      rcases List.mem_cons.1 hm with rfl | hm
      · exact hulive
      · obtain ⟨_, ⟨t', hp⟩, _⟩ := hws w hm
        exact hlive w t' hp
    have := nodup_length_le (u :: ws) live (List.nodup_cons.2 ⟨hnot, hnd⟩) hall
    simp at this
    omega
  · omega

/-- The model on the runs of the queue: the invariant of the laps holds at each state of a run from the start. -/
theorem run_lap_start (calls : Nat → Kind α) (sched : List Nat) : Lap q (run q (start calls) sched) :=
  run_lap q _ (start_inv q calls) (start_lap q calls) sched

end Lag

/-! ## The words of Folly -/

/-- A turn as `TurnSequencer.h` holds it: `turn << kTurnShift`, with `kTurnShift` 6, in a word of 32 bits. -/
def sturn (turn : Nat) : Nat := turn % 2 ^ 32 * 2 ^ 6 % 2 ^ 32

/-- The word keeps the low 26 bits of a turn: the place of the turn in a ring of `2 ^ 26`. -/
theorem sturn_place (turn : Nat) : sturn turn = TicketRing.place 26 turn * 2 ^ 6 := by
  simp only [sturn, TicketRing.place]
  omega

/-- The turn of the C, `uint32_t(ticket / cap) * 2 + c` in 32 bits, has the word of the turn of the model. The roll
of the turn at 32 bits does not reach the 26 bits that the word keeps. -/
theorem turn_arg (lap c : Nat) : sturn ((lap % 2 ^ 32 * 2 + c) % 2 ^ 32) = sturn (2 * lap + c) := by
  rw [sturn_place, sturn_place, show (lap % 2 ^ 32 * 2 + c) % 2 ^ 32 = (2 * lap + c) % 2 ^ 32 by omega,
    TicketRing.place_roll 32 26 (2 * lap + c) (by decide)]

/-- Within `2 ^ 26` of each other, two turns have one word only where they are one turn. -/
theorem wait_exact (a b : Nat) (hab : a ≤ b) (hd : b - a < 2 ^ 26) : sturn a = sturn b ↔ a = b := by
  rw [sturn_place, sturn_place]
  simp only [TicketRing.place]
  omega

/-- Within `2 ^ 25` of each other, the test of `PAST` does not hold: `sturn - current_sturn` in 32 bits is below
`UINT32_MAX / 2`. -/
theorem not_past (a b : Nat) (hab : a ≤ b) (hd : b - a < 2 ^ 25) :
    (sturn b + 2 ^ 32 - sturn a) % 2 ^ 32 < (2 ^ 32 - 1) / 2 := by
  rw [sturn_place, sturn_place]
  simp only [TicketRing.place]
  omega

/-- The C on a state of a run. With `2 * live.length + 1 < 2 ^ 25`, the compare of the words of the turn of a slot and
of the turn of a live thread is the compare of the turns of the model. The test of `PAST` does not stop that thread. -/
theorem c_turn_agrees [DecidableEq α] (q : Nat) (s : State α) (hs : Inv q s) (hl : Lap q s) (hq : 0 < q)
    (live : List Nat) (hlive : ∀ w t', (s.threads w).phase.pending = some t' → w ∈ live)
    (hbound : 2 * live.length + 1 < 2 ^ 25) (u t : Nat) (hu : (s.threads u).phase.pending = some t) :
    (sturn (s.turn (t % q)) = sturn (want q (s.threads u).kind t) ↔
      s.turn (t % q) = want q (s.threads u).kind t) ∧
    (sturn (want q (s.threads u).kind t) + 2 ^ 32 - sturn (s.turn (t % q))) % 2 ^ 32 < (2 ^ 32 - 1) / 2 := by
  obtain ⟨hle, hd⟩ := lag q s hs hl hq live hlive u t hu
  exact ⟨wait_exact _ _ hle (by omega), not_past _ _ hle (by omega)⟩

/-- The roll of a ticket at 64 bits, for a capacity of `2 ^ k` with `k + 25 ≤ 64`. The rolled ticket gives the slot of
the ticket with no roll, with the stride of Folly, and the word of its turn. -/
theorem ticket_roll (k t c stride : Nat) (hk : k + 25 ≤ 64) :
    t % 2 ^ 64 * stride % 2 ^ k = t * stride % 2 ^ k ∧
      sturn (2 * (t % 2 ^ 64 / 2 ^ k) + c) = sturn (2 * (t / 2 ^ k) + c) := by
  have hdvd : 2 ^ k ∣ 2 ^ 64 := Nat.pow_dvd_pow 2 (by omega)
  refine ⟨?_, ?_⟩
  · rw [Nat.mul_mod, Nat.mod_mod_of_dvd t hdvd, ← Nat.mul_mod]
  · have hsplit : (2 : Nat) ^ 64 = 2 ^ k * 2 ^ (64 - k) := by
      rw [← Nat.pow_add]; congr 1; omega
    have hr := TicketRing.place_roll (64 - k) 25 (t / 2 ^ k) (by omega)
    rw [← Nat.mod_mul_right_div_self, ← hsplit] at hr
    simp only [TicketRing.place] at hr
    rw [sturn_place, sturn_place]
    simp only [TicketRing.place]
    omega

end LocusCarcerum.MPMCQueue
