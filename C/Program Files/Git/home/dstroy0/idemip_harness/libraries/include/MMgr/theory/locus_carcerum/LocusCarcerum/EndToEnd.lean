import EmbeddedTypes.Manifold.Compose
import LocusCarcerum.Linearizable

/-!
# LocusCarcerum, a call from the ring to the cells, end to end

embedded_types is the host, and this file runs a call through all of it. The host is the state of
`EmbeddedTypes.Manifold.Compose`. It holds the open count, the lanes, the queue word, the word of a watched lane and
its sleepers, the lane word of each lane, and the state of `EmbeddedTypes.Integrated`: the passes and the slots of the
ticket ring. Beside the host, the state of `Linearizable.lean` holds the claim words, the cells and the calls.

* A worker enters a free lane below the open count with the fetch-or of the turnstile, or it grows the manifold and
  takes the lane at the count. Each entry starts a pass with a new id. The pass is the thread handle of the call.

* A pass grants an empty or a released slot the next ticket, and pushes a call to the granted slot, each with one
  CAS. Any count of passes can grant and push. A call is the call of its ticket, and so a slot that the ring grants
  again holds a new call.

* A pass pops a pushed slot with one CAS, which writes its lane into the slot. Any count of passes can pop, and of two
  pops of one slot, one lands. A job whose pointer fails its check does not run.

* The pass does the four steps of the call, and then the worker leaves the lane.

* A pass replays a popped slot, as a rewind does. The replay reads the job pointer again and takes no call.

* The writer releases a popped or a replayed slot after its drain. The drain waits for each pass that runs the call
  of the ticket to end it or to be freed.

* The supervisor kills a pass, and the leave on its behalf frees its lane. The free also runs the rest of the call of
  the pass: its work and its release. The caller holds a token alone, so the internals are free to do this.

* Each other step of `Compose.lean` runs between these: the reads of the open count, the queue, the growth and its
  give-back, the contraction and its close, the clear of the sleeper bit and its wake, and each step of a sleeper.

Each step here is a step of `Compose.lean` on the host, or leaves the host as it was. So each theorem of
`Compose.lean` holds of the host of each state here. Each step of a pass on the ring is a step here: the grant, the
push, the pop, the replay, the release and the kill. A live pass runs its call inside the pass, and so it leaves after
the end of its call.

The theorems hold for each count of lanes, workers and passes, and each order of steps.

* `refused_never_runs`: a call whose job pointer failed its check never takes a step.

* `call_once`: one pass at max runs the call of a ticket.

* `call_in_pass`: a pass that runs a call holds its lane, the lane is in a pass, and a popped or a replayed slot of
  the ticket names that lane.

* `drain_waits_for_call`: a drain reads the lane word of a call in progress, and later reads the lane word over. It
  then finds the call done, or its pass freed by the supervisor. The growths, the contractions, the replays and the
  releases are steps between the two reads. So a writer, the mover among them, never works on a cell that a call
  holds.

* `no_lost_wake`: a sleeper asleep on the watched lane has the word at the value it slept on and the lane held, or a
  wake is owed or out. This is `Compose.no_lost_wake` end to end.

* `watch_field`: the lane word holds the generation in the field from bit 3 up, and the field rolls. `Wake.lean`
  counts each fetch-add with no bound. On the watched lane, the field holds that count modulo the field (`fieldOf`).

* `exclusive`: the invariant of `Linearizable.lean` holds, and no two calls hold one element.

* `freed_holds_nothing`: after the free of a killed pass, its call holds no claim. So no element stays blocked.

* `linearizable`: the conditions L1 and L2 of Herlihy and Wing hold end to end, as `Linearizable.lean` states them.

* `two_lanes_reorder`: a growth gives a second lane, and the call of the later slot lands first.

* `slot_reused`: a slot is replayed, released and granted again, and the call of its second ticket runs.

The sources of the models that this file takes in.

* `EmbeddedTypes.Manifold.Compose`, `EmbeddedTypes.Integrated`, `EmbeddedTypes.Manifold.Drain` and
  `EmbeddedTypes.Manifold.Wake`, in `deps/embedded_types/theory/embedded_types`. Their paper is D. Quigg, `The
  Turnstile-Oracle Causal Ring: A decoupled synchronization and storage architecture, proved in Lean 4`,
  embedded_types, `theory/papers/turnstile_ticket_ring`, 2026.

* `Wake.lean` holds the futex contract: the compare and the sleep are one step, and a wake ends each sleep on the word.
  The contract is the one of `futex(2)` in the Linux Programmer's Manual, and of U. Drepper, `Futexes Are Tricky`, Red
  Hat, 2011.

* `EmbeddedTypes.RC11` decides under RC11 the patterns of the turnstile that `Compose.lean` takes as one step each.
  `Litmus.lean` holds the tests of this project on it.
-/

namespace LocusCarcerum.EndToEnd

open LocusCarcerum.Linearizable
open EmbeddedTypes EmbeddedTypes.Manifold

variable {α : Type} {W : Nat}

/-- A call on the ring: the element that it claims and what it does. -/
structure Job (α : Type) where
  elem : Nat
  kind : Kind α

/-- The state end to end. The host, the run of the calls, the ticket of the call that each pass runs, and the pass
that popped each ticket. A call is the call of its ticket, and so a slot that the ring grants again holds a new
call. -/
structure E (α : Type) (W : Nat) where
  host : Compose.State
  mem : State α W
  bound : Nat → Option Nat
  boundBy : Nat → Option Nat

/-- The steps end to end, on `max` lanes, with `k` workers and the watched lane `V`. -/
inductive EStep (max k V : Nat) : E α W → E α W → Prop where
  /-- A step of `Compose.lean` that leaves the ring as it was. -/
  | turn {e : E α W} {h : Compose.State} (st : Compose.Step max k V e.host h) (hr : h.ring = e.host.ring) :
      EStep max k V e { e with host := h }
  /-- The entry of a spill, or the swap of a growth. Each starts the pass with the next id on lane l. -/
  | enter {e : E α W} {h : Compose.State} (l : Nat) (st : Compose.Step max k V e.host h)
      (hr : h.ring = Compose.ringEnter e.host.next l e.host.ring) :
      EStep max k V e { e with host := h }
  /-- Pass p grants an empty or a released slot the next ticket. -/
  | grant {e : E α W} (p l a : Nat) (hw : e.host.ring.worker p = .inPass l)
      (hs : e.host.ring.slot a = .empty ∨ ∃ st l' x, e.host.ring.slot a = .released st l' x) :
      EStep max k V e
        { e with host := { e.host with
            ring := { e.host.ring.setSlot a (.granted e.host.ring.next) with next := e.host.ring.next + 1 } } }
  /-- Pass p pushes a job to a granted slot. `intact` is whether its job pointer passes the check. -/
  | push {e : E α W} (p l a stamp : Nat) (intact : Bool) (hw : e.host.ring.worker p = .inPass l)
      (hs : e.host.ring.slot a = .granted stamp) :
      EStep max k V e { e with host := { e.host with ring := e.host.ring.setSlot a (.pushed stamp intact) } }
  /-- Pass p pops a pushed slot. Where the job pointer passes the check, the pass takes the call of the ticket. -/
  | pop {e : E α W} (p l a stamp : Nat) (intact : Bool) (hw : e.host.ring.worker p = .inPass l)
      (hs : e.host.ring.slot a = .pushed stamp intact) (hb : e.bound p = none) :
      EStep max k V e
        { e with
          host := { e.host with ring := e.host.ring.setSlot a (.popped stamp l intact) }
          bound := bif intact then update e.bound p (some stamp) else e.bound
          boundBy := bif intact then update e.boundBy stamp (some p) else e.boundBy }
  /-- Pass p replays a popped slot, as a rewind does. The replay reads the job pointer again and takes no call. So the
  call of a ticket runs from its pop alone. -/
  | replay {e : E α W} (p l a stamp l' : Nat) (ran : Bool) (hw : e.host.ring.worker p = .inPass l)
      (hs : e.host.ring.slot a = .popped stamp l' ran) :
      EStep max k V e { e with host := { e.host with ring := e.host.ring.setSlot a (.replayed stamp l' ran) } }
  /-- The writer releases a popped or a replayed slot after its drain. The drain waits for each pass that runs the
  call of the ticket to end it or to be freed (`drain_waits_for_call`). So a pass that still runs it is freed. -/
  | release {e : E α W} (a stamp l : Nat) (ran : Bool)
      (hs : e.host.ring.slot a = .popped stamp l ran ∨ e.host.ring.slot a = .replayed stamp l ran)
      (hd : ∀ p, e.bound p = some stamp → e.host.ring.worker p = .gone) :
      EStep max k V e { e with host := { e.host with ring := e.host.ring.setSlot a (.released stamp l ran) } }
  /-- The supervisor kills pass p. -/
  | kill {e : E α W} (p l : Nat) (hw : e.host.ring.worker p = .inPass l) :
      EStep max k V e { e with host := { e.host with ring := e.host.ring.setWorker p (.dead l) } }
  /-- Pass p takes one step of its call. -/
  | work {e : E α W} (p l t : Nat) (hw : e.host.ring.worker p = .inPass l) (hb : e.bound p = some t) :
      EStep max k V e { e with mem := step e.mem t }
  /-- The call of pass p is done, and the pass has no call. -/
  | finish {e : E α W} (p t : Nat) (hb : e.bound p = some t) (hd : (e.mem.threads t).phase.isDone = true) :
      EStep max k V e { e with bound := update e.bound p none }
  /-- The leave of a live pass with no call: the fetch-add of `Compose.lean` frees the lane. -/
  | leave {e : E α W} {h : Compose.State} (p l : Nat) (st : Compose.Step max k V e.host h)
      (hr : h.ring = Compose.ringLeave p l e.host.ring) (hw : e.host.ring.worker p = .inPass l)
      (hb : e.bound p = none) :
      EStep max k V e { e with host := h }
  /-- The leave of the supervisor on behalf of a killed pass, the free. It also finishes the call of the pass. -/
  | free {e : E α W} {h : Compose.State} (p l : Nat) (st : Compose.Step max k V e.host h)
      (hr : h.ring = Compose.ringLeave p l e.host.ring) (hw : e.host.ring.worker p = .dead l) :
      EStep max k V e
        { e with host := h, mem := match e.bound p with | some t => finish e.mem t | none => e.mem }

/-- Each step is a step of `Compose.lean` on the host, or leaves the host as it was. -/
theorem EStep.host_step {max k V : Nat} {e f : E α W} (st : EStep max k V e f) :
    Compose.Step max k V e.host f.host ∨ f.host = e.host := by
  cases st with
  | turn st _ => exact Or.inl st
  | enter _ st _ => exact Or.inl st
  | grant p l a hw hs => exact Or.inl (.ring (Integrated.PassStep.grant p l a hw hs))
  | push p l a stamp intact hw hs => exact Or.inl (.ring (Integrated.PassStep.push p l a stamp intact hw hs))
  | pop p l a stamp intact hw hs _ => exact Or.inl (.ring (Integrated.PassStep.pop p l a stamp intact hw hs))
  | replay p l a stamp l' ran hw hs => exact Or.inl (.ring (Integrated.PassStep.replay p l a stamp l' ran hw hs))
  | release a stamp l ran hs _ => exact Or.inl (.ring (Integrated.PassStep.release a stamp l ran hs))
  | kill p l hw => exact Or.inl (.ring (Integrated.PassStep.kill p l hw))
  | work => exact Or.inr rfl
  | finish => exact Or.inr rfl
  | leave _ _ st _ _ _ => exact Or.inl st
  | free _ _ st _ _ => exact Or.inl st

/-- The runs end to end: zero or more steps. -/
inductive ERun (max k V : Nat) : E α W → E α W → Prop where
  | refl (e : E α W) : ERun max k V e e
  | step {e f g : E α W} : ERun max k V e f → EStep max k V f g → ERun max k V e g

/-- The empty run at the state where a run ends. A witness starts a second run there. -/
theorem ERun.at_end {max k V : Nat} {e f : E α W} (_ : ERun max k V e f) : ERun max k V f f := .refl f

/-- Each run end to end is a run of `Compose.lean` on the host. -/
theorem ERun.host_steps {max k V : Nat} {e f : E α W} (run : ERun max k V e f) : Compose.Steps max k V e.host f.host := by
  induction run with
  | refl => exact .refl _
  | step _ st ih =>
    rcases st.host_step with s | s
    · exact .step ih s
    · rw [s]; exact ih

/-- The start, with lane words of `bits` bits: the host at rest, the call of each ticket before its read, no ticket
popped. -/
def estart (bits : Nat) (jobs : Nat → Job α) (cells : Nat → α) : E α W :=
  ⟨Compose.rest bits, start cells (fun t => ⟨(jobs t).elem, (jobs t).kind, .idle⟩), fun _ => none, fun _ => none⟩

/-! ## The invariant -/

/-- The invariant of the ring, the calls and the two maps between them.

* The calls keep the invariant of `Linearizable.lean`, and each thread does the call of its ticket.

* A pass that runs a call popped its ticket. The pass is freed, or it is live or killed on the lane that a popped or
  a replayed slot of that ticket names.
* A granted or a pushed ticket, a ticket whose job pointer failed its check, and a ticket at or past the counter have
  no pass that popped them. A call that no pass popped is before its read.
* A popped call whose pass does not run it now has its four steps behind it.

* A pass that ended on a lane is not on that lane, and an idle pass runs no call. -/
structure RInv (jobs : Nat → Job α) (r : Integrated.State) (m : State α W) (bound boundBy : Nat → Option Nat) :
    Prop where
  lin : Inv m
  call : ∀ t, (m.threads t).elem = (jobs t).elem ∧ (m.threads t).kind = (jobs t).kind
  bind : ∀ p t, bound p = some t → boundBy t = some p ∧ (r.worker p = .gone ∨ ∃ a l,
    (r.slot a = .popped t l true ∨ r.slot a = .replayed t l true) ∧ (r.worker p = .inPass l ∨ r.worker p = .dead l))
  waiting : ∀ a t, (r.slot a = .granted t ∨ ∃ x, r.slot a = .pushed t x) → boundBy t = none
  refused : ∀ a t l, (r.slot a = .popped t l false ∨ r.slot a = .replayed t l false ∨
    r.slot a = .released t l false) → boundBy t = none
  future : ∀ t, r.next ≤ t → boundBy t = none
  idle : ∀ t, boundBy t = none → (m.threads t).phase = .idle
  done : ∀ t p, boundBy t = some p → bound p ≠ some t → (m.threads t).phase.isDone = true
  ended : ∀ l p, (r.lane l).ended p = true → r.worker p ≠ .inPass l ∧ r.worker p ≠ .dead l
  rested : ∀ p, r.worker p = .idle → bound p = none

/-- The invariant end to end: the steps of `Compose.lean` reach the host, and the ring, the calls and the maps keep
`RInv`. -/
structure EInv (max k V : Nat) (jobs : Nat → Job α) (e : E α W) : Prop where
  host : Compose.Reach max k V e.host
  ring : RInv jobs e.host.ring e.mem e.bound e.boundBy

theorem estart_inv (max k V bits : Nat) (jobs : Nat → Job α) (cells : Nat → α) :
    EInv max k V jobs (estart bits jobs cells : E α W) := by
  refine ⟨.rest bits, start_inv cells _ fun _ => rfl, fun _ => ⟨rfl, rfl⟩, ?_, fun _ _ _ => rfl,
    fun _ _ _ _ => rfl, fun _ _ => rfl, fun _ _ => rfl, ?_, ?_, fun _ _ => rfl⟩
  · intro p t h; simp [estart] at h
  · intro t p h; simp [estart] at h
  · intro l p h; simp [estart, Compose.rest, Integrated.rest, Integrated.laneRest] at h

/-! ## Each step keeps the invariant -/

section Steps

variable (jobs : Nat → Job α)

theorem slot_set (r : Integrated.State) (a c : Nat) (v : Integrated.SlotState) :
    (r.setSlot a v).slot c = if c = a then v else r.slot c := rfl

/-- The grant of an empty or a released slot keeps the invariant. -/
theorem rinv_grant {r : Integrated.State} {m : State α W} {b bb : Nat → Option Nat} (hi : RInv jobs r m b bb)
    (a : Nat) (hs : r.slot a = .empty ∨ ∃ st l' x, r.slot a = .released st l' x) :
    RInv jobs { r.setSlot a (.granted r.next) with next := r.next + 1 } m b bb := by
  have hp : ∀ t l x, r.slot a ≠ .popped t l x := by
    intro t l x h; rcases hs with h' | ⟨_, _, _, h'⟩ <;> rw [h'] at h <;> cases h
  have hr : ∀ t l x, r.slot a ≠ .replayed t l x := by
    intro t l x h; rcases hs with h' | ⟨_, _, _, h'⟩ <;> rw [h'] at h <;> cases h
  refine ⟨hi.lin, hi.call, ?_, ?_, ?_, ?_, hi.idle, hi.done, hi.ended, hi.rested⟩
  · intro p t hb
    obtain ⟨hby, h⟩ := hi.bind p t hb
    refine ⟨hby, ?_⟩
    rcases h with h | ⟨a', l, hsl, hw⟩
    · exact Or.inl h
    · have hne : a' ≠ a := by
        rintro rfl; rcases hsl with h' | h'; exact hp _ _ _ h'; exact hr _ _ _ h'
      refine Or.inr ⟨a', l, ?_, hw⟩
      show (r.setSlot a _).slot a' = _ ∨ (r.setSlot a _).slot a' = _
      simp only [slot_set, ite_eq_right hne]; exact hsl
  · intro a' t h
    change (r.setSlot a _).slot a' = _ ∨ ∃ x, (r.setSlot a _).slot a' = _ at h
    rw [slot_set] at h
    by_cases ha : a' = a
    · simp only [ite_eq_left ha] at h
      rcases h with h | ⟨x, h⟩
      · cases h; exact hi.future _ (Nat.le_refl _)
      · cases h
    · simp only [ite_eq_right ha] at h; exact hi.waiting a' t h
  · intro a' t l h
    change (r.setSlot a _).slot a' = _ ∨ (r.setSlot a _).slot a' = _ ∨ (r.setSlot a _).slot a' = _ at h
    rw [slot_set] at h
    by_cases ha : a' = a
    · simp only [ite_eq_left ha] at h; rcases h with h | h | h <;> cases h
    · simp only [ite_eq_right ha] at h; exact hi.refused a' t l h
  · intro t ht
    have ht' : r.next + 1 ≤ t := ht
    exact hi.future t (by omega)

/-- The push of a granted slot keeps the invariant. -/
theorem rinv_push {r : Integrated.State} {m : State α W} {b bb : Nat → Option Nat} (hi : RInv jobs r m b bb)
    (a stamp : Nat) (intact : Bool) (hs : r.slot a = .granted stamp) :
    RInv jobs (r.setSlot a (.pushed stamp intact)) m b bb := by
  refine ⟨hi.lin, hi.call, ?_, ?_, ?_, hi.future, hi.idle, hi.done, hi.ended, hi.rested⟩
  · intro p t hb
    obtain ⟨hby, h⟩ := hi.bind p t hb
    refine ⟨hby, ?_⟩
    rcases h with h | ⟨a', l, hsl, hw⟩
    · exact Or.inl h
    · have hne : a' ≠ a := by
        rintro rfl; rcases hsl with h' | h' <;> rw [hs] at h' <;> cases h'
      refine Or.inr ⟨a', l, ?_, hw⟩
      simp only [slot_set, ite_eq_right hne]; exact hsl
  · intro a' t h
    simp only [slot_set] at h
    by_cases ha : a' = a
    · simp only [ite_eq_left ha] at h
      rcases h with h | ⟨x, h⟩
      · cases h
      · cases h; exact hi.waiting a _ (Or.inl hs)
    · simp only [ite_eq_right ha] at h; exact hi.waiting a' t h
  · intro a' t l h
    simp only [slot_set] at h
    by_cases ha : a' = a
    · simp only [ite_eq_left ha] at h; rcases h with h | h | h <;> cases h
    · simp only [ite_eq_right ha] at h; exact hi.refused a' t l h

/-- The entry of an idle pass, which did not end on the lane, keeps the invariant. -/
theorem rinv_enter {r : Integrated.State} {m : State α W} {b bb : Nat → Option Nat} (hi : RInv jobs r m b bb)
    (p l : Nat) (hw : r.worker p = .idle) (hf : (r.lane l).ended p = false) :
    RInv jobs (Compose.ringEnter p l r) m b bb := by
  have hb := hi.rested p hw
  refine ⟨hi.lin, hi.call, ?_, hi.waiting, hi.refused, hi.future, hi.idle, hi.done, ?_, ?_⟩
  · intro p' t hb'
    have hne : p' ≠ p := fun h => by subst h; rw [hb] at hb'; cases hb'
    obtain ⟨hby, h⟩ := hi.bind p' t hb'
    refine ⟨hby, ?_⟩
    simpa [Compose.ringEnter, Integrated.State.setWorker, Integrated.State.setLane, hne] using h
  · intro l' p' he
    by_cases hll : l' = l
    · subst hll
      simp only [Compose.ringEnter, Integrated.State.setWorker, Integrated.State.setLane, ↓reduceIte,
        Integrated.laneEntered] at he
      by_cases hpp : p' = p
      · subst hpp; rw [hf] at he; cases he
      · simpa [Compose.ringEnter, Integrated.State.setWorker, Integrated.State.setLane, hpp] using hi.ended l' p' he
    · simp only [Compose.ringEnter, Integrated.State.setWorker, Integrated.State.setLane, hll, ↓reduceIte] at he
      by_cases hpp : p' = p
      · subst hpp
        simp [Compose.ringEnter, Integrated.State.setWorker, Integrated.State.setLane, Ne.symm hll]
      · simpa [Compose.ringEnter, Integrated.State.setWorker, Integrated.State.setLane, hpp] using hi.ended l' p' he
  · intro p' hp'
    by_cases hpp : p' = p
    · subst hpp; simp [Compose.ringEnter, Integrated.State.setWorker] at hp'
    · exact hi.rested p' (by simpa [Compose.ringEnter, Integrated.State.setWorker, Integrated.State.setLane, hpp] using hp')

/-- The pop of a pushed slot by a pass with no call keeps the invariant. The stamps of the slots are apart, and below
the counter. -/
theorem rinv_pop {r : Integrated.State} {m : State α W} {b bb : Nat → Option Nat} (hi : RInv jobs r m b bb)
    (hsi : Integrated.SlotInv r) (p l a stamp : Nat) (intact : Bool) (hw : r.worker p = .inPass l)
    (hs : r.slot a = .pushed stamp intact) (hb : b p = none) :
    RInv jobs (r.setSlot a (.popped stamp l intact)) m (bif intact then update b p (some stamp) else b)
      (bif intact then update bb stamp (some p) else bb) := by
  have hnot : bb stamp = none := hi.waiting a stamp (Or.inr ⟨intact, hs⟩)
  have hsa : (r.slot a).stampOf = some stamp := by rw [hs]; rfl
  have apart : ∀ a' (v : Integrated.SlotState), r.slot a' = v → v.stampOf = some stamp → a' = a :=
    fun a' v h hv => hsi.apart a' a stamp (by rw [h]; exact hv) hsa
  have hpa : ∀ t l' x, r.slot a ≠ .popped t l' x := by intro t l' x h; rw [hs] at h; cases h
  have hra : ∀ t l' x, r.slot a ≠ .replayed t l' x := by intro t l' x h; rw [hs] at h; cases h
  have keep : ∀ p' t, b p' = some t → ∀ a' l', (r.slot a' = .popped t l' true ∨ r.slot a' = .replayed t l' true) →
      (r.setSlot a (.popped stamp l intact)).slot a' = .popped t l' true ∨
        (r.setSlot a (.popped stamp l intact)).slot a' = .replayed t l' true := by
    intro p' t _ a' l' hsl
    have hne : a' ≠ a := by
      rintro rfl; rcases hsl with h' | h'; exact hpa _ _ _ h'; exact hra _ _ _ h'
    simp only [slot_set, ite_eq_right hne]; exact hsl
  have waitKeep : ∀ a' t, ((r.setSlot a (.popped stamp l intact)).slot a' = .granted t ∨
      ∃ x, (r.setSlot a (.popped stamp l intact)).slot a' = .pushed t x) →
      a' ≠ a ∧ (r.slot a' = .granted t ∨ ∃ x, r.slot a' = .pushed t x) := by
    intro a' t h
    simp only [slot_set] at h
    by_cases ha : a' = a
    · simp only [ite_eq_left ha] at h; rcases h with h | ⟨_, h⟩ <;> cases h
    · simp only [ite_eq_right ha] at h; exact ⟨ha, h⟩
  have refKeep : ∀ a' t l', ((r.setSlot a (.popped stamp l intact)).slot a' = .popped t l' false ∨
      (r.setSlot a (.popped stamp l intact)).slot a' = .replayed t l' false ∨
      (r.setSlot a (.popped stamp l intact)).slot a' = .released t l' false) →
      (a' = a ∧ t = stamp ∧ intact = false) ∨ (a' ≠ a ∧ (r.slot a' = .popped t l' false ∨
        r.slot a' = .replayed t l' false ∨ r.slot a' = .released t l' false)) := by
    intro a' t l' h
    simp only [slot_set] at h
    by_cases ha : a' = a
    · simp only [ite_eq_left ha] at h
      rcases h with h | h | h <;> cases h
      exact Or.inl ⟨ha, rfl, rfl⟩
    · simp only [ite_eq_right ha] at h; exact Or.inr ⟨ha, h⟩
  cases intact with
  | false =>
    refine ⟨hi.lin, hi.call, ?_, ?_, ?_, hi.future, hi.idle, hi.done, hi.ended, hi.rested⟩
    · intro p' t hb'
      obtain ⟨hby, h⟩ := hi.bind p' t hb'
      refine ⟨hby, ?_⟩
      rcases h with h | ⟨a', l', hsl, hw'⟩
      · exact Or.inl h
      · exact Or.inr ⟨a', l', keep p' t hb' a' l' hsl, hw'⟩
    · intro a' t h
      exact hi.waiting a' t (waitKeep a' t h).2
    · intro a' t l' h
      rcases refKeep a' t l' h with ⟨_, rfl, _⟩ | ⟨_, h⟩
      · exact hnot
      · exact hi.refused a' t l' h
  | true =>
    have hlt : stamp < r.next := hsi.below a stamp hsa
    refine ⟨hi.lin, hi.call, ?_, ?_, ?_, ?_, ?_, ?_, hi.ended, ?_⟩
    · intro p' t hb'
      by_cases hpp : p' = p
      · subst hpp
        simp at hb'
        subst hb'
        refine ⟨by simp, Or.inr ⟨a, l, Or.inl (by simp [slot_set]), Or.inl ?_⟩⟩
        exact hw
      · simp [hpp] at hb'
        obtain ⟨hby, h⟩ := hi.bind p' t hb'
        have hts : t ≠ stamp := fun he => by subst he; rw [hnot] at hby; cases hby
        refine ⟨by simp [hts, hby], ?_⟩
        rcases h with h | ⟨a', l', hsl, hw'⟩
        · exact Or.inl h
        · exact Or.inr ⟨a', l', keep p' t hb' a' l' hsl, hw'⟩
    · intro a' t h
      obtain ⟨hne, h'⟩ := waitKeep a' t h
      have hts : t ≠ stamp := by
        rintro rfl
        rcases h' with h' | ⟨x, h'⟩
        · exact hne (apart a' _ h' rfl)
        · exact hne (apart a' _ h' rfl)
      simp only [Bool.cond_true, update, hts, ite_false]
      exact hi.waiting a' t h'
    · intro a' t l' h
      rcases refKeep a' t l' h with ⟨_, _, h⟩ | ⟨hne, h'⟩
      · cases h
      · have hts : t ≠ stamp := by
          rintro rfl
          rcases h' with h' | h' | h' <;> exact hne (apart a' _ h' rfl)
        simp only [Bool.cond_true, update, hts, ite_false]
        exact hi.refused a' t l' h'
    · intro t ht
      have ht' : r.next ≤ t := ht
      have hts : t ≠ stamp := by omega
      simp only [Bool.cond_true, update, hts, ite_false]
      exact hi.future t ht
    · intro t hn
      have hts : t ≠ stamp := fun he => by subst he; simp at hn
      simp only [Bool.cond_true, update, hts, ite_false] at hn
      exact hi.idle t hn
    · intro t p' hby hnb
      by_cases hts : t = stamp
      · subst hts
        simp at hby
        subst hby
        simp at hnb
      · simp only [Bool.cond_true, update, hts, ite_false] at hby
        apply hi.done t p' hby
        by_cases hpp : p' = p
        · subst hpp; rw [hb]; simp
        · simpa [hpp] using hnb
    · intro p' hp'
      by_cases hpp : p' = p
      · subst hpp
        have hp'' : r.worker p' = .idle := hp'
        rw [hw] at hp''
        cases hp''
      · simpa [hpp] using hi.rested p' hp'

/-- The replay of a popped slot keeps the invariant. -/
theorem rinv_replay {r : Integrated.State} {m : State α W} {b bb : Nat → Option Nat} (hi : RInv jobs r m b bb)
    (a stamp l : Nat) (ran : Bool) (hs : r.slot a = .popped stamp l ran) :
    RInv jobs (r.setSlot a (.replayed stamp l ran)) m b bb := by
  refine ⟨hi.lin, hi.call, ?_, ?_, ?_, hi.future, hi.idle, hi.done, hi.ended, hi.rested⟩
  · intro p t hb
    obtain ⟨hby, h⟩ := hi.bind p t hb
    refine ⟨hby, ?_⟩
    rcases h with h | ⟨a', l', hsl, hw⟩
    · exact Or.inl h
    · refine Or.inr ⟨a', l', ?_, hw⟩
      simp only [slot_set]
      by_cases ha : a' = a
      · subst ha
        rcases hsl with h' | h' <;> rw [hs] at h' <;> cases h'
        exact Or.inr (by simp)
      · simp only [ite_eq_right ha]; exact hsl
  · intro a' t h
    simp only [slot_set] at h
    by_cases ha : a' = a
    · simp only [ite_eq_left ha] at h; rcases h with h | ⟨_, h⟩ <;> cases h
    · simp only [ite_eq_right ha] at h; exact hi.waiting a' t h
  · intro a' t l' h
    simp only [slot_set] at h
    by_cases ha : a' = a
    · simp only [ite_eq_left ha] at h
      rcases h with h | h | h <;> cases h
      exact hi.refused a stamp l (Or.inl hs)
    · simp only [ite_eq_right ha] at h; exact hi.refused a' t l' h

/-- The release of a popped or a replayed slot keeps the invariant, where each pass that runs its call is freed. -/
theorem rinv_release {r : Integrated.State} {m : State α W} {b bb : Nat → Option Nat} (hi : RInv jobs r m b bb)
    (a stamp l : Nat) (ran : Bool) (hs : r.slot a = .popped stamp l ran ∨ r.slot a = .replayed stamp l ran)
    (hd : ∀ p, b p = some stamp → r.worker p = .gone) :
    RInv jobs (r.setSlot a (.released stamp l ran)) m b bb := by
  refine ⟨hi.lin, hi.call, ?_, ?_, ?_, hi.future, hi.idle, hi.done, hi.ended, hi.rested⟩
  · intro p t hb
    obtain ⟨hby, h⟩ := hi.bind p t hb
    refine ⟨hby, ?_⟩
    rcases h with h | ⟨a', l', hsl, hw⟩
    · exact Or.inl h
    · by_cases ha : a' = a
      · subst ha
        have hts : t = stamp := by
          rcases hs with h' | h' <;> rcases hsl with h'' | h'' <;> rw [h'] at h'' <;> cases h'' <;> rfl
        subst hts
        exact Or.inl (hd p hb)
      · refine Or.inr ⟨a', l', ?_, hw⟩
        simp only [slot_set, ite_eq_right ha]; exact hsl
  · intro a' t h
    simp only [slot_set] at h
    by_cases ha : a' = a
    · simp only [ite_eq_left ha] at h; rcases h with h | ⟨_, h⟩ <;> cases h
    · simp only [ite_eq_right ha] at h; exact hi.waiting a' t h
  · intro a' t l' h
    simp only [slot_set] at h
    by_cases ha : a' = a
    · simp only [ite_eq_left ha] at h
      rcases h with h | h | h <;> cases h
      rcases hs with hs | hs
      · exact hi.refused a stamp l (Or.inl hs)
      · exact hi.refused a stamp l (Or.inr (Or.inl hs))
    · simp only [ite_eq_right ha] at h; exact hi.refused a' t l' h

/-- The kill of a live pass keeps the invariant. -/
theorem rinv_kill {r : Integrated.State} {m : State α W} {b bb : Nat → Option Nat} (hi : RInv jobs r m b bb)
    (p l : Nat) (hw : r.worker p = .inPass l) : RInv jobs (r.setWorker p (.dead l)) m b bb := by
  refine ⟨hi.lin, hi.call, ?_, hi.waiting, hi.refused, hi.future, hi.idle, hi.done, ?_, ?_⟩
  · intro p' t hb'
    obtain ⟨hby, h⟩ := hi.bind p' t hb'
    refine ⟨hby, ?_⟩
    by_cases hpp : p' = p
    · subst hpp
      rcases h with h | ⟨a', l', hsl, hw'⟩
      · rw [hw] at h; cases h
      · rw [hw] at hw'
        rcases hw' with h' | h' <;> cases h'
        exact Or.inr ⟨a', l, hsl, Or.inr (by simp [Integrated.State.setWorker])⟩
    · simpa [Integrated.State.setWorker, hpp] using h
  · intro l' p' he
    by_cases hpp : p' = p
    · subst hpp
      have hll : l' ≠ l := fun h => by subst h; exact (hi.ended l' p' he).1 hw
      simp [Integrated.State.setWorker, Ne.symm hll]
    · simpa [Integrated.State.setWorker, hpp] using hi.ended l' p' he
  · intro p' hp'
    by_cases hpp : p' = p
    · subst hpp; simp [Integrated.State.setWorker] at hp'
    · exact hi.rested p' (by simpa [Integrated.State.setWorker, hpp] using hp')

/-- One step of the call of a live pass keeps the invariant. -/
theorem rinv_work (hW : 0 < W) {r : Integrated.State} {m : State α W} {b bb : Nat → Option Nat}
    (hi : RInv jobs r m b bb) (p t : Nat) (hb : b p = some t) : RInv jobs r (step m t) b bb := by
  have hby := (hi.bind p t hb).1
  refine ⟨step_inv hW _ hi.lin t, ?_, hi.bind, hi.waiting, hi.refused, hi.future, ?_, ?_, hi.ended, hi.rested⟩
  · intro t'
    by_cases htt : t' = t
    · subst htt
      obtain ⟨he, hk⟩ := step_call m t'
      rw [he, hk]
      exact hi.call t'
    · rw [step_other _ _ _ htt]
      exact hi.call t'
  · intro t' hn
    have htt : t' ≠ t := fun h => by subst h; rw [hby] at hn; cases hn
    rw [step_other _ _ _ htt]
    exact hi.idle t' hn
  · intro t' p' hby' hnb
    by_cases htt : t' = t
    · subst htt
      rw [hby] at hby'
      cases hby'
      exact absurd hb hnb
    · rw [step_other _ _ _ htt]
      exact hi.done t' p' hby' hnb

/-- The end of a done call keeps the invariant. -/
theorem rinv_finish {r : Integrated.State} {m : State α W} {b bb : Nat → Option Nat} (hi : RInv jobs r m b bb)
    (p t : Nat) (hb : b p = some t) (hd : (m.threads t).phase.isDone = true) :
    RInv jobs r m (update b p none) bb := by
  refine ⟨hi.lin, hi.call, ?_, hi.waiting, hi.refused, hi.future, hi.idle, ?_, hi.ended, ?_⟩
  · intro p' t' hb'
    have hpp : p' ≠ p := fun h => by subst h; simp at hb'
    simp [hpp] at hb'
    exact hi.bind p' t' hb'
  · intro t' p' hby hnb
    by_cases hpp : p' = p
    · subst hpp
      by_cases htt : t' = t
      · subst htt; exact hd
      · apply hi.done t' p' hby
        rw [hb]
        simpa using Ne.symm htt
    · simp [hpp] at hnb
      exact hi.done t' p' hby hnb
  · intro p' hp'
    by_cases hpp : p' = p
    · subst hpp; simp
    · simpa [hpp] using hi.rested p' hp'

/-- The leave of a live pass with no call keeps the invariant. -/
theorem rinv_leave {r : Integrated.State} {m : State α W} {b bb : Nat → Option Nat} (hi : RInv jobs r m b bb)
    (p l : Nat) (hw : r.worker p = .inPass l) (hb : b p = none) : RInv jobs (Compose.ringLeave p l r) m b bb := by
  have e1 : Compose.ringLeave p l r = (r.setLane l (Integrated.laneLeft (r.lane l) p)).setWorker p .idle := by
    simp [Compose.ringLeave, hw]
  rw [e1]
  refine ⟨hi.lin, hi.call, ?_, hi.waiting, hi.refused, hi.future, hi.idle, hi.done, ?_, ?_⟩
  · intro p' t hb'
    have hpp : p' ≠ p := fun h => by subst h; rw [hb] at hb'; cases hb'
    obtain ⟨hby, h⟩ := hi.bind p' t hb'
    refine ⟨hby, ?_⟩
    simpa [Integrated.State.setWorker, Integrated.State.setLane, hpp] using h
  · intro l' p' he
    by_cases hpp : p' = p
    · subst hpp; simp [Integrated.State.setWorker]
    · have he' : (r.lane l').ended p' = true := by
        by_cases hll : l' = l
        · subst hll
          simpa [Integrated.State.setWorker, Integrated.State.setLane, Integrated.laneLeft, hpp] using he
        · simpa [Integrated.State.setWorker, Integrated.State.setLane, hll] using he
      simpa [Integrated.State.setWorker, Integrated.State.setLane, hpp] using hi.ended l' p' he'
  · intro p' hp'
    by_cases hpp : p' = p
    · subst hpp; exact hb
    · exact hi.rested p' (by simpa [Integrated.State.setWorker, Integrated.State.setLane, hpp] using hp')

/-- The calls after the free of a killed pass: the supervisor finishes the call that the pass ran. The invariant of
the calls holds, and each thread does the call of its ticket. Each call but the finished one stays as it was. -/
theorem free_mem (hW : 0 < W) {r : Integrated.State} {m : State α W} {b bb : Nat → Option Nat}
    (hi : RInv jobs r m b bb) (p : Nat) :
    Inv (match b p with | some t => finish m t | none => m) ∧
      (∀ t, ((match b p with | some t => finish m t | none => m).threads t).elem = (jobs t).elem ∧
        ((match b p with | some t => finish m t | none => m).threads t).kind = (jobs t).kind) ∧
      (∀ t, (b p ≠ some t) → (match b p with | some t => finish m t | none => m).threads t = m.threads t) := by
  cases hb : b p with
  | none => exact ⟨hi.lin, hi.call, fun _ _ => rfl⟩
  | some t0 =>
    refine ⟨finish_inv hW _ hi.lin t0, fun t => ?_, fun t ht => ?_⟩
    · by_cases htt : t = t0
      · subst htt
        obtain ⟨he, hk⟩ := finish_call m t
        rw [he, hk]
        exact hi.call t
      · rw [finish_other _ _ _ htt]
        exact hi.call t
    · have htt : t ≠ t0 := fun h => ht (by rw [h])
      exact finish_other _ _ _ htt

/-- The free of a killed pass keeps the invariant. -/
theorem rinv_free (hW : 0 < W) {r : Integrated.State} {m : State α W} {b bb : Nat → Option Nat}
    (hi : RInv jobs r m b bb) (p l : Nat) (hw : r.worker p = .dead l) :
    RInv jobs (Compose.ringLeave p l r) (match b p with | some t => finish m t | none => m) b bb := by
  have e1 : Compose.ringLeave p l r = (r.setLane l (Integrated.laneLeft (r.lane l) p)).setWorker p .gone := by
    simp [Compose.ringLeave, hw]
  rw [e1]
  obtain ⟨hlin, hcall, hkeep⟩ := free_mem jobs hW hi p
  refine ⟨hlin, hcall, ?_, hi.waiting, hi.refused, hi.future, ?_, ?_, ?_, ?_⟩
  · intro p' t hb'
    obtain ⟨hby, h⟩ := hi.bind p' t hb'
    refine ⟨hby, ?_⟩
    by_cases hpp : p' = p
    · subst hpp; left; simp [Integrated.State.setWorker]
    · simpa [Integrated.State.setWorker, Integrated.State.setLane, hpp] using h
  · intro t hn
    have hne : b p ≠ some t := fun h => by rw [(hi.bind p t h).1] at hn; cases hn
    rw [hkeep t hne]
    exact hi.idle t hn
  · intro t p' hby hnb
    have hne : b p ≠ some t := by
      intro h
      have hw2 := (hi.bind p t h).1
      rw [hby] at hw2
      cases hw2
      exact hnb h
    rw [hkeep t hne]
    exact hi.done t p' hby hnb
  · intro l' p' he
    by_cases hpp : p' = p
    · subst hpp; simp [Integrated.State.setWorker]
    · have he' : (r.lane l').ended p' = true := by
        by_cases hll : l' = l
        · subst hll
          simpa [Integrated.State.setWorker, Integrated.State.setLane, Integrated.laneLeft, hpp] using he
        · simpa [Integrated.State.setWorker, Integrated.State.setLane, hll] using he
      simpa [Integrated.State.setWorker, Integrated.State.setLane, hpp] using hi.ended l' p' he'
  · intro p' hp'
    by_cases hpp : p' = p
    · subst hpp; simp [Integrated.State.setWorker] at hp'
    · exact hi.rested p' (by simpa [Integrated.State.setWorker, Integrated.State.setLane, hpp] using hp')

/-- Each step keeps the invariant of the ring, the calls and the maps. -/
theorem estep_rinv (hW : 0 < W) {max k V : Nat} (h1 : 1 ≤ max) {e f : E α W} (hi : EInv max k V jobs e)
    (st : EStep max k V e f) : RInv jobs f.host.ring f.mem f.bound f.boundBy := by
  cases st with
  | @turn h _ hr => show RInv jobs h.ring e.mem e.bound e.boundBy; rw [hr]; exact hi.ring
  | @enter h l _ hr =>
    show RInv jobs h.ring e.mem e.bound e.boundBy
    rw [hr]
    have a := Compose.ring_inv h1 hi.host
    refine rinv_enter jobs hi.ring _ l (a.fresh _ (Nat.le_refl _)) ?_
    rw [a.ended]
    exact ((Compose.reach_inv h1 hi.host).drain l).fresh _ (Nat.le_refl _)
  | grant p l a hw hs => exact rinv_grant jobs hi.ring a hs
  | push p l a stamp intact hw hs => exact rinv_push jobs hi.ring a stamp intact hs
  | pop p l a stamp intact hw hs hb =>
    exact rinv_pop jobs hi.ring (Integrated.grant_once (Compose.reach_ring h1 hi.host)) p l a stamp intact hw hs hb
  | replay p l a stamp l' ran hw hs => exact rinv_replay jobs hi.ring a stamp l' ran hs
  | release a stamp l ran hs hd => exact rinv_release jobs hi.ring a stamp l ran hs hd
  | kill p l hw => exact rinv_kill jobs hi.ring p l hw
  | work p l t hw hb => exact rinv_work jobs hW hi.ring p t hb
  | finish p t hb hd => exact rinv_finish jobs hi.ring p t hb hd
  | @leave h p l _ hr hw hb =>
    show RInv jobs h.ring e.mem e.bound e.boundBy
    rw [hr]
    exact rinv_leave jobs hi.ring p l hw hb
  | @free h p l _ hr hw =>
    show RInv jobs h.ring _ e.bound e.boundBy
    rw [hr]
    exact rinv_free jobs hW hi.ring p l hw

/-- Each step keeps the invariant. -/
theorem estep_inv (hW : 0 < W) {max k V : Nat} (h1 : 1 ≤ max) {e f : E α W} (hi : EInv max k V jobs e)
    (st : EStep max k V e f) : EInv max k V jobs f := by
  refine ⟨?_, estep_rinv jobs hW h1 hi st⟩
  rcases st.host_step with s | s
  · exact .step hi.host s
  · rw [s]; exact hi.host

/-- Each run keeps the invariant, for each count of lanes, workers and passes, and each order of steps. -/
theorem erun_inv (hW : 0 < W) {max k V : Nat} (h1 : 1 ≤ max) {e f : E α W} (hi : EInv max k V jobs e)
    (run : ERun max k V e f) : EInv max k V jobs f := by
  induction run with
  | refl => exact hi
  | step _ st ih => exact estep_inv jobs hW h1 ih st

end Steps

/-! ## What the run gives -/

/-- The pass that popped a ticket stays the one that popped it. -/
theorem estep_boundBy {max k V : Nat} (jobs : Nat → Job α) {e f : E α W} (hi : EInv max k V jobs e)
    (st : EStep max k V e f) (t p : Nat) (h : e.boundBy t = some p) : f.boundBy t = some p := by
  cases st with
  | pop p' l a stamp intact hw hs hb =>
    have hne : t ≠ stamp := fun he => by
      subst he
      rw [hi.ring.waiting a t (Or.inr ⟨intact, hs⟩)] at h
      cases h
    cases intact <;> simp [hne, h]
  | turn => exact h
  | enter => exact h
  | grant => exact h
  | push => exact h
  | replay => exact h
  | release => exact h
  | kill => exact h
  | work => exact h
  | finish => exact h
  | leave => exact h
  | free => exact h

theorem erun_boundBy (hW : 0 < W) {max k V : Nat} (h1 : 1 ≤ max) (jobs : Nat → Job α) {e f : E α W}
    (hi : EInv max k V jobs e) (run : ERun max k V e f) (t p : Nat) (h : e.boundBy t = some p) :
    f.boundBy t = some p := by
  induction run with
  | refl => exact h
  | step r st ih => exact estep_boundBy jobs (erun_inv jobs hW h1 hi r) st t p ih

/-- A pass that runs the call of a ticket stays on its lane, live or killed, or is freed. -/
theorem estep_lane {max k V : Nat} (h1 : 1 ≤ max) (jobs : Nat → Job α) {e f : E α W}
    (hi : EInv max k V jobs e) (st : EStep max k V e f) (p t l : Nat) (hby : e.boundBy t = some p)
    (h : e.bound p = some t → e.host.ring.worker p = .inPass l ∨ e.host.ring.worker p = .dead l ∨
      e.host.ring.worker p = .gone) :
    f.bound p = some t → f.host.ring.worker p = .inPass l ∨ f.host.ring.worker p = .dead l ∨
      f.host.ring.worker p = .gone := by
  intro hb
  cases st with
  | @turn h' _ hr => show h'.ring.worker p = _ ∨ _; rw [hr]; exact h hb
  | @enter h' l' _ hr =>
    show h'.ring.worker p = _ ∨ h'.ring.worker p = _ ∨ h'.ring.worker p = _
    rw [hr]
    have hfresh := (Compose.ring_inv h1 hi.host).fresh e.host.next (Nat.le_refl _)
    have hne : p ≠ e.host.next := fun he => by
      subst he
      rw [hi.ring.rested _ hfresh] at hb
      cases hb
    simpa [Compose.ringEnter, Integrated.State.setWorker, Integrated.State.setLane, hne] using h hb
  | grant => exact h hb
  | push => exact h hb
  | pop p' l' a stamp intact hw hs hb' =>
    have hts : t ≠ stamp := fun he => by
      subst he
      rw [hi.ring.waiting a t (Or.inr ⟨intact, hs⟩)] at hby
      cases hby
    cases intact with
    | false => exact h hb
    | true =>
      by_cases hpp : p = p'
      · subst hpp; simp at hb; exact absurd hb.symm hts
      · simp [hpp] at hb; exact h hb
  | replay => exact h hb
  | release => exact h hb
  | kill p' l' hw =>
    show (e.host.ring.setWorker p' _).worker p = _ ∨ (e.host.ring.setWorker p' _).worker p = _ ∨
      (e.host.ring.setWorker p' _).worker p = _
    by_cases hpp : p = p'
    · subst hpp
      rcases h hb with h' | h' | h' <;> rw [hw] at h' <;> cases h'
      simp [Integrated.State.setWorker]
    · simpa [Integrated.State.setWorker, hpp] using h hb
  | work => exact h hb
  | finish p' t' hb' _ =>
    by_cases hpp : p = p'
    · subst hpp; simp at hb
    · simp [hpp] at hb; exact h hb
  | @leave h' p' l' _ hr hw hb' =>
    show h'.ring.worker p = _ ∨ h'.ring.worker p = _ ∨ h'.ring.worker p = _
    rw [hr]
    have hpp : p ≠ p' := fun he => by subst he; rw [hb'] at hb; cases hb
    simpa [Compose.ringLeave, hw, Integrated.State.setWorker, Integrated.State.setLane, hpp] using h hb
  | @free h' p' l' _ hr hw =>
    show h'.ring.worker p = _ ∨ h'.ring.worker p = _ ∨ h'.ring.worker p = _
    rw [hr]
    by_cases hpp : p = p'
    · subst hpp; simp [Compose.ringLeave, hw, Integrated.State.setWorker]
    · simpa [Compose.ringLeave, hw, Integrated.State.setWorker, Integrated.State.setLane, hpp] using h hb

theorem erun_lane (hW : 0 < W) {max k V : Nat} (h1 : 1 ≤ max) (jobs : Nat → Job α) {e f : E α W}
    (hi : EInv max k V jobs e) (run : ERun max k V e f) (p t l : Nat) (hby : e.boundBy t = some p)
    (h : e.bound p = some t → e.host.ring.worker p = .inPass l ∨ e.host.ring.worker p = .dead l ∨
      e.host.ring.worker p = .gone) :
    f.bound p = some t → f.host.ring.worker p = .inPass l ∨ f.host.ring.worker p = .dead l ∨
      f.host.ring.worker p = .gone := by
  induction run with
  | refl => exact h
  | step r st ih =>
    exact estep_lane h1 jobs (erun_inv jobs hW h1 hi r) st p t l (erun_boundBy hW h1 jobs hi r t p hby) ih

/-- A call whose job pointer failed its check never takes a step: its thread stays before its read. -/
theorem refused_never_runs {max k V : Nat} (jobs : Nat → Job α) (e : E α W) (hi : EInv max k V jobs e)
    (a t l : Nat) (h : e.host.ring.slot a = .popped t l false) : (e.mem.threads t).phase = .idle :=
  hi.ring.idle t (hi.ring.refused a t l (Or.inl h))

/-- One pass at max runs the call of a ticket: the pass that popped it stays the one for each later state. -/
theorem call_once (hW : 0 < W) {max k V : Nat} (h1 : 1 ≤ max) (bits : Nat) (jobs : Nat → Job α) (cells : Nat → α)
    {e f : E α W} (hs : ERun max k V (estart bits jobs cells) e) (hf : ERun max k V e f) (t p : Nat)
    (h : e.boundBy t = some p) : f.boundBy t = some p :=
  erun_boundBy hW h1 jobs (erun_inv jobs hW h1 (estart_inv max k V bits jobs cells) hs) hf t p h

/-- A pass that runs a call holds its lane, the lane is in a pass in the open count, and a popped or a replayed slot
of the ticket names that lane. -/
theorem call_in_pass {max k V : Nat} (h1 : 1 ≤ max) (jobs : Nat → Job α) (e : E α W) (hi : EInv max k V jobs e)
    (p t l : Nat) (hb : e.bound p = some t) (hw : e.host.ring.worker p = .inPass l) :
    (e.host.drains l).holder = some p ∧ e.host.lanes.lane l = .pass ∧
      ∃ a, e.host.ring.slot a = .popped t l true ∨ e.host.ring.slot a = .replayed t l true := by
  obtain ⟨hhold, hpass⟩ := Compose.ring_in_pass h1 hi.host p l (Or.inl hw)
  obtain ⟨_, h⟩ := hi.ring.bind p t hb
  rcases h with h | ⟨a, l', hp, hw'⟩
  · rw [hw] at h; cases h
  · have hll : l' = l := by
      rw [hw] at hw'
      rcases hw' with h | h <;> cases h
      rfl
    subst hll
    exact ⟨hhold, hpass, a, hp⟩

/-- A drain reads the lane word of a call in progress, and reads the lane word over after a run. It then finds the
call done, or its pass freed by the supervisor. The growths, the contractions, the sleeps, the replays and the
releases are steps of the run. So a writer that drains does not overlap a call. -/
theorem drain_waits_for_call (hW : 0 < W) {max k V : Nat} (h1 : 1 ≤ max) (jobs : Nat → Job α) {e f : E α W}
    (hi : EInv max k V jobs e) (run : ERun max k V e f) (p t l : Nat) (hb : e.bound p = some t)
    (hw : e.host.ring.worker p = .inPass l) (ho : Drain.over (e.host.drains l) (f.host.drains l) = true) :
    (f.mem.threads t).phase.isDone = true ∨ f.host.ring.worker p = .gone := by
  obtain ⟨hhold, _, _⟩ := call_in_pass h1 jobs e hi p t l hb hw
  have hend := Drain.over_means_ended p (Compose.drain_inv h1 hi.host l) hhold
    (Compose.drain_follows h1 hi.host run.host_steps l) ho
  have ht := erun_inv jobs hW h1 hi run
  have hring : (f.host.ring.lane l).ended p = true := by
    rw [(Compose.ring_inv h1 ht.host).ended]; exact hend
  have hby0 := (hi.ring.bind p t hb).1
  have hby := erun_boundBy hW h1 jobs hi run t p hby0
  by_cases hbt : f.bound p = some t
  · obtain ⟨hni, hnd⟩ := ht.ring.ended l p hring
    rcases erun_lane hW h1 jobs hi run p t l hby0 (fun _ => Or.inl hw) hbt with h | h | h
    · exact absurd h hni
    · exact absurd h hnd
    · exact Or.inr h
  · exact Or.inl (ht.ring.done t p hby hbt)

/-- No two calls hold one element at the same time, end to end. -/
theorem exclusive (hW : 0 < W) {max k V : Nat} (h1 : 1 ≤ max) (bits : Nat) (jobs : Nat → Job α) (cells : Nat → α)
    {e : E α W} (hs : ERun max k V (estart bits jobs cells) e) (u v : Nat) (huv : u ≠ v)
    (hu : (e.mem.threads u).phase.holds = true) (hv : (e.mem.threads v).phase.holds = true) :
    (e.mem.threads u).elem ≠ (e.mem.threads v).elem :=
  fun he => huv ((erun_inv jobs hW h1 (estart_inv max k V bits jobs cells) hs).ring.lin.apart u v hu hv he)

/-- The free of a killed pass finishes its call. So the call holds no claim after the free, and its element is free
for each other call. The calls here are the calls that the step `free` leaves. -/
theorem freed_holds_nothing (e : E α W) (p t : Nat) (hb : e.bound p = some t) :
    ((match e.bound p with | some t => finish e.mem t | none => e.mem).threads t).phase.holds = false := by
  simp only [hb]
  exact finish_releases e.mem t

/-- A sleeper asleep on the watched lane has the word at the value it slept on and the lane held, or a wake owed or
out. `Compose.no_lost_wake` holds of the host of each state that a run reaches. -/
theorem no_lost_wake (hW : 0 < W) {max k V : Nat} (h1 : 1 ≤ max) (bits : Nat) (jobs : Nat → Job α)
    (cells : Nat → α) {e : E α W} (hs : ERun max k V (estart bits jobs cells) e) {t : Wake.Word}
    (ha : e.host.watch.sleeper = .asleep t) :
    (e.host.watch.word = t ∧ e.host.lanes.lane V ≠ .free) ∨ e.host.watch.pending = true ∨
      e.host.watch.owed = true :=
  Compose.no_lost_wake h1 (erun_inv jobs hW h1 (estart_inv max k V bits jobs cells) hs).host ha

/-! ## The generation field of the watched lane -/

/-- The generation field of a lane word of `w` bits after a count of `n` fetch-adds. The field has the bits from bit 3
up, and so it holds `n` modulo `2 ^ (w - 3)`. -/
def fieldOf (w n : Nat) : Nat := n % 2 ^ (w - 3)

/-- The mask of the generation field, as `LaneWord.counted` writes it, is `2 ^ (w - 3) - 1`. -/
theorem field_mask (w : Nat) : ((~~~0 : BitVec w) >>> 3).toNat = 2 ^ (w - 3) - 1 := by
  have h0 : (0 : BitVec w).toNat = 0 := by simp
  rw [BitVec.toNat_ushiftRight, BitVec.toNat_not, h0, Nat.shiftRight_eq_div_pow]
  by_cases hw : 3 ≤ w
  · have hs : 2 ^ w = 2 ^ (w - 3) * 8 := by
      rw [show (8 : Nat) = 2 ^ 3 by rfl, ← Nat.pow_add]
      congr 1
      omega
    have hp : 0 < 2 ^ (w - 3) := Nat.two_pow_pos _
    rw [hs, show (2 : Nat) ^ 3 = 8 by rfl]
    omega
  · have hz : w - 3 = 0 := by omega
    have hl : 2 ^ w ≤ 2 ^ 2 := Nat.pow_le_pow_right (by decide) (by omega)
    rw [hz, show (2 : Nat) ^ 3 = 8 by rfl]
    simp only [Nat.pow_zero]
    have : (2 : Nat) ^ 2 = 4 := by rfl
    omega

/-- A count of the generation adds one modulo the field, `2 ^ (w - 3)`. -/
theorem counted_toNat {w : Nat} (g : BitVec w) :
    (LaneWord.counted g).toNat = (g.toNat + 1) % 2 ^ (w - 3) := by
  simp only [LaneWord.counted, BitVec.toNat_and, field_mask, BitVec.toNat_add, BitVec.natCast_eq_ofNat,
    BitVec.toNat_ofNat]
  rw [Nat.and_two_pow_sub_one_eq_mod, Nat.add_mod_mod]
  exact Nat.mod_mod_of_dvd _ (Nat.pow_dvd_pow 2 (Nat.sub_le w 3))

/-- A fetch-add counts the futex model's generation by one and the field by one. So the field still holds the count
modulo the field. -/
theorem field_counted {d : Drain.State} {g : Nat} (hg : d.generation.toNat = fieldOf d.width g) :
    (LaneWord.counted d.generation).toNat = fieldOf d.width (g + 1) := by
  rw [counted_toNat, hg, fieldOf, fieldOf, Nat.mod_add_mod]

/-- The field of the watched lane after a step that changes lane l of the drain and the watched word as lane l. -/
theorem field_at {s t : Compose.State} {V l : Nat} (d : Drain.State) (f : Wake.State → Wake.State)
    (ih : (s.drains V).generation.toNat = fieldOf (s.drains V).width s.watch.word.generation)
    (hd : t.drains = Compose.setD s.drains l d) (hw : t.watch = Compose.onWatch V l f s.watch)
    (hf : l = V → d.generation.toNat = fieldOf d.width (f s.watch).word.generation) :
    (t.drains V).generation.toNat = fieldOf (t.drains V).width t.watch.word.generation := by
  rw [hd, hw]
  by_cases e : l = V
  · subst e
    have h1 : Compose.setD s.drains l d l = d := by simp [Compose.setD]
    have h2 : Compose.onWatch l l f s.watch = f s.watch := by simp [Compose.onWatch]
    rw [h1, h2]
    exact hf rfl
  · have h1 : Compose.setD s.drains l d V = s.drains V := by simp [Compose.setD, Ne.symm e]
    have h2 : Compose.onWatch V l f s.watch = s.watch := by simp [Compose.onWatch, e]
    rw [h1, h2]
    exact ih

theorem onWatch_id (V l : Nat) (x : Wake.State) : Compose.onWatch V l id x = x := by
  unfold Compose.onWatch; split <;> rfl

/-- Each step of `Compose.lean` keeps the field of the watched lane at the count of `Wake.lean` modulo the field. -/
theorem step_field {max k V : Nat} {s t : Compose.State} (st : Compose.Step max k V s t)
    (ih : (s.drains V).generation.toNat = fieldOf (s.drains V).width s.watch.word.generation) :
    (t.drains V).generation.toNat = fieldOf (t.drains V).width t.watch.word.generation := by
  cases st with
  | @enter w r l q _ _ _ _ =>
    exact field_at (l := l) _ Compose.wEnter ih rfl rfl (fun e => by subst e; exact ih)
  | @takeFree w r q _ _ _ =>
    exact field_at (l := r) _ Compose.wEnter ih rfl rfl (fun e => by subst e; exact ih)
  | @claim w c _ _ _ =>
    exact field_at (l := c - 1) _ Compose.wEnter ih rfl rfl (fun e => by rw [e]; exact ih)
  | @takeClosed w r q _ _ _ =>
    exact field_at (l := r) _ (Compose.wChange true) ih rfl rfl (fun e => by subst e; exact field_counted ih)
  | @grow w l q b _ _ _ _ =>
    exact field_at (l := l) _ id ih rfl (onWatch_id V l _).symm (fun e => by subst e; exact ih)
  | @giveBack w l q b _ _ _ =>
    refine field_at (l := l) _ (Compose.wChange b) ih rfl rfl (fun e => ?_)
    subst e
    cases b
    · exact field_counted ih
    · exact field_counted ih
  | @leave w l p _ _ _ =>
    exact field_at (l := l) _ (Compose.wChange false) ih rfl rfl (fun e => by subst e; exact field_counted ih)
  | @release w c _ _ _ =>
    exact field_at (l := c - 1) _ (Compose.wChange false) ih rfl rfl
      (fun e => by rw [e]; exact field_counted ih)
  | @finish w c _ _ =>
    exact field_at (l := c - 1) _ (Compose.wChange true) ih rfl rfl
      (fun e => by rw [e]; exact field_counted ih)
  | wake =>
    show _ = fieldOf _ (Compose.wClear s.watch).word.generation
    unfold Compose.wClear
    split <;> exact ih
  | @sleeper x st =>
    show (s.drains V).generation.toNat = fieldOf (s.drains V).width x.word.generation
    rcases st.word with e | e <;> rw [e] <;> exact ih
  | ring => exact ih
  | start => exact ih
  | reread => exact ih
  | join => exact ih
  | readTop => exact ih
  | readQueue => exact ih
  | refused => exact ih
  | shut => exact ih

/-- On each state that the steps of `Compose.lean` reach, the field of the watched lane word holds the count of the
fetch-adds of `Wake.lean` modulo the field. -/
theorem reach_field {max k V : Nat} {s : Compose.State} (r : Compose.Reach max k V s) :
    (s.drains V).generation.toNat = fieldOf (s.drains V).width s.watch.word.generation := by
  induction r with
  | rest width => simp [Compose.rest, Compose.drainRest, fieldOf]
  | step _ st ih => exact step_field st ih

/-- End to end, the field of the watched lane word holds the count of the fetch-adds of `Wake.lean` modulo the
field. So `no_lost_wake` speaks of the word that the C compares, up to the roll of the field. -/
theorem watch_field (hW : 0 < W) {max k V : Nat} (h1 : 1 ≤ max) (bits : Nat) (jobs : Nat → Job α)
    (cells : Nat → α) {e : E α W} (hs : ERun max k V (estart bits jobs cells) e) :
    (e.host.drains V).generation.toNat = fieldOf (e.host.drains V).width e.host.watch.word.generation :=
  reach_field (erun_inv jobs hW h1 (estart_inv max k V bits jobs cells) hs).host

/-! ## The sequential order end to end -/

/-- Each step end to end leaves the calls as they were, or takes steps of one call. -/
theorem estep_mem {max k V : Nat} {e f : E α W} (st : EStep max k V e f) : ∃ sched, f.mem = run e.mem sched := by
  cases st with
  | work p l a => exact ⟨[a], rfl⟩
  | @free h p l _ _ _ =>
    show ∃ sched, (match e.bound p with | some a => finish e.mem a | none => e.mem) = run e.mem sched
    cases e.bound p with
    | some a =>
      rcases finish_steps e.mem a with h | h | h
      · exact ⟨[], h⟩
      · exact ⟨[a], h⟩
      · exact ⟨[a, a], h⟩
    | none => exact ⟨[], rfl⟩
  | turn => exact ⟨[], rfl⟩
  | enter => exact ⟨[], rfl⟩
  | grant => exact ⟨[], rfl⟩
  | push => exact ⟨[], rfl⟩
  | pop => exact ⟨[], rfl⟩
  | replay => exact ⟨[], rfl⟩
  | release => exact ⟨[], rfl⟩
  | kill => exact ⟨[], rfl⟩
  | finish => exact ⟨[], rfl⟩
  | leave => exact ⟨[], rfl⟩

/-- Each run end to end keeps the invariant of the order of `Linearizable.lean`. -/
theorem erun_loginv {max k V : Nat} (calls : Nat → Thread α W) (init : Nat → α) {e f : E α W}
    (hl : LogInv calls init e.mem) (r : ERun max k V e f) : LogInv calls init f.mem := by
  induction r with
  | refl => exact hl
  | step _ st ih =>
    obtain ⟨sched, h⟩ := estep_mem st
    rw [h]
    exact run_loginv calls init _ ih sched

/-- A run end to end only adds to the log. -/
theorem erun_log {max k V : Nat} {e f : E α W} (r : ERun max k V e f) : ∃ m, f.mem.log = e.mem.log ++ m := by
  induction r with
  | refl => exact ⟨[], by simp⟩
  | step _ st ih =>
    obtain ⟨m, hm⟩ := ih
    obtain ⟨sched, h⟩ := estep_mem st
    obtain ⟨m', hm'⟩ := run_log_prefix _ sched
    exact ⟨m ++ m', by rw [h, hm', hm, List.append_assoc]⟩

/-- The calls of the start, each before its read. -/
def callsOf (jobs : Nat → Job α) : Nat → Thread α W := fun a => ⟨(jobs a).elem, (jobs a).kind, .idle⟩

/-- End to end, the run is linearizable. The model is the calls of the log replayed one at a time, and each call is
in the log once at max. A reader after its work gives the replay of the calls before it. A call that ended before
another call made its claim comes first in the log. -/
theorem linearizable (hW : 0 < W) {max k V : Nat} (h1 : 1 ≤ max) (bits : Nat) (jobs : Nat → Job α)
    (cells : Nat → α) {e f : E α W} (hs : ERun max k V (estart bits jobs cells) e) (hf : ERun max k V e f) :
    e.mem.model = replay (callsOf (W := W) jobs) cells e.mem.log ∧ e.mem.log.Nodup ∧
      (∀ a r, (jobs a).kind = .get → (e.mem.threads a).phase.result = some r →
        r = some (replay (callsOf (W := W) jobs) cells (before e.mem.log a) (jobs a).elem)) ∧
      (∀ a b, (e.mem.threads a).phase.isDone = true → (e.mem.threads b).phase.before = true →
        ∃ pre post, f.mem.log = pre ++ post ∧ a ∈ pre ∧ b ∉ pre) := by
  have h0 : LogInv (callsOf jobs) cells (estart bits jobs cells : E α W).mem := start_log cells _ fun _ => rfl
  have hl := erun_loginv (callsOf jobs) cells h0 hs
  have hi := erun_inv jobs hW h1 (estart_inv max k V bits jobs cells) hs
  refine ⟨hl.model, hl.nodup, ?_, ?_⟩
  · intro a r ha hr
    have ha' : (e.mem.threads a).kind = .get := by rw [(hl.call a).2]; exact ha
    have hm : a ∈ e.mem.log := by
      rw [hl.mem a]
      cases hp : (e.mem.threads a).phase <;> simp_all [Phase.result, Phase.before]
    rw [hi.ring.lin.result a r ha' hr, hl.reads a ha' hm, (hl.call a).1]
    rfl
  · intro a b ha hb
    obtain ⟨more, hm⟩ := erun_log hf
    refine ⟨_, more, hm, (hl.mem a).2 (done_not_before _ ha), fun h => ?_⟩
    rw [(hl.mem b).1 h] at hb
    cases hb

/-! ## Two lanes -/

/-- Two writes of element `0`: slot `0` writes `1` and slot `1` writes `2`. -/
def twoWrites : Nat → Job Nat := fun a => if a = 0 then ⟨0, .put 1⟩ else ⟨0, .put 2⟩

/-- The start of the witnesses: lane words of 32 bits, the calls of `twoWrites`, and each cell at `0`. -/
def twoStart : E Nat 8 := estart 32 twoWrites (fun _ => 0)

/-- Worker `0` enters lane `0` as pass `0`. Worker `1` finds no free lane below the open count, grows the manifold,
and takes lane `1` as pass `1`. Pass `0` grants and pushes slots `0` and `1`, and pass `1` pops slot `1`. -/
theorem popped_reachable :
    ∃ e : E Nat 8, ERun 2 2 0 twoStart e ∧ e.bound 1 = some 1 ∧ e.host.ring.worker 1 = .inPass 1 ∧
      e.host.ring.slot 0 = .pushed 0 true ∧ e.host.lanes.count = 2 := by
  have r1 := ERun.step (ERun.refl (max := 2) (k := 2) (V := 0) twoStart)
    (EStep.turn (Compose.Step.start (w := 0) (by decide) rfl) rfl)
  have r2 := ERun.step r1 (EStep.enter 0 (Compose.Step.enter (w := 0) (l := 0) (by decide) rfl (by decide) rfl) rfl)
  have r3 := ERun.step r2 (EStep.turn (Compose.Step.start (w := 1) (by decide) rfl) rfl)
  have r4 := ERun.step r3 (EStep.turn (Compose.Step.takeFree (w := 1) (by decide) rfl rfl) rfl)
  have r5 := ERun.step r4 (EStep.enter 1 (Compose.Step.grow (w := 1) (by decide) rfl rfl (by decide)) rfl)
  have r6 := ERun.step r5 (EStep.grant 0 0 0 rfl (.inl rfl))
  have r7 := ERun.step r6 (EStep.push 0 0 0 0 true rfl rfl)
  have r8 := ERun.step r7 (EStep.grant 0 0 1 rfl (.inl rfl))
  have r9 := ERun.step r8 (EStep.push 0 0 1 1 true rfl rfl)
  have r10 := ERun.step r9 (EStep.pop 1 1 1 1 true rfl rfl rfl)
  exact ⟨_, r10, rfl, rfl, rfl, rfl⟩

/-- From `popped_reachable`, pass `1` does the call of slot `1` to the end, and worker `1` leaves lane `1`. Then
pass `0` pops slot `0`, does its call, and worker `0` leaves lane `0`. The turnstile gives the passes no order, so the
call of slot `1` lands before the call of slot `0`, and element `0` ends at `1`, the write of slot `0`. -/
theorem two_lanes_reorder : ∃ e : E Nat 8, ERun 2 2 0 twoStart e ∧ e.mem.cells 0 = 1 := by
  have r1 := ERun.step (ERun.refl (max := 2) (k := 2) (V := 0) twoStart)
    (EStep.turn (Compose.Step.start (w := 0) (by decide) rfl) rfl)
  have r2 := ERun.step r1 (EStep.enter 0 (Compose.Step.enter (w := 0) (l := 0) (by decide) rfl (by decide) rfl) rfl)
  have r3 := ERun.step r2 (EStep.turn (Compose.Step.start (w := 1) (by decide) rfl) rfl)
  have r4 := ERun.step r3 (EStep.turn (Compose.Step.takeFree (w := 1) (by decide) rfl rfl) rfl)
  have r5 := ERun.step r4 (EStep.enter 1 (Compose.Step.grow (w := 1) (by decide) rfl rfl (by decide)) rfl)
  have r6 := ERun.step r5 (EStep.grant 0 0 0 rfl (.inl rfl))
  have r7 := ERun.step r6 (EStep.push 0 0 0 0 true rfl rfl)
  have r8 := ERun.step r7 (EStep.grant 0 0 1 rfl (.inl rfl))
  have r9 := ERun.step r8 (EStep.push 0 0 1 1 true rfl rfl)
  have r10 := ERun.step r9 (EStep.pop 1 1 1 1 true rfl rfl rfl)
  have r11 := ERun.step r10 (EStep.work 1 1 1 rfl rfl)
  have r12 := ERun.step r11 (EStep.work 1 1 1 rfl rfl)
  have r13 := ERun.step r12 (EStep.work 1 1 1 rfl rfl)
  have r14 := ERun.step r13 (EStep.work 1 1 1 rfl rfl)
  have r15 := ERun.step r14 (EStep.finish 1 1 rfl (by decide))
  have r16 := ERun.step r15 (EStep.leave 1 1 (Compose.Step.leave (w := 1) (p := 1) (by decide) rfl rfl) rfl rfl rfl)
  have r17 := ERun.step r16 (EStep.pop 0 0 0 0 true rfl rfl rfl)
  have r18 := ERun.step r17 (EStep.work 0 0 0 rfl rfl)
  have r19 := ERun.step r18 (EStep.work 0 0 0 rfl rfl)
  have r20 := ERun.step r19 (EStep.work 0 0 0 rfl rfl)
  have r21 := ERun.step r20 (EStep.work 0 0 0 rfl rfl)
  exact ⟨_, r21, by decide⟩

/-- A slot runs two calls, one after the other. Pass `0` pops ticket `0` from slot `0`, does its call, and replays the
slot. The writer releases the slot, and pass `0` grants it ticket `1`, pushes and pops it, and does the call of ticket
`1`. Element `0` ends at `2`, the write of ticket `1`. -/
theorem slot_reused : ∃ e : E Nat 8, ERun 1 1 0 twoStart e ∧ e.host.ring.slot 0 = .popped 1 0 true ∧
    e.mem.cells 0 = 2 := by
  have r1 := ERun.step (ERun.refl (max := 1) (k := 1) (V := 0) twoStart)
    (EStep.turn (Compose.Step.start (w := 0) (by decide) rfl) rfl)
  have r2 := ERun.step r1 (EStep.enter 0 (Compose.Step.enter (w := 0) (l := 0) (by decide) rfl (by decide) rfl) rfl)
  have r3 := ERun.step r2 (EStep.grant 0 0 0 rfl (.inl rfl))
  have r4 := ERun.step r3 (EStep.push 0 0 0 0 true rfl rfl)
  have r5 := ERun.step r4 (EStep.pop 0 0 0 0 true rfl rfl rfl)
  have r6 := ERun.step r5 (EStep.work 0 0 0 rfl rfl)
  have r7 := ERun.step r6 (EStep.work 0 0 0 rfl rfl)
  have r8 := ERun.step r7 (EStep.work 0 0 0 rfl rfl)
  have r9 := ERun.step r8 (EStep.work 0 0 0 rfl rfl)
  have r10 := ERun.step r9 (EStep.finish 0 0 rfl (by decide))
  have r11 := ERun.step r10 (EStep.replay 0 0 0 0 0 true rfl rfl)
  have r12 := ERun.step r11 (EStep.release 0 0 0 true (.inr rfl) (fun p h => by
    by_cases hp : p = 0
    · subst hp; exact absurd h (by decide)
    · simp [update, hp, twoStart, estart] at h))
  have r13 := ERun.step r12 (EStep.grant 0 0 0 rfl (.inr ⟨0, 0, true, rfl⟩))
  have r14 := ERun.step r13 (EStep.push 0 0 0 1 true rfl rfl)
  have r15 := ERun.step r14 (EStep.pop 0 0 0 1 true rfl rfl rfl)
  have r16 := ERun.step r15 (EStep.work 0 0 1 rfl rfl)
  have r17 := ERun.step r16 (EStep.work 0 0 1 rfl rfl)
  have r18 := ERun.step r17 (EStep.work 0 0 1 rfl rfl)
  have r19 := ERun.step r18 (EStep.work 0 0 1 rfl rfl)
  exact ⟨_, r19, rfl, by decide⟩

end LocusCarcerum.EndToEnd
