import EmbeddedTypes.Manifold.Open
import EmbeddedTypes.Manifold.Queue
import EmbeddedTypes.Manifold.Wake
import EmbeddedTypes.Manifold.Drain
import EmbeddedTypes.Integrated

/-!
# embedded_types, the manifold as one model

`Open.lean`, `Queue.lean`, `Wake.lean` and `Drain.lean` each model one word of the turnstile. This file puts them in
one state: the lanes and the open count of `Open.lean`, the queue word of `Queue.lean`, and the word and the sleeper
of one watched lane, W, from `Wake.lean`. Each lane also has its state of `Drain.lean`: the bits, the generation, the
pass that holds it, and the passes that ended on it. Each pass takes a new id from a count. The state also holds the
state of `Integrated.lean`: the slots of the ticket ring, the counter of the grantor, and each pass by its id as a
worker of that file. Each of k workers has a place in the C, and each step of a worker is one atomic operation of
`embed_turnstile_enter` or `embed_turnstile_leave`.

A pass grants, pushes, pops, replays and releases slots, and the supervisor kills a pass. These are the steps of
`Integrated.PassStep`, and they change only the ring. A killed pass takes no step of the ring. The C frees the lane
of a killed pass with the `embed_turnstile_leave` of the supervisor, with the lane that the popped word records. Here
that leave is the step `leave` of the pass, and on the ring it is the free.

The entry reads the open count and spills over the lanes below it. A worker that finds no free lane joins the queue
and grows the manifold. The growth takes the lane at the count with a compare-and-swap, from free or from closed, and
then swaps the count up. Where the swap fails, the worker gives the lane back as it was and reads the count again.
The worker leaves the queue in the step that takes its lane.

The leave is one fetch-add that frees the lane. Then the worker reads the open count. Where its lane was the top
lane, it reads the queue word, and where that word is 0 and more than one lane is open, it contracts. The contraction
claims the top lane, swaps the count down, and closes the lane. Each landed close starts the loop again one lane
lower. A claim of a lane that is not free, or a swap that fails, ends the leave.

The C clears the sleeper bit of a lane word after a fetch-add that saw it, and after a growth that took a word with
it. A wake follows each clear. Here the worker that did that operation goes to the place `clearing`, and its next
step is the clear and the wake. The sleeper of the watched lane, and each other sleeper on it, take the steps of
`Wake.SleeperStep`: the read, the fetch-or, the sleep, the end of the sleep, and the next read. No sleeper clears the
bit, and `Wake.lean` proves that each of these steps keeps the mark of a fetch-add and sets at most the bit.

The theorems up to `no_lost_wake` are safety. `pending_cleared` and `moved_word_woken` are liveness under weak
fairness for the clear: a worker in `clearing` takes its step at some later state. No theorem here proves that a pass
or a leave ends.

The theorems:

- `step_open`, `step_queue` and `step_wake`. Each step is one step of each of the three models, or leaves that
  model as it was. So `reach_open`, `reach_queue` and `reach_wake` hold: each state that the steps reach projects to
  a state that each model reaches. Each theorem of the three files then holds in this model.

- `holders_apart`. Two workers that hold one lane are one worker. A pass, a growth and a contraction each hold the
  lane that they take, and no step takes a lane that another worker holds.

- `holder_agrees`. A worker in a pass holds a lane in the pass state, and the same for each hold.

- `pass_below_open`. Each worker in a pass holds a lane below the open count.

- `queue_counts_workers`. The queue word is the count of the workers in the queue. So a leave that reads 0 finds
  no worker in the queue at that read (`empty_read_no_worker`).

- `watched_busy`. The busy bit of the watched word is set where the lane is not free.

- `no_lost_wake`. A sleeper asleep on the watched lane has a wake owed or out, or the word is still the value it
  slept on, and a worker holds the lane or the lane is closed.

- `pending_owed`. A fetch-add that saw the bit has a worker in `clearing`, and the clear is a step from that state.
  `clearing_stays`: the worker stays in that place until its own step.

- `pending_cleared`. In a fair run, a state with a fetch-add that saw the bit has a later state where the clear came
  and the wake is out.

- `moved_word_woken`. In a fair run, a sleeper asleep on a word that moved has the wake out, at that state or at a
  later one.

- `step_drain`. Each step is one step of `Drain.lean` on each lane, or leaves that lane as it was. So
  `drain_follows` holds: between two states of this model, each lane follows in `Drain.lean`. `drain_inv` gives the
  invariant of `Drain.lean` on each lane, and `pass_recorded` gives each worker in a pass an id that its lane records.

- `drain_sees_end`. The theorem `Drain.drain_lane_complete` on each lane, with the growths, the contractions and the
  sleeps as steps between the fence of the drain, its read, and the end of its wait.

- `step_ring`. Each step is one step of `Integrated.lean` on the ring, or leaves the ring as it was. So `reach_ring`
  holds: the ring of each reachable state is a state that the steps of `Integrated.lean` reach. Each theorem of that
  file then holds of the ring, and `ring_follows` gives its theorems over later states.

- `pass_in_ring` and `ring_in_pass`. A worker in a pass on a lane is a pass of the ring on that lane, live or
  killed, by the id that the lane records. A pass of the ring on a lane is the pass that the lane records, and the
  lane is in a pass.

- `contraction_reachable`. The steps reach a state where a worker grew the manifold, left, and closed the lane
  again, while another worker holds a pass. The lane of the drain records the end of that pass. So the theorems above
  hold of states where a growth and a contraction ran.

- `free_reachable`. The steps reach a state where a pass popped a slot, the supervisor killed it, and the free ended
  its pass. So the theorems of the ring hold of states where a free ran.
-/

namespace EmbeddedTypes.Manifold.Compose

/-- The place of a worker in the enter and the leave of the C. -/
inductive Pc where
  | idle
  /-- The worker read r lanes open, and it tries the lanes below r. -/
  | spilling (queued : Bool) (r : Nat)
  /-- The compare-and-swap of a growth took lane l, from closed where `fromClosed` is true. -/
  | growing (queued : Bool) (l : Nat) (fromClosed : Bool)
  | pass (l : Nat)
  /-- The fetch-add of the leave freed lane l. -/
  | left (l : Nat)
  /-- The leave read c lanes open, and its lane was the top lane. -/
  | cascade (c : Nat)
  /-- The leave read the queue word at 0 with c lanes open, above 1. -/
  | claiming (c : Nat)
  /-- The contraction holds lane c - 1, before its swap of the count. -/
  | held (c : Nat)
  /-- The swap of the count landed, and the close of lane c - 1 is to come. -/
  | sealing (c : Nat)
  /-- The operation before saw the sleeper bit on the watched word. The clear and the wake are to come, and then the
  worker goes on at `next`. -/
  | clearing (next : Pc)
  deriving DecidableEq

/-- A worker in the queue. -/
def Pc.queued : Pc → Bool
  | .spilling q _ => q
  | .growing q _ _ => q
  | .clearing n => n.queued
  | _ => false

/-- The lane that a worker holds, and the state of that lane that the hold names. -/
def Pc.hold : Pc → Option (Nat × Open.Lane)
  | .pass l => some (l, .pass)
  | .growing _ l b => some (l, .growing b)
  | .held c => some (c - 1, .held)
  | .sealing c => some (c - 1, .sealing)
  | .clearing n => n.hold
  | _ => none

/-- The state that a hold names is not free and not closed. -/
theorem hold_busy {p : Pc} {l : Nat} {v : Open.Lane} (h : p.hold = some (l, v)) : v ≠ .free ∧ v ≠ .closed := by
  induction p with
  | clearing n ih => exact ih h
  | _ =>
    simp only [Pc.hold, Option.some.injEq, Prod.mk.injEq, reduceCtorEq] at h <;>
      (obtain ⟨_, rfl⟩ := h; exact ⟨by simp, by simp⟩)

structure State where
  lanes : Open.State
  queue : Queue.State
  watch : Wake.State
  pc : Nat → Pc
  /-- The state of each lane as `Drain.lean` holds it: the bits, the generation, the pass that holds it, and the
  passes that ended on it. -/
  drains : Nat → Drain.State
  /-- The id of the next pass. Each pass takes a new id. -/
  next : Nat
  /-- The state of `Integrated.lean`: the lane word of each pass, each pass by its id as a worker, the slots of the
  ring and the counter of the grantor. -/
  ring : Integrated.State

/-- A lane of the drain at rest, with a generation of the given width. -/
def drainRest (width : Nat) : Drain.State := ⟨width, false, false, 0, none, fun _ => false⟩

/-- At rest: one lane open, each lane free, the queue empty, the watched word 0, and each worker idle. -/
def rest (width : Nat) : State :=
  { lanes := Open.rest, queue := ⟨0, 0⟩, watch := ⟨⟨false, 0, false⟩, .idle, false, false⟩,
    pc := fun _ => .idle, drains := fun _ => drainRest width, next := 0, ring := Integrated.rest width }

/-- The lanes of the drain with lane l changed. -/
def setD (f : Nat → Drain.State) (l : Nat) (d : Drain.State) : Nat → Drain.State :=
  fun m => if m = l then d else f m

/-- The steps of `Drain.lean`, as functions on a lane. -/
def dEnter (p : Nat) (d : Drain.State) : Drain.State := { d with busy := true, holder := some p }
def dClaim (d : Drain.State) : Drain.State := { d with busy := true, holder := none }
def dLeave (p : Nat) (d : Drain.State) : Drain.State :=
  { d with busy := false, generation := LaneWord.counted d.generation, holder := none,
           ended := fun q => if q = p then true else d.ended q }
def dShut (d : Drain.State) : Drain.State := { d with closed := true, generation := LaneWord.counted d.generation }
def dFree (d : Drain.State) : Drain.State :=
  { d with busy := false, closed := false, generation := LaneWord.counted d.generation }
def dTakeover (d : Drain.State) : Drain.State :=
  { d with closed := false, generation := LaneWord.counted d.generation }
def dAdopt (p : Nat) (d : Drain.State) : Drain.State := { d with holder := some p }
/-- The give-back of a growth: a close where the lane was closed, a release where it was free. -/
def dBack (b : Bool) (d : Drain.State) : Drain.State := if b then dShut d else dFree d

/-- The entry of pass p on lane l, as the step `enter` of `Integrated.lean`. -/
def ringEnter (p l : Nat) (r : Integrated.State) : Integrated.State :=
  (r.setLane l (Integrated.laneEntered (r.lane l) p)).setWorker p (.inPass l)

/-- The leave of pass p on lane l. Where the supervisor killed the pass, this leave is its free, and the pass is
gone. -/
def ringLeave (p l : Nat) (r : Integrated.State) : Integrated.State :=
  (r.setLane l (Integrated.laneLeft (r.lane l) p)).setWorker p (if r.worker p = .dead l then .gone else .idle)

/-- The places with the place of worker w changed. -/
def upd (f : Nat → Pc) (w : Nat) (p : Pc) : Nat → Pc := fun v => if v = w then p else f v

theorem upd_same (f : Nat → Pc) (w : Nat) (p : Pc) : upd f w p w = p := by simp [upd]

theorem upd_other (f : Nat → Pc) (w v : Nat) (p : Pc) (h : v ≠ w) : upd f w p v = f v := by simp [upd, h]

/-- A fetch-or of busy on a free word. -/
def wEnter (x : Wake.State) : Wake.State := { x with word := { x.word with busy := true } }

/-- A fetch-add on the word: the generation counted, and busy as the operation leaves it. -/
def wChange (b : Bool) (x : Wake.State) : Wake.State :=
  { x with word := { x.word with busy := b, generation := x.word.generation + 1 }, pending := x.pending || x.word.flag }

/-- An operation on lane l, which changes the watched word where l is W. -/
def onWatch (W l : Nat) (f : Wake.State → Wake.State) (x : Wake.State) : Wake.State := if l = W then f x else x

/-- The addition of a worker to the queue, where it is not in it. -/
def qAdd (q : Bool) (x : Queue.State) : Queue.State := if q then x else ⟨x.waiting + 1, x.word + 1⟩

/-- The subtraction of a worker from the queue, where it is in it. -/
def qSub (q : Bool) (x : Queue.State) : Queue.State := if q then ⟨x.waiting - 1, x.word - 1⟩ else x

/-- The place after an operation on lane l that the C follows with a clear where the word has the sleeper bit. On
the watched lane with the bit set, the clear and the wake come first. -/
def owe (W l : Nat) (x : Wake.State) (p : Pc) : Pc := if l = W ∧ x.word.flag = true then .clearing p else p

theorem owe_hold (W l : Nat) (x : Wake.State) (p : Pc) : (owe W l x p).hold = p.hold := by
  unfold owe; split <;> rfl

theorem owe_queued (W l : Nat) (x : Wake.State) (p : Pc) : (owe W l x p).queued = p.queued := by
  unfold owe; split <;> rfl

theorem owe_not_clearing {W l : Nat} {x : Wake.State} {p : Pc} (hx : ¬(l = W ∧ x.word.flag = true)) :
    owe W l x p = p := by
  simp only [owe, hx, ↓reduceIte]

/-- The clear of the sleeper bit, and the wake after it. A clear where the bit is clear and no fetch-add saw it
changes nothing that the model holds. -/
def wClear (x : Wake.State) : Wake.State :=
  if x.pending = true ∨ x.word.flag = true then
    { x with word := { x.word with flag := false }, pending := false, owed := true }
  else x

theorem wClear_pending (x : Wake.State) : (wClear x).pending = false := by
  unfold wClear; split
  · rfl
  · cases e : x.pending
    · rfl
    · simp_all

theorem wClear_busy (x : Wake.State) : (wClear x).word.busy = x.word.busy := by
  unfold wClear; split <;> rfl

/-- A fetch-or of busy keeps the mark of a fetch-add that saw the bit. -/
theorem enter_pending (W l : Nat) (x : Wake.State) : (onWatch W l wEnter x).pending = x.pending := by
  unfold onWatch; split <;> rfl

/-- A fetch-add marks the bit only where the bit was set on the watched word, and then the worker owes the clear. -/
theorem owe_pending (W l : Nat) (b : Bool) (x : Wake.State) (p : Pc) (h : (onWatch W l (wChange b) x).pending = true) :
    x.pending = true ∨ ∃ n, owe W l x p = .clearing n := by
  unfold onWatch at h
  by_cases e : l = W
  · simp only [e, ↓reduceIte, wChange, Bool.or_eq_true] at h
    rcases h with h | h
    · exact Or.inl h
    · exact Or.inr ⟨p, by simp [owe, e, h]⟩
  · simp only [e, ↓reduceIte] at h
    exact Or.inl h

/-- The steps of the k workers below k, on a manifold of `max` lanes, with W the watched lane. -/
inductive Step (max k W : Nat) : State → State → Prop where
  /-- The entry reads the open count. -/
  | start {s : State} {w : Nat} (hw : w < k) (h : s.pc w = .idle) :
      Step max k W s { s with pc := upd s.pc w (.spilling false s.lanes.count) }
  /-- A later round of the entry reads the open count again. -/
  | reread {s : State} {w r : Nat} {q : Bool} (hw : w < k) (h : s.pc w = .spilling q r) :
      Step max k W s { s with pc := upd s.pc w (.spilling q s.lanes.count) }
  /-- The worker joins the queue, once. -/
  | join {s : State} {w r : Nat} {q : Bool} (hw : w < k) (h : s.pc w = .spilling q r) :
      Step max k W s { s with queue := qAdd q s.queue, pc := upd s.pc w (.spilling true r) }
  /-- The fetch-or of a try takes a free lane below the count that the worker read. -/
  | enter {s : State} {w r l : Nat} {q : Bool} (hw : w < k) (h : s.pc w = .spilling q r) (hl : l < r)
      (hf : s.lanes.lane l = .free) :
      Step max k W s { lanes := s.lanes.set l .pass, queue := qSub q s.queue,
                       watch := onWatch W l wEnter s.watch, pc := upd s.pc w (.pass l),
                       drains := setD s.drains l (dEnter s.next (s.drains l)), next := s.next + 1,
                       ring := ringEnter s.next l s.ring }
  /-- The compare-and-swap of a growth takes the free lane at the count that the worker read. -/
  | takeFree {s : State} {w r : Nat} {q : Bool} (hw : w < k) (h : s.pc w = .spilling q r)
      (hf : s.lanes.lane r = .free) :
      Step max k W s { s with lanes := s.lanes.set r (.growing false), watch := onWatch W r wEnter s.watch,
                              pc := upd s.pc w (owe W r s.watch (.growing q r false)),
                              drains := setD s.drains r (dClaim (s.drains r)) }
  /-- The compare-and-swap of a growth takes the closed lane at the count, and counts the takeover. -/
  | takeClosed {s : State} {w r : Nat} {q : Bool} (hw : w < k) (h : s.pc w = .spilling q r)
      (hc : s.lanes.lane r = .closed) :
      Step max k W s { s with lanes := s.lanes.set r (.growing true), watch := onWatch W r (wChange true) s.watch,
                              pc := upd s.pc w (owe W r s.watch (.growing q r true)),
                              drains := setD s.drains r (dTakeover (s.drains r)) }
  /-- The swap of the count up lands, and the lane is the pass of the worker. -/
  | grow {s : State} {w l : Nat} {q b : Bool} (hw : w < k) (h : s.pc w = .growing q l b)
      (ho : s.lanes.count = l) (hm : l < max) :
      Step max k W s { s with lanes := s.lanes.reset l .pass (l + 1) (Max.max s.lanes.high (l + 1)),
                              queue := qSub q s.queue, pc := upd s.pc w (.pass l),
                              drains := setD s.drains l (dAdopt s.next (s.drains l)), next := s.next + 1,
                              ring := ringEnter s.next l s.ring }
  /-- The swap of the count up fails. The fetch-add gives the lane back, and the worker reads the count again. -/
  | giveBack {s : State} {w l : Nat} {q b : Bool} (hw : w < k) (h : s.pc w = .growing q l b)
      (ho : s.lanes.count ≠ l) :
      Step max k W s { s with lanes := s.lanes.set l (if b then .closed else .free),
                              watch := onWatch W l (wChange b) s.watch,
                              pc := upd s.pc w (owe W l s.watch (.spilling q s.lanes.count)),
                              drains := setD s.drains l (dBack b (s.drains l)) }
  /-- The fetch-add of the leave frees the lane of the pass, and pass p, which the lane records, ends. Where the
  supervisor killed pass p, this is the leave of the supervisor on its behalf, the free. -/
  | leave {s : State} {w l p : Nat} (hw : w < k) (h : s.pc w = .pass l) (hp : (s.drains l).holder = some p) :
      Step max k W s { s with lanes := s.lanes.set l .free, watch := onWatch W l (wChange false) s.watch,
                              pc := upd s.pc w (owe W l s.watch (.left l)),
                              drains := setD s.drains l (dLeave p (s.drains l)), ring := ringLeave p l s.ring }
  /-- The leave reads the open count. Only the leave of the top lane goes on. -/
  | readTop {s : State} {w l : Nat} (hw : w < k) (h : s.pc w = .left l) :
      Step max k W s
        { s with pc := upd s.pc w (if l + 1 = s.lanes.count then .cascade s.lanes.count else .idle) }
  /-- The loop of the leave reads the queue word. It goes on where the word is 0 and more than one lane is open. -/
  | readQueue {s : State} {w c : Nat} (hw : w < k) (h : s.pc w = .cascade c) :
      Step max k W s { s with pc := upd s.pc w (if 1 < c ∧ s.queue.word = 0 then .claiming c else .idle) }
  /-- The fetch-or of the contraction claims the free top lane. -/
  | claim {s : State} {w c : Nat} (hw : w < k) (h : s.pc w = .claiming c) (hf : s.lanes.lane (c - 1) = .free) :
      Step max k W s { s with lanes := s.lanes.set (c - 1) .held, watch := onWatch W (c - 1) wEnter s.watch,
                              pc := upd s.pc w (.held c), drains := setD s.drains (c - 1) (dClaim (s.drains (c - 1))) }
  /-- The fetch-or finds the top lane busy, and the leave ends. -/
  | refused {s : State} {w c : Nat} (hw : w < k) (h : s.pc w = .claiming c) (hf : s.lanes.lane (c - 1) ≠ .free) :
      Step max k W s { s with pc := upd s.pc w .idle }
  /-- The swap of the count down lands. -/
  | shut {s : State} {w c : Nat} (hw : w < k) (h : s.pc w = .held c) (ho : s.lanes.count = c) :
      Step max k W s { s with lanes := s.lanes.reset (c - 1) .sealing (c - 1) s.lanes.high,
                              pc := upd s.pc w (.sealing c) }
  /-- The swap of the count down fails. The fetch-add releases the lane, and the leave ends. -/
  | release {s : State} {w c : Nat} (hw : w < k) (h : s.pc w = .held c) (ho : s.lanes.count ≠ c) :
      Step max k W s { s with lanes := s.lanes.set (c - 1) .free, watch := onWatch W (c - 1) (wChange false) s.watch,
                              pc := upd s.pc w (owe W (c - 1) s.watch .idle),
                              drains := setD s.drains (c - 1) (dFree (s.drains (c - 1))) }
  /-- The fetch-add closes the lane, and the loop of the leave goes on one lane lower. -/
  | finish {s : State} {w c : Nat} (hw : w < k) (h : s.pc w = .sealing c) :
      Step max k W s { s with lanes := s.lanes.set (c - 1) .closed, watch := onWatch W (c - 1) (wChange true) s.watch,
                              pc := upd s.pc w (owe W (c - 1) s.watch (.cascade (c - 1))),
                              drains := setD s.drains (c - 1) (dShut (s.drains (c - 1))) }
  /-- The fetch-and clears the sleeper bit of the watched word, and the wake follows. -/
  | wake {s : State} {w : Nat} {n : Pc} (hw : w < k) (h : s.pc w = .clearing n) :
      Step max k W s { s with watch := wClear s.watch, pc := upd s.pc w n }
  /-- A step of the sleeper on the watched word, or the fetch-or of another sleeper. `Wake.SleeperStep.pending` and
  `Wake.SleeperStep.word` prove that it keeps the mark of a fetch-add that saw the bit, and that it changes the word
  at most by the sleeper bit set. -/
  | sleeper {s : State} {x : Wake.State} (st : Wake.SleeperStep s.watch x) : Step max k W s { s with watch := x }
  /-- A step of a pass on the ring, or the kill of a pass by the supervisor. A killed pass takes no step of the
  ring, and its leave is the free. -/
  | ring {s : State} {r : Integrated.State} (st : Integrated.PassStep s.ring r) : Step max k W s { s with ring := r }

/-! ## The lanes of the drain -/

/-- A lane of the drain agrees with its lane: busy where the lane is not free, closed where it is closed, and a
holder where a pass holds it. Each pass from id n up has not ended, and the holder is below n. -/
structure LaneAgree (n : Nat) (v : Open.Lane) (d : Drain.State) : Prop where
  busy : d.busy = true ↔ v ≠ .free
  closed : d.closed = true ↔ v = .closed
  holder : d.holder.isSome = true ↔ v = .pass
  fresh : ∀ p, n ≤ p → d.ended p = false
  below : ∀ p, d.holder = some p → p < n

theorem agree_mono {n n' : Nat} {v : Open.Lane} {d : Drain.State} (a : LaneAgree n v d) (h : n ≤ n') :
    LaneAgree n' v d :=
  ⟨a.busy, a.closed, a.holder, fun p hp => a.fresh p (by omega), fun p hp => by have := a.below p hp; omega⟩

theorem agree_none {n : Nat} {v : Open.Lane} {d : Drain.State} (a : LaneAgree n v d) (hv : v ≠ .pass) :
    d.holder = none := by
  cases e : d.holder
  · rfl
  · exact absurd (a.holder.mp (by simp [e])) hv

theorem agree_enter {n : Nat} {d : Drain.State} (a : LaneAgree n .free d) :
    LaneAgree (n + 1) .pass (dEnter n d) ∧ Drain.Step d (dEnter n d) := by
  have hb : d.busy = false := by cases e : d.busy; rfl; exact absurd (a.busy.mp e) (by simp)
  have hc : d.closed = false := by cases e : d.closed; rfl; exact absurd (a.closed.mp e) (by simp)
  refine ⟨⟨by simp [dEnter], by simp [dEnter, hc], by simp [dEnter], fun p hp => a.fresh p (by omega),
    fun p hp => by simp [dEnter] at hp; omega⟩, Drain.Step.enter n hb (a.fresh n (Nat.le_refl _))⟩

theorem agree_claim {n : Nat} {d : Drain.State} {v : Open.Lane} (a : LaneAgree n .free d) (hf : v ≠ .free)
    (hc : v ≠ .closed) (hp : v ≠ .pass) : LaneAgree n v (dClaim d) ∧ Drain.Step d (dClaim d) := by
  have hb : d.busy = false := by cases e : d.busy; rfl; exact absurd (a.busy.mp e) (by simp)
  have hc' : d.closed = false := by cases e : d.closed; rfl; exact absurd (a.closed.mp e) (by simp)
  refine ⟨⟨by simp [dClaim, hf], by simp [dClaim, hc', hc], by simp [dClaim, hp], a.fresh,
    fun p h => by simp [dClaim] at h⟩, Drain.Step.claim hb⟩

theorem agree_takeover {n : Nat} {d : Drain.State} (a : LaneAgree n .closed d) :
    LaneAgree n (.growing true) (dTakeover d) ∧ Drain.Step d (dTakeover d) := by
  have hc : d.closed = true := a.closed.mpr rfl
  have hh := agree_none a (by simp)
  refine ⟨⟨by simp [dTakeover, a.busy.mpr (by simp)], by simp [dTakeover], by simp [dTakeover, hh], a.fresh,
    fun p h => by simp [dTakeover, hh] at h⟩, Drain.Step.takeover hc hh⟩

theorem agree_adopt {n : Nat} {b : Bool} {d : Drain.State} (a : LaneAgree n (.growing b) d) :
    LaneAgree (n + 1) .pass (dAdopt n d) ∧ Drain.Step d (dAdopt n d) := by
  have hb : d.busy = true := a.busy.mpr (by simp)
  have hc : d.closed = false := by cases e : d.closed; rfl; exact absurd (a.closed.mp e) (by simp)
  have hh := agree_none a (by simp)
  refine ⟨⟨by simp [dAdopt, hb], by simp [dAdopt, hc], by simp [dAdopt], fun p hp => a.fresh p (by omega),
    fun p h => by simp [dAdopt] at h; omega⟩, Drain.Step.adopt n hb hc hh (a.fresh n (Nat.le_refl _))⟩

theorem agree_back {n : Nat} {b : Bool} {d : Drain.State} (a : LaneAgree n (.growing b) d) :
    LaneAgree n (if b then .closed else .free) (dBack b d) ∧ Drain.Step d (dBack b d) := by
  have hb : d.busy = true := a.busy.mpr (by simp)
  have hh := agree_none a (by simp)
  cases b
  · exact ⟨⟨by simp [dBack, dFree], by simp [dBack, dFree], by simp [dBack, dFree, hh], a.fresh,
      fun p h => by simp [dBack, dFree, hh] at h⟩, Drain.Step.free hb hh⟩
  · exact ⟨⟨by simp [dBack, dShut, hb], by simp [dBack, dShut], by simp [dBack, dShut, hh], a.fresh,
      fun p h => by simp [dBack, dShut, hh] at h⟩, Drain.Step.shut hb hh⟩

theorem agree_leave {n p : Nat} {d : Drain.State} (a : LaneAgree n .pass d) (hp : d.holder = some p) :
    LaneAgree n .free (dLeave p d) ∧ Drain.Step d (dLeave p d) := by
  have hc : d.closed = false := by cases e : d.closed; rfl; exact absurd (a.closed.mp e) (by simp)
  have hpn := a.below p hp
  refine ⟨⟨by simp [dLeave], by simp [dLeave, hc], by simp [dLeave], fun q hq => ?_,
    fun q h => by simp [dLeave] at h⟩, Drain.Step.leave p hp⟩
  have : q ≠ p := by omega
  simp [dLeave, this, a.fresh q hq]

theorem agree_free {n : Nat} {d : Drain.State} (a : LaneAgree n .held d) :
    LaneAgree n .free (dFree d) ∧ Drain.Step d (dFree d) := by
  have hb : d.busy = true := a.busy.mpr (by simp)
  have hh := agree_none a (by simp)
  exact ⟨⟨by simp [dFree], by simp [dFree], by simp [dFree, hh], a.fresh, fun p h => by simp [dFree, hh] at h⟩,
    Drain.Step.free hb hh⟩

theorem agree_shut {n : Nat} {d : Drain.State} (a : LaneAgree n .sealing d) :
    LaneAgree n .closed (dShut d) ∧ Drain.Step d (dShut d) := by
  have hb : d.busy = true := a.busy.mpr (by simp)
  have hh := agree_none a (by simp)
  exact ⟨⟨by simp [dShut, hb], by simp [dShut], by simp [dShut, hh], a.fresh, fun p h => by simp [dShut, hh] at h⟩,
    Drain.Step.shut hb hh⟩

theorem agree_seal {n : Nat} {d : Drain.State} (a : LaneAgree n .held d) : LaneAgree n .sealing d := by
  have hc : d.closed = false := by cases e : d.closed; rfl; exact absurd (a.closed.mp e) (by simp)
  have hh := agree_none a (by simp)
  exact ⟨by rw [a.busy]; simp, by simp [hc], by simp [hh], a.fresh, a.below⟩

theorem agree_rest (width n : Nat) : LaneAgree n .free (drainRest width) :=
  ⟨by simp [drainRest], by simp [drainRest], by simp [drainRest], fun _ _ => rfl, fun p h => by simp [drainRest] at h⟩

/-- Each lane of the drain agrees with its lane. -/
def DrainAgree (s : State) : Prop := ∀ L, LaneAgree s.next (s.lanes.lane L) (s.drains L)

/-- The states that the steps reach from rest. -/
inductive Reach (max k W : Nat) : State → Prop where
  | rest (width : Nat) : Reach max k W (rest width)
  | step {s t : State} : Reach max k W s → Step max k W s t → Reach max k W t

/-! ## The count of the queue -/

/-- The count of the places below k where f is true. -/
def countQ (f : Nat → Bool) : Nat → Nat
  | 0 => 0
  | k + 1 => countQ f k + (if f k then 1 else 0)

theorem countQ_congr (f g : Nat → Bool) : ∀ k, (∀ v, v < k → f v = g v) → countQ f k = countQ g k
  | 0, _ => rfl
  | k + 1, h => by
    simp only [countQ]
    rw [countQ_congr f g k (fun v hv => h v (by omega)), h k (by omega)]

theorem countQ_upd (f g : Nat → Bool) (w : Nat) (hfg : ∀ v, v ≠ w → f v = g v) :
    ∀ k, w < k → countQ g k + (if f w then 1 else 0) = countQ f k + (if g w then 1 else 0)
  | 0, h => absurd h (Nat.not_lt_zero _)
  | k + 1, h => by
    simp only [countQ]
    by_cases hk : w = k
    · subst hk
      rw [countQ_congr f g w (fun v hv => hfg v (by omega))]
      omega
    · rw [hfg k (Ne.symm hk)]
      have := countQ_upd f g w hfg k (by omega)
      omega

/-- The count of the workers in the queue, after the place of worker w changes to p. -/
theorem queued_upd (pc : Nat → Pc) (w k : Nat) (p : Pc) (hw : w < k) :
    countQ (fun v => (upd pc w p v).queued) k + (if (pc w).queued then 1 else 0) =
      countQ (fun v => (pc v).queued) k + (if p.queued then 1 else 0) := by
  have := countQ_upd (fun v => (pc v).queued) (fun v => (upd pc w p v).queued) w
    (fun v hv => by simp only [upd_other _ _ _ _ hv]) k hw
  simp only [upd_same] at this
  exact this

/-- A worker in the queue counts one. -/
theorem queued_pos (f : Nat → Bool) (w : Nat) (h : f w = true) : ∀ k, w < k → 1 ≤ countQ f k
  | 0, hk => absurd hk (Nat.not_lt_zero _)
  | k + 1, hk => by
    simp only [countQ]
    by_cases e : w = k
    · subst e; simp [h]
    · have := queued_pos f w h k (by omega); omega

/-- No worker below k in the queue where the count is 0. -/
theorem queued_zero (f : Nat → Bool) (k : Nat) (h : countQ f k = 0) : ∀ w, w < k → f w = false := by
  intro w hw
  cases e : f w
  · rfl
  · have := queued_pos f w e k hw; omega

/-! ## The invariant -/

/-- Each worker that holds a lane holds it in the state that its place names. -/
def Agree (k : Nat) (s : State) : Prop :=
  ∀ w l v, w < k → (s.pc w).hold = some (l, v) → s.lanes.lane l = v

/-- No two workers hold one lane. -/
def Apart (k : Nat) (s : State) : Prop :=
  ∀ a b l va vb, a < k → b < k → (s.pc a).hold = some (l, va) → (s.pc b).hold = some (l, vb) → a = b

/-- The counts that a place read lie in the range that they had at the read, and `high` only goes up. -/
def Bounded (high : Nat) : Pc → Prop
  | .spilling _ r => 1 ≤ r ∧ r ≤ high
  | .cascade c => c ≤ high
  | .claiming c => 1 < c ∧ c ≤ high
  | .held c => 1 < c ∧ c ≤ high
  | .sealing c => 1 < c ∧ c ≤ high
  | .clearing n => Bounded high n
  | _ => True

theorem bounded_mono {h h' : Nat} (hh : h ≤ h') : ∀ p, Bounded h p → Bounded h' p := by
  intro p hp
  induction p with
  | clearing n ih => exact ih hp
  | _ => simp only [Bounded] at hp ⊢ <;> omega

theorem owe_bounded {h W l : Nat} {x : Wake.State} {p : Pc} (hp : Bounded h p) : Bounded h (owe W l x p) := by
  unfold owe; split
  · exact hp
  · exact hp

/-- A worker that owes a clear on the watched word. -/
def Owes (k : Nat) (s : State) : Prop := ∃ w, w < k ∧ ∃ n, s.pc w = .clearing n

structure Inv (max k W : Nat) (s : State) : Prop where
  lanes : Open.Inv max s.lanes
  queue : s.queue.waiting = countQ (fun w => (s.pc w).queued) k
  word : s.queue.word = s.queue.waiting
  busy : s.watch.word.busy = true ↔ s.lanes.lane W ≠ .free
  holds : Agree k s ∧ Apart k s
  bound : ∀ w, w < k → Bounded s.lanes.high (s.pc w)
  /-- A fetch-add that saw the bit has a worker that owes the clear. -/
  owes : s.watch.pending = true → Owes k s
  drain : DrainAgree s

theorem rest_inv (max k W width : Nat) (h : 1 ≤ max) : Inv max k W (rest width) := by
  refine ⟨Open.rest_inv max h, ?_, rfl, ?_, ⟨?_, ?_⟩, ?_, fun hp => by simp [rest] at hp,
    fun _ => agree_rest width 0⟩
  · show 0 = countQ (fun _ => Pc.idle.queued) k
    induction k with
    | zero => rfl
    | succ k ih => simp only [countQ, Pc.queued] at ih ⊢; simpa using ih
  · simp [rest, Open.rest]
  · intro w l v _ hh; simp [rest, Pc.hold] at hh
  · intro a b l va vb _ _ hh; simp [rest, Pc.hold] at hh
  · intro w _; simp [rest, Bounded]

/-! ## The holds of a step -/

/-- A lane given a value at L, the rest kept. -/
def LaneAt (s t : State) (L : Nat) (v : Open.Lane) : Prop :=
  ∀ m, t.lanes.lane m = if m = L then v else s.lanes.lane m

/-- A step that takes a free or a closed lane for worker w. -/
theorem hold_take {k : Nat} {s t : State} {w L : Nat} {v : Open.Lane} {p : Pc} (ag : Agree k s) (ap : Apart k s)
    (hpc : t.pc = upd s.pc w p) (hl : LaneAt s t L v) (hw : w < k) (h0 : (s.pc w).hold = none)
    (hp : p.hold = some (L, v)) (hfree : s.lanes.lane L = .free ∨ s.lanes.lane L = .closed) :
    Agree k t ∧ Apart k t := by
  have taken : ∀ b vb, b < k → (s.pc b).hold = some (L, vb) → False := by
    intro b vb hb hh
    have := ag b L vb hb hh
    obtain ⟨n1, n2⟩ := hold_busy hh
    rcases hfree with e | e <;> rw [e] at this <;> subst this <;> simp at n1 n2
  refine ⟨fun a l va ha hh => ?_, fun a b l va vb ha hb hha hhb => ?_⟩
  · rw [hl]
    by_cases e : a = w
    · subst e
      rw [hpc, upd_same, hp] at hh
      simp only [Option.some.injEq, Prod.mk.injEq] at hh
      obtain ⟨rfl, rfl⟩ := hh
      simp
    · rw [hpc, upd_other _ _ _ _ e] at hh
      by_cases el : l = L
      · subst el; exact (taken a va ha hh).elim
      · simp only [el, ↓reduceIte]; exact ag a l va ha hh
  · rw [hpc] at hha hhb
    by_cases ea : a = w <;> by_cases eb : b = w
    · rw [ea, eb]
    · subst ea
      rw [upd_same, hp] at hha
      rw [upd_other _ _ _ _ eb] at hhb
      simp only [Option.some.injEq, Prod.mk.injEq] at hha
      obtain ⟨rfl, rfl⟩ := hha
      exact (taken b vb hb hhb).elim
    · subst eb
      rw [upd_same, hp] at hhb
      rw [upd_other _ _ _ _ ea] at hha
      simp only [Option.some.injEq, Prod.mk.injEq] at hhb
      obtain ⟨rfl, rfl⟩ := hhb
      exact (taken a va ha hha).elim
    · rw [upd_other _ _ _ _ ea] at hha
      rw [upd_other _ _ _ _ eb] at hhb
      exact ap a b l va vb ha hb hha hhb

/-- A step of worker w on the lane that it holds, which it holds after in a new state, or no more. -/
theorem hold_keep {k : Nat} {s t : State} {w L : Nat} {v v0 : Open.Lane} {p : Pc} (ag : Agree k s) (ap : Apart k s)
    (hpc : t.pc = upd s.pc w p) (hl : LaneAt s t L v) (hw : w < k) (h0 : (s.pc w).hold = some (L, v0))
    (hp : p.hold = some (L, v) ∨ p.hold = none) : Agree k t ∧ Apart k t := by
  have only : ∀ b vb, b < k → (s.pc b).hold = some (L, vb) → b = w := by
    intro b vb hb hh
    exact ap b w L vb v0 hb hw hh h0
  refine ⟨fun a l va ha hh => ?_, fun a b l va vb ha hb hha hhb => ?_⟩
  · rw [hl]
    by_cases e : a = w
    · subst e
      rw [hpc, upd_same] at hh
      rcases hp with hp | hp <;> rw [hp] at hh
      · simp only [Option.some.injEq, Prod.mk.injEq] at hh
        obtain ⟨rfl, rfl⟩ := hh
        simp
      · cases hh
    · rw [hpc, upd_other _ _ _ _ e] at hh
      by_cases el : l = L
      · subst el; exact (e (only a va ha hh)).elim
      · simp only [el, ↓reduceIte]; exact ag a l va ha hh
  · rw [hpc] at hha hhb
    by_cases ea : a = w <;> by_cases eb : b = w
    · rw [ea, eb]
    · subst ea
      rw [upd_same] at hha
      rw [upd_other _ _ _ _ eb] at hhb
      rcases hp with hp | hp <;> rw [hp] at hha
      · simp only [Option.some.injEq, Prod.mk.injEq] at hha
        obtain ⟨rfl, rfl⟩ := hha
        exact (eb (only b vb hb hhb)).elim
      · cases hha
    · subst eb
      rw [upd_same] at hhb
      rw [upd_other _ _ _ _ ea] at hha
      rcases hp with hp | hp <;> rw [hp] at hhb
      · simp only [Option.some.injEq, Prod.mk.injEq] at hhb
        obtain ⟨rfl, rfl⟩ := hhb
        exact (ea (only a va ha hha)).elim
      · cases hhb
    · rw [upd_other _ _ _ _ ea] at hha
      rw [upd_other _ _ _ _ eb] at hhb
      exact ap a b l va vb ha hb hha hhb

/-- A step of worker w that holds no lane before or after, and changes no lane. -/
theorem hold_none {k : Nat} {s t : State} {w : Nat} {p : Pc} (ag : Agree k s) (ap : Apart k s)
    (hpc : t.pc = upd s.pc w p) (hl : t.lanes.lane = s.lanes.lane) (h0 : (s.pc w).hold = none) (hp : p.hold = none) :
    Agree k t ∧ Apart k t := by
  refine ⟨fun a l va ha hh => ?_, fun a b l va vb ha hb hha hhb => ?_⟩
  · rw [hl]
    by_cases e : a = w
    · subst e; rw [hpc, upd_same, hp] at hh; cases hh
    · rw [hpc, upd_other _ _ _ _ e] at hh; exact ag a l va ha hh
  · rw [hpc] at hha hhb
    by_cases ea : a = w
    · subst ea; rw [upd_same, hp] at hha; cases hha
    · by_cases eb : b = w
      · subst eb; rw [upd_same, hp] at hhb; cases hhb
      · rw [upd_other _ _ _ _ ea] at hha
        rw [upd_other _ _ _ _ eb] at hhb
        exact ap a b l va vb ha hb hha hhb

/-- A step of worker w that changes no lane, and after which w holds what it held. -/
theorem hold_same {k : Nat} {s t : State} {w : Nat} {p : Pc} (ag : Agree k s) (ap : Apart k s)
    (hpc : t.pc = upd s.pc w p) (hl : t.lanes.lane = s.lanes.lane) (h0 : p.hold = (s.pc w).hold) :
    Agree k t ∧ Apart k t := by
  have same : ∀ a, (t.pc a).hold = (s.pc a).hold := by
    intro a
    rw [hpc]
    by_cases e : a = w
    · subst e; rw [upd_same]; exact h0
    · rw [upd_other _ _ _ _ e]
  refine ⟨fun a l va ha hh => ?_, fun a b l va vb ha hb hha hhb => ?_⟩
  · rw [hl]; rw [same] at hh; exact ag a l va ha hh
  · rw [same] at hha hhb; exact ap a b l va vb ha hb hha hhb

/-- A step that gives lane l the value v and its lane of the drain the state d. -/
theorem drain_at {s t : State} {l : Nat} {v : Open.Lane} {d : Drain.State} (ag : DrainAgree s)
    (hl : LaneAt s t l v) (hd : t.drains = setD s.drains l d) (hn : s.next ≤ t.next) (hnew : LaneAgree t.next v d) :
    DrainAgree t := by
  intro L
  rw [hl L, hd]
  unfold setD
  split
  · exact hnew
  · exact agree_mono (ag L) hn

theorem setD_self (f : Nat → Drain.State) (l : Nat) : setD f l (f l) = f := by
  funext m; unfold setD; split
  · subst_vars; rfl
  · rfl

/-! ## The three models -/

/-- Each step is a step of `Open.lean`, or keeps the lanes and the open count. -/
theorem step_open {max k W : Nat} {s t : State} (i : Inv max k W s) (st : Step max k W s t) :
    Open.Step max s.lanes t.lanes ∨ t.lanes = s.lanes := by
  cases st with
  | start => exact Or.inr rfl
  | reread => exact Or.inr rfl
  | join => exact Or.inr rfl
  | enter hw h hl hf =>
    have hb := i.bound _ hw; rw [h] at hb; simp only [Bounded] at hb
    exact Or.inl (.enter _ _ hb hl hf)
  | takeFree hw h hf => exact Or.inl (.takeFree _ hf)
  | takeClosed hw h hc => exact Or.inl (.takeClosed _ hc)
  | grow hw h ho hm =>
    exact Or.inl (.grow _ _ (i.holds.1 _ _ _ hw (by rw [h]; rfl)) ho hm)
  | giveBack hw h ho =>
    exact Or.inl (.giveBack _ _ (i.holds.1 _ _ _ hw (by rw [h]; rfl)) ho)
  | leave hw h => exact Or.inl (.leave _ (i.holds.1 _ _ _ hw (by rw [h]; rfl)))
  | readTop => exact Or.inr rfl
  | readQueue => exact Or.inr rfl
  | claim hw h hf =>
    have hb := i.bound _ hw; rw [h] at hb; simp only [Bounded] at hb
    exact Or.inl (.claim _ hb hf)
  | refused => exact Or.inr rfl
  | @shut w c hw h ho =>
    have hb := i.bound _ hw; rw [h] at hb; simp only [Bounded] at hb
    exact Or.inl (.shut _ (i.holds.1 _ _ _ hw (by rw [h]; rfl)) (by omega))
  | @release w c hw h ho =>
    have hb := i.bound _ hw; rw [h] at hb; simp only [Bounded] at hb
    exact Or.inl (.release _ (i.holds.1 _ _ _ hw (by rw [h]; rfl)) (by omega))
  | finish hw h => exact Or.inl (.finish _ (i.holds.1 _ _ _ hw (by rw [h]; rfl)))
  | wake => exact Or.inr rfl
  | sleeper => exact Or.inr rfl
  | ring => exact Or.inr rfl

/-- Each step is a step of `Queue.lean`, or keeps the queue. -/
theorem step_queue {max k W : Nat} {s t : State} (i : Inv max k W s) (st : Step max k W s t) :
    Queue.Step s.queue t.queue ∨ t.queue = s.queue := by
  have sub : ∀ w, w < k → (s.pc w).queued = true → Queue.Step s.queue (qSub true s.queue) := by
    intro w hw hq
    have := queued_pos (fun v => (s.pc v).queued) w hq k hw
    have hc := i.queue
    simp only [qSub, ↓reduceIte]
    exact .sub (by omega)
  cases st with
  | @join w r q hw h =>
    cases q
    · exact Or.inl .add
    · exact Or.inr rfl
  | @enter w r l q hw h =>
    cases q
    · exact Or.inr rfl
    · exact Or.inl (sub w hw (by rw [h]; rfl))
  | @grow w l q b hw h =>
    cases q
    · exact Or.inr rfl
    · exact Or.inl (sub w hw (by rw [h]; rfl))
  | _ => exact Or.inr rfl

/-- Each step is a step of `Wake.lean` on the watched word, or keeps it. -/
theorem step_wake {max k W : Nat} {s t : State} (i : Inv max k W s) (st : Step max k W s t) :
    Wake.Step s.watch t.watch ∨ t.watch = s.watch := by
  have enter : ∀ l, s.lanes.lane l = .free → Wake.Step s.watch (onWatch W l wEnter s.watch) ∨
      onWatch W l wEnter s.watch = s.watch := by
    intro l hf
    by_cases e : l = W
    · subst e
      have : s.watch.word.busy = false := by
        cases hb : s.watch.word.busy
        · rfl
        · exact absurd hf (i.busy.mp hb)
      simp only [onWatch, ↓reduceIte]
      exact Or.inl (.enter this)
    · simp [onWatch, e]
  have change : ∀ l b, Wake.Step s.watch (onWatch W l (wChange b) s.watch) ∨
      onWatch W l (wChange b) s.watch = s.watch := by
    intro l b
    by_cases e : l = W
    · simp only [onWatch, e, ↓reduceIte]; exact Or.inl (.change b)
    · simp [onWatch, e]
  cases st with
  | enter _ _ _ hf => exact enter _ hf
  | takeFree _ _ hf => exact enter _ hf
  | takeClosed => exact change _ _
  | giveBack => exact change _ _
  | leave => exact change _ _
  | claim _ _ hf => exact enter _ hf
  | release => exact change _ _
  | finish => exact change _ _
  | wake =>
    show Wake.Step s.watch (wClear s.watch) ∨ wClear s.watch = s.watch
    unfold wClear
    split
    · exact Or.inl (.clear ‹_›)
    · exact Or.inr rfl
  | sleeper st => exact Or.inl st.step
  | _ => exact Or.inr rfl

/-! ## The invariant holds -/

/-- The watched word after an operation on lane l that gives lane l the value v. -/
theorem busy_at {s t : State} {W l : Nat} {v : Open.Lane} {f : Wake.State → Wake.State}
    (hbusy : s.watch.word.busy = true ↔ s.lanes.lane W ≠ .free) (hw : t.watch = onWatch W l f s.watch)
    (hl : LaneAt s t l v) (hf : l = W → ((f s.watch).word.busy = true ↔ v ≠ .free)) :
    t.watch.word.busy = true ↔ t.lanes.lane W ≠ .free := by
  rw [hw, hl W]
  by_cases e : l = W
  · subst e; simp only [onWatch, ↓reduceIte]; exact hf rfl
  · simp only [onWatch, e, ↓reduceIte, show W ≠ l from fun h => e h.symm]; exact hbusy

theorem queued_idle : Pc.idle.queued = false := rfl
theorem queued_spilling (q : Bool) (r : Nat) : (Pc.spilling q r).queued = q := rfl
theorem queued_growing (q : Bool) (l : Nat) (b : Bool) : (Pc.growing q l b).queued = q := rfl
theorem queued_pass (l : Nat) : (Pc.pass l).queued = false := rfl
theorem queued_left (l : Nat) : (Pc.left l).queued = false := rfl
theorem queued_cascade (c : Nat) : (Pc.cascade c).queued = false := rfl
theorem queued_claiming (c : Nat) : (Pc.claiming c).queued = false := rfl
theorem queued_held (c : Nat) : (Pc.held c).queued = false := rfl
theorem queued_sealing (c : Nat) : (Pc.sealing c).queued = false := rfl
theorem queued_clearing (n : Pc) : (Pc.clearing n).queued = n.queued := rfl

set_option hygiene false in
/-- The count of the queue after a step: the projections of the new state, the flags of the place, and the sums. -/
macro "queue_arith" : tactic =>
  `(tactic| (simp only [queued_idle, queued_spilling, queued_growing, queued_pass, queued_left, queued_cascade,
      queued_claiming, queued_held, queued_sealing, queued_clearing, owe_queued, qSub, qAdd, Bool.false_eq_true,
      ↓reduceIte, Nat.add_zero] at hu ⊢; omega))

theorem step_inv {max k W : Nat} {s t : State} (i : Inv max k W s) (st : Step max k W s t) : Inv max k W t := by
  have lanes : Open.Inv max t.lanes := by
    rcases step_open i st with h | h
    · exact Open.step_inv i.lanes h
    · rw [h]; exact i.lanes
  have hpos := i.lanes.count_pos
  have hch := i.lanes.count_high
  have ag := i.holds.1
  have ap := i.holds.2
  have bounded_other : ∀ (p : Pc) w, t.pc = upd s.pc w p → s.lanes.high ≤ t.lanes.high →
      Bounded t.lanes.high p → ∀ v, v < k → Bounded t.lanes.high (t.pc v) := by
    intro p w hpc hh hp v hv
    rw [hpc]
    by_cases e : v = w
    · subst e; rw [upd_same]; exact hp
    · rw [upd_other _ _ _ _ e]; exact bounded_mono hh _ (i.bound v hv)
  have queue_upd : ∀ (p : Pc) w, w < k → t.pc = upd s.pc w p →
      countQ (fun v => (t.pc v).queued) k + (if (s.pc w).queued then 1 else 0) =
        s.queue.waiting + (if p.queued then 1 else 0) := by
    intro p w hw hpc
    rw [hpc, i.queue]
    exact queued_upd s.pc w k p hw
  have hq := i.queue
  have hwd := i.word
  have owes_upd : ∀ (p : Pc) w, w < k → t.pc = upd s.pc w p → (∀ n, s.pc w ≠ .clearing n) →
      (t.watch.pending = true → s.watch.pending = true ∨ ∃ n, p = .clearing n) →
      t.watch.pending = true → Owes k t := by
    intro p w hw hpc hnc hpend ht
    rcases hpend ht with hs | ⟨n, hn⟩
    · obtain ⟨v, hv, n, hn⟩ := i.owes hs
      have hvw : v ≠ w := fun e => hnc n (e ▸ hn)
      exact ⟨v, hv, n, by rw [hpc, upd_other _ _ _ _ hvw, hn]⟩
    · exact ⟨w, hw, n, by rw [hpc, upd_same, hn]⟩
  have at_lane : ∀ l v, s.lanes.lane l = v → LaneAgree s.next v (s.drains l) := by
    intro l v e; have := i.drain l; rwa [e] at this
  cases st with
  | @start w hw h =>
    have hu := queue_upd _ w hw rfl
    rw [h] at hu
    refine ⟨lanes, ?_, hwd, i.busy, hold_none ag ap (by rfl) (by rfl) (by rw [h]; rfl) (by rfl),
      bounded_other _ w rfl (Nat.le_refl _) ⟨hpos, hch⟩,
      owes_upd _ w hw rfl (fun n e => by rw [h] at e; cases e) (fun hp => Or.inl hp), i.drain⟩
    queue_arith
  | @reread w _ q hw h =>
    have hu := queue_upd _ w hw rfl
    rw [h] at hu
    refine ⟨lanes, ?_, hwd, i.busy, hold_none ag ap (by rfl) (by rfl) (by rw [h]; rfl) (by rfl),
      bounded_other _ w rfl (Nat.le_refl _) ⟨hpos, hch⟩,
      owes_upd _ w hw rfl (fun n e => by rw [h] at e; cases e) (fun hp => Or.inl hp), i.drain⟩
    cases q <;> queue_arith
  | @join w r q hw h =>
    have hu := queue_upd _ w hw rfl
    rw [h] at hu
    have hb := i.bound w hw; rw [h] at hb
    refine ⟨lanes, ?_, ?_, i.busy, hold_none ag ap (by rfl) (by rfl) (by rw [h]; rfl) (by rfl),
      bounded_other _ w rfl (Nat.le_refl _) hb,
      owes_upd _ w hw rfl (fun n e => by rw [h] at e; cases e) (fun hp => Or.inl hp), i.drain⟩ <;>
      cases q <;> queue_arith
  | @enter w r l q hw h hl hf =>
    have hu := queue_upd _ w hw rfl
    rw [h] at hu
    refine ⟨lanes, ?_, ?_, busy_at i.busy (by rfl) (by intro _; rfl) (fun _ => by simp [wEnter]),
      hold_take ag ap (by rfl) (by intro _; rfl) hw (by rw [h]; rfl) (by rfl) (Or.inl hf),
      bounded_other _ w rfl (Nat.le_refl _) trivial,
      owes_upd _ w hw rfl (fun n e => by rw [h] at e; cases e)
        (fun hp => Or.inl ((enter_pending _ _ _).symm.trans hp)),
      drain_at i.drain (by intro _; rfl) rfl (Nat.le_succ _) (agree_enter (at_lane l _ hf)).1⟩ <;>
      cases q <;> queue_arith
  | @takeFree w r q hw h hf =>
    have hu := queue_upd _ w hw rfl
    rw [h] at hu
    refine ⟨lanes, ?_, hwd, busy_at i.busy (by rfl) (by intro _; rfl) (fun _ => by simp [wEnter]),
      hold_take ag ap (by rfl) (by intro _; rfl) hw (by rw [h]; rfl) (by rw [owe_hold]; rfl) (Or.inl hf),
      bounded_other _ w rfl (Nat.le_refl _) (owe_bounded trivial),
      owes_upd _ w hw rfl (fun n e => by rw [h] at e; cases e)
        (fun hp => Or.inl ((enter_pending _ _ _).symm.trans hp)),
      drain_at i.drain (by intro _; rfl) rfl (Nat.le_refl _)
        (agree_claim (at_lane r _ hf) (by simp) (by simp) (by simp)).1⟩
    cases q <;> queue_arith
  | @takeClosed w r q hw h hc =>
    have hu := queue_upd _ w hw rfl
    rw [h] at hu
    refine ⟨lanes, ?_, hwd, busy_at i.busy (by rfl) (by intro _; rfl) (fun _ => by simp [wChange]),
      hold_take ag ap (by rfl) (by intro _; rfl) hw (by rw [h]; rfl) (by rw [owe_hold]; rfl) (Or.inr hc),
      bounded_other _ w rfl (Nat.le_refl _) (owe_bounded trivial),
      owes_upd _ w hw rfl (fun n e => by rw [h] at e; cases e) (fun hp => owe_pending _ _ _ _ _ hp),
      drain_at i.drain (by intro _; rfl) rfl (Nat.le_refl _) (agree_takeover (at_lane r _ hc)).1⟩
    cases q <;> queue_arith
  | @grow w l q b hw h ho hm =>
    have hu := queue_upd _ w hw rfl
    rw [h] at hu
    have hg : s.lanes.lane l = .growing b := ag w l _ hw (by rw [h]; rfl)
    refine ⟨lanes, ?_, ?_, ?_, hold_keep ag ap (by rfl) (by intro _; rfl) hw (by rw [h]; rfl) (Or.inl (by rfl)),
      bounded_other _ w rfl (by simp only [Open.State.reset]; omega) trivial,
      owes_upd _ w hw rfl (fun n e => by rw [h] at e; cases e) (fun hp => Or.inl hp),
      drain_at i.drain (by intro _; rfl) rfl (Nat.le_succ _) (agree_adopt (at_lane l _ hg)).1⟩
    · cases q <;> queue_arith
    · cases q <;> queue_arith
    · show s.watch.word.busy = true ↔ (s.lanes.reset l .pass (l + 1) (Max.max s.lanes.high (l + 1))).lane W ≠ .free
      rw [i.busy]
      simp only [Open.State.reset]
      by_cases e : W = l
      · subst e
        simp [hg]
      · simp [e]
  | @giveBack w l q b hw h ho =>
    have hu := queue_upd _ w hw rfl
    rw [h] at hu
    have hg : s.lanes.lane l = .growing b := ag w l _ hw (by rw [h]; rfl)
    refine ⟨lanes, ?_, hwd, busy_at i.busy (by rfl) (by intro _; rfl) (fun _ => by cases b <;> simp [wChange]),
      hold_keep ag ap (by rfl) (by intro _; rfl) hw (by rw [h]; rfl) (Or.inr (by rw [owe_hold]; rfl)),
      bounded_other _ w rfl (Nat.le_refl _) (owe_bounded ⟨hpos, hch⟩),
      owes_upd _ w hw rfl (fun n e => by rw [h] at e; cases e) (fun hp => owe_pending _ _ _ _ _ hp),
      drain_at i.drain (by intro _; rfl) rfl (Nat.le_refl _) (agree_back (at_lane l _ hg)).1⟩
    cases q <;> queue_arith
  | @leave w l p hw h hpd =>
    have hu := queue_upd _ w hw rfl
    rw [h] at hu
    have hg : s.lanes.lane l = .pass := ag w l _ hw (by rw [h]; rfl)
    refine ⟨lanes, ?_, hwd, busy_at i.busy (by rfl) (by intro _; rfl) (fun _ => by simp [wChange]),
      hold_keep ag ap (by rfl) (by intro _; rfl) hw (by rw [h]; rfl) (Or.inr (by rw [owe_hold]; rfl)),
      bounded_other _ w rfl (Nat.le_refl _) (owe_bounded trivial),
      owes_upd _ w hw rfl (fun n e => by rw [h] at e; cases e) (fun hp => owe_pending _ _ _ _ _ hp),
      drain_at i.drain (by intro _; rfl) rfl (Nat.le_refl _) (agree_leave (at_lane l _ hg) hpd).1⟩
    queue_arith
  | @readTop w l hw h =>
    have hu := queue_upd _ w hw rfl
    rw [h] at hu
    refine ⟨lanes, ?_, hwd, i.busy, hold_none ag ap (by rfl) (by rfl) (by rw [h]; rfl) (by split <;> rfl),
      bounded_other _ w rfl (Nat.le_refl _) (by split <;> simp only [Bounded] <;> omega),
      owes_upd _ w hw rfl (fun n e => by rw [h] at e; cases e) (fun hp => Or.inl hp), i.drain⟩
    have : (if l + 1 = s.lanes.count then Pc.cascade s.lanes.count else Pc.idle).queued = false := by split <;> rfl
    rw [this] at hu
    queue_arith
  | @readQueue w c hw h =>
    have hu := queue_upd _ w hw rfl
    rw [h] at hu
    have hb := i.bound w hw; rw [h] at hb; simp only [Bounded] at hb
    refine ⟨lanes, ?_, hwd, i.busy, hold_none ag ap (by rfl) (by rfl) (by rw [h]; rfl) (by split <;> rfl),
      bounded_other _ w rfl (Nat.le_refl _) (by split <;> simp only [Bounded] <;> omega),
      owes_upd _ w hw rfl (fun n e => by rw [h] at e; cases e) (fun hp => Or.inl hp), i.drain⟩
    have : (if 1 < c ∧ s.queue.word = 0 then Pc.claiming c else Pc.idle).queued = false := by split <;> rfl
    rw [this] at hu
    queue_arith
  | @claim w c hw h hf =>
    have hu := queue_upd _ w hw rfl
    rw [h] at hu
    have hb := i.bound w hw; rw [h] at hb
    refine ⟨lanes, ?_, hwd, busy_at i.busy (by rfl) (by intro _; rfl) (fun _ => by simp [wEnter]),
      hold_take ag ap (by rfl) (by intro _; rfl) hw (by rw [h]; rfl) (by rfl) (Or.inl hf),
      bounded_other _ w rfl (Nat.le_refl _) hb,
      owes_upd _ w hw rfl (fun n e => by rw [h] at e; cases e)
        (fun hp => Or.inl ((enter_pending _ _ _).symm.trans hp)),
      drain_at i.drain (by intro _; rfl) rfl (Nat.le_refl _)
        (agree_claim (at_lane (c - 1) _ hf) (by simp) (by simp) (by simp)).1⟩
    queue_arith
  | @refused w c hw h hf =>
    have hu := queue_upd _ w hw rfl
    rw [h] at hu
    refine ⟨lanes, ?_, hwd, i.busy, hold_none ag ap (by rfl) (by rfl) (by rw [h]; rfl) (by rfl),
      bounded_other _ w rfl (Nat.le_refl _) trivial,
      owes_upd _ w hw rfl (fun n e => by rw [h] at e; cases e) (fun hp => Or.inl hp), i.drain⟩
    queue_arith
  | @shut w c hw h ho =>
    have hu := queue_upd _ w hw rfl
    rw [h] at hu
    have hb := i.bound w hw; rw [h] at hb
    have hg : s.lanes.lane (c - 1) = .held := ag w (c - 1) _ hw (by rw [h]; rfl)
    refine ⟨lanes, ?_, hwd, ?_, hold_keep ag ap (by rfl) (by intro _; rfl) hw (by rw [h]; rfl) (Or.inl (by rfl)),
      bounded_other _ w rfl (Nat.le_refl _) hb,
      owes_upd _ w hw rfl (fun n e => by rw [h] at e; cases e) (fun hp => Or.inl hp),
      drain_at (l := c - 1) (v := .sealing) (d := s.drains (c - 1)) i.drain (by intro _; rfl)
        (setD_self s.drains (c - 1)).symm (Nat.le_refl _) (agree_seal (at_lane _ _ hg))⟩
    · queue_arith
    · show s.watch.word.busy = true ↔ (s.lanes.reset (c - 1) .sealing (c - 1) s.lanes.high).lane W ≠ .free
      rw [i.busy]
      simp only [Open.State.reset]
      by_cases e : W = c - 1
      · rw [e]
        simp [hg]
      · simp [e]
  | @release w c hw h ho =>
    have hu := queue_upd _ w hw rfl
    rw [h] at hu
    have hg : s.lanes.lane (c - 1) = .held := ag w (c - 1) _ hw (by rw [h]; rfl)
    refine ⟨lanes, ?_, hwd, busy_at i.busy (by rfl) (by intro _; rfl) (fun _ => by simp [wChange]),
      hold_keep ag ap (by rfl) (by intro _; rfl) hw (by rw [h]; rfl) (Or.inr (by rw [owe_hold]; rfl)),
      bounded_other _ w rfl (Nat.le_refl _) (owe_bounded trivial),
      owes_upd _ w hw rfl (fun n e => by rw [h] at e; cases e) (fun hp => owe_pending _ _ _ _ _ hp),
      drain_at i.drain (by intro _; rfl) rfl (Nat.le_refl _) (agree_free (at_lane _ _ hg)).1⟩
    queue_arith
  | @finish w c hw h =>
    have hu := queue_upd _ w hw rfl
    rw [h] at hu
    have hb := i.bound w hw; rw [h] at hb; simp only [Bounded] at hb
    have hg : s.lanes.lane (c - 1) = .sealing := ag w (c - 1) _ hw (by rw [h]; rfl)
    refine ⟨lanes, ?_, hwd, busy_at i.busy (by rfl) (by intro _; rfl) (fun _ => by simp [wChange]),
      hold_keep ag ap (by rfl) (by intro _; rfl) hw (by rw [h]; rfl) (Or.inr (by rw [owe_hold]; rfl)),
      bounded_other _ w rfl (Nat.le_refl _) (owe_bounded (by simp only [Bounded, Open.State.set]; omega)),
      owes_upd _ w hw rfl (fun n e => by rw [h] at e; cases e) (fun hp => owe_pending _ _ _ _ _ hp),
      drain_at i.drain (by intro _; rfl) rfl (Nat.le_refl _) (agree_shut (at_lane _ _ hg)).1⟩
    queue_arith
  | @wake w n hw h =>
    have hu := queue_upd _ w hw rfl
    rw [h] at hu
    have hb := i.bound w hw; rw [h] at hb
    refine ⟨i.lanes, ?_, hwd, ?_, hold_same ag ap (by rfl) (by rfl) (by rw [h]; rfl),
      bounded_other _ w rfl (Nat.le_refl _) hb, fun hp => ?_, i.drain⟩
    · cases hn : n.queued <;> simp only [queued_clearing, hn] at hu <;> queue_arith
    · show (wClear s.watch).word.busy = true ↔ s.lanes.lane W ≠ .free
      rw [wClear_busy]; exact i.busy
    · have := wClear_pending s.watch
      simp only at hp
      rw [this] at hp
      cases hp
  | @sleeper x st =>
    have hp := st.pending
    have hx := st.word
    refine ⟨i.lanes, hq, hwd, ?_, i.holds, i.bound, fun hp' => i.owes (hp ▸ hp'), i.drain⟩
    show x.word.busy = true ↔ s.lanes.lane W ≠ .free
    rcases hx with e | e <;> rw [e] <;> exact i.busy
  | ring => exact ⟨i.lanes, i.queue, i.word, i.busy, i.holds, i.bound, i.owes, i.drain⟩
theorem reach_inv {max k W : Nat} (h : 1 ≤ max) {s : State} (r : Reach max k W s) : Inv max k W s := by
  induction r with
  | rest width => exact rest_inv max k W width h
  | step _ st ih => exact step_inv ih st

/-! ## The projections -/

theorem reach_open {max k W : Nat} (h : 1 ≤ max) {s : State} (r : Reach max k W s) : Open.Reach max s.lanes := by
  induction r with
  | rest => exact .rest
  | step r' st ih =>
    rcases step_open (reach_inv h r') st with e | e
    · exact .step ih e
    · rw [e]; exact ih

theorem reach_queue {max k W : Nat} (h : 1 ≤ max) {s : State} (r : Reach max k W s) : Queue.Reach s.queue := by
  induction r with
  | rest => exact .rest
  | step r' st ih =>
    rcases step_queue (reach_inv h r') st with e | e
    · exact .step ih e
    · rw [e]; exact ih

theorem reach_wake {max k W : Nat} (h : 1 ≤ max) {s : State} (r : Reach max k W s) : Wake.Reach s.watch := by
  induction r with
  | rest => exact .rest _
  | step r' st ih =>
    rcases step_wake (reach_inv h r') st with e | e
    · exact .step ih e
    · rw [e]; exact ih

/-! ## The drain -/

theorem setD_step {f : Nat → Drain.State} {l : Nat} {d : Drain.State} (hs : Drain.Step (f l) d) (L : Nat) :
    Drain.Step (f L) (setD f l d L) ∨ setD f l d L = f L := by
  unfold setD
  split
  · subst_vars; exact Or.inl hs
  · exact Or.inr rfl

/-- Each step is a step of `Drain.lean` on each lane, or keeps that lane. -/
theorem step_drain {max k W : Nat} {s t : State} (i : Inv max k W s) (st : Step max k W s t) (L : Nat) :
    Drain.Step (s.drains L) (t.drains L) ∨ t.drains L = s.drains L := by
  have at_lane : ∀ l v, s.lanes.lane l = v → LaneAgree s.next v (s.drains l) := by
    intro l v e; have := i.drain l; rwa [e] at this
  have ag := i.holds.1
  cases st with
  | enter _ _ _ hf => exact setD_step (agree_enter (at_lane _ _ hf)).2 L
  | takeFree _ _ hf =>
    exact setD_step (agree_claim (v := .growing false) (at_lane _ _ hf) (by simp) (by simp) (by simp)).2 L
  | takeClosed _ _ hc => exact setD_step (agree_takeover (at_lane _ _ hc)).2 L
  | grow hw h => exact setD_step (agree_adopt (at_lane _ _ (ag _ _ _ hw (by rw [h]; rfl)))).2 L
  | giveBack hw h => exact setD_step (agree_back (at_lane _ _ (ag _ _ _ hw (by rw [h]; rfl)))).2 L
  | leave hw h hp => exact setD_step (agree_leave (at_lane _ _ (ag _ _ _ hw (by rw [h]; rfl))) hp).2 L
  | claim _ _ hf => exact setD_step (agree_claim (v := .held) (at_lane _ _ hf) (by simp) (by simp) (by simp)).2 L
  | release hw h => exact setD_step (agree_free (at_lane _ _ (ag _ _ _ hw (by rw [h]; rfl)))).2 L
  | finish hw h => exact setD_step (agree_shut (at_lane _ _ (ag _ _ _ hw (by rw [h]; rfl)))).2 L
  | _ => exact Or.inr rfl

/-- The states that a state reaches through zero or more steps. -/
inductive Steps (max k W : Nat) : State → State → Prop where
  | refl (s : State) : Steps max k W s s
  | step {s t u : State} : Steps max k W s t → Step max k W t u → Steps max k W s u

theorem steps_reach {max k W : Nat} {s u : State} (r : Reach max k W s) (ss : Steps max k W s u) :
    Reach max k W u := by
  induction ss with
  | refl => exact r
  | step _ st ih => exact .step ih st

/-- Each lane of the drain follows, in `Drain.lean`, from its state at an earlier state of the whole. -/
theorem drain_follows {max k W : Nat} (h : 1 ≤ max) {s u : State} (r : Reach max k W s)
    (ss : Steps max k W s u) (L : Nat) : Drain.Follows (s.drains L) (u.drains L) := by
  induction ss with
  | refl => exact .refl _
  | step ss' st ih =>
    rcases step_drain (reach_inv h (steps_reach r ss')) st L with e | e
    · exact .step ih e
    · rw [e]; exact ih

/-- Each lane of the drain holds the invariant of `Drain.lean`. -/
theorem drain_inv {max k W : Nat} (h : 1 ≤ max) {s : State} (r : Reach max k W s) (L : Nat) :
    Drain.Inv (s.drains L) := by
  have a := (reach_inv h r).drain L
  refine ⟨fun hh => ?_, fun hc => ?_⟩
  · have hp := a.holder.mp hh
    exact ⟨a.busy.mpr (by rw [hp]; simp), by cases e : (s.drains L).closed; rfl; rw [a.closed.mp e] at hp; cases hp⟩
  · exact a.busy.mpr (by rw [a.closed.mp hc]; simp)

/-- A worker in a pass on lane l has an id that lane l records. -/
theorem pass_recorded {max k W : Nat} (h : 1 ≤ max) {s : State} (r : Reach max k W s) (w l : Nat) (hw : w < k)
    (hp : s.pc w = .pass l) : ∃ p, (s.drains l).holder = some p := by
  have hl : s.lanes.lane l = .pass := (reach_inv h r).holds.1 w l .pass hw (by rw [hp]; rfl)
  have := ((reach_inv h r).drain l).holder.mpr hl
  cases e : (s.drains l).holder
  · rw [e] at this; cases this
  · exact ⟨_, rfl⟩

/-- The drain of `Drain.lean` on lane L of the whole. Pass p holds the lane at the fence of the drain, state s. The
drain reads the lane at a later state t. Where that read has no busy bit or has the closed bit, the drain does not
wait. Otherwise it reads the lane until it is over, at a state u. In each case p ended at u. The growths and the
contractions are steps between s, t and u. -/
theorem drain_sees_end {max k W : Nat} (h : 1 ≤ max) {s t u : State} (r : Reach max k W s) (L p : Nat)
    (hp : (s.drains L).holder = some p) (st : Steps max k W s t) (tu : Steps max k W t u)
    (hdone : (t.drains L).busy = false ∨ (t.drains L).closed = true ∨ Drain.over (t.drains L) (u.drains L) = true) :
    (u.drains L).ended p = true :=
  Drain.drain_lane_complete p (drain_inv h r L) hp (drain_follows h r st L) (drain_follows h (steps_reach r st) tu L)
    hdone

/-! ## The ring and the supervisor -/

/-- The state of `Integrated.lean` agrees with the whole. The steps of `Integrated.lean` reach it. Each lane of it has
the holder and the ended passes of the lane of the drain. Each pass from id `next` up has not begun. -/
structure RingAgree (max : Nat) (s : State) : Prop where
  reach : Integrated.Reach max s.ring
  holder : ∀ l, (s.ring.lane l).holder = (s.drains l).holder
  ended : ∀ l, (s.ring.lane l).ended = (s.drains l).ended
  fresh : ∀ q, s.next ≤ q → s.ring.worker q = .idle

theorem ring_rest (max width : Nat) : RingAgree max (rest width) :=
  ⟨.rest width, fun _ => rfl, fun _ => rfl, fun _ _ => rfl⟩

/-- A lane of the ring whose lane of the drain has no holder is not busy. -/
theorem ring_free {max : Nat} {s : State} (a : RingAgree max s) {l : Nat} (h : (s.drains l).holder = none) :
    (s.ring.lane l).busy = false := by
  cases e : (s.ring.lane l).busy
  · rfl
  · exact absurd (by rw [a.holder]; exact h) ((Integrated.reach_inv a.reach).busy l e)

/-- The pass that a lane of the drain records is a pass of the ring on that lane, live or killed. -/
theorem ring_holder {max : Nat} {s : State} (a : RingAgree max s) {l p : Nat} (h : (s.drains l).holder = some p) :
    s.ring.worker p = .inPass l ∨ s.ring.worker p = .dead l :=
  (Integrated.reach_inv a.reach).holder l p (by rw [a.holder]; exact h)

/-- Each step is a step of `Integrated.lean` on the ring, or keeps the ring. -/
theorem step_ring {max k W : Nat} {s t : State} (i : Inv max k W s) (a : RingAgree max s) (st : Step max k W s t) :
    Integrated.Step max s.ring t.ring ∨ t.ring = s.ring := by
  have at_lane : ∀ l v, s.lanes.lane l = v → LaneAgree s.next v (s.drains l) := by
    intro l v e; have := i.drain l; rwa [e] at this
  cases st with
  | @enter w r l q hw h hl hf =>
    have hb := i.bound w hw
    rw [h] at hb
    simp only [Bounded] at hb
    have hm := i.lanes.high_max
    refine Or.inl (.enter s.next l (by omega) (a.fresh _ (Nat.le_refl _)) (ring_free a ?_) ?_)
    · exact agree_none (at_lane _ _ hf) (by simp)
    · rw [a.ended]; exact (at_lane _ _ hf).fresh _ (Nat.le_refl _)
  | @grow w l q b hw h ho hm =>
    have hg := i.holds.1 w l (.growing b) hw (by rw [h]; rfl)
    refine Or.inl (.enter s.next l hm (a.fresh _ (Nat.le_refl _)) (ring_free a ?_) ?_)
    · exact agree_none (at_lane _ _ hg) (by simp)
    · rw [a.ended]; exact (at_lane _ _ hg).fresh _ (Nat.le_refl _)
  | @leave w l p hw h hp =>
    refine Or.inl ?_
    show Integrated.Step max s.ring (ringLeave p l s.ring)
    unfold ringLeave
    rcases ring_holder a hp with e | e
    · rw [ite_eq_right (by rw [e]; simp)]; exact .leave p l e
    · rw [ite_eq_left e]; exact .free p l e
  | ring st => exact Or.inl st.step
  | _ => exact Or.inr rfl

/-- A change of lane l of the drain that keeps its holder and its ended passes keeps them on each lane. -/
theorem setD_keeps {f : Nat → Drain.State} {l : Nat} {d : Drain.State} (hh : d.holder = (f l).holder)
    (he : d.ended = (f l).ended) (L : Nat) :
    (setD f l d L).holder = (f L).holder ∧ (setD f l d L).ended = (f L).ended := by
  unfold setD
  split
  · subst_vars; exact ⟨hh, he⟩
  · exact ⟨rfl, rfl⟩

/-- A step that keeps the ring, does not lower the pass id, and keeps the holder and the ended passes of each lane of
the drain keeps the agreement. -/
theorem ring_keeps {max : Nat} {s t : State} (a : RingAgree max s) (hr : t.ring = s.ring) (hn : s.next ≤ t.next)
    (hd : ∀ L, (t.drains L).holder = (s.drains L).holder ∧ (t.drains L).ended = (s.drains L).ended) :
    RingAgree max t :=
  ⟨hr ▸ a.reach, fun L => by rw [hr, (hd L).1]; exact a.holder L, fun L => by rw [hr, (hd L).2]; exact a.ended L,
    fun q hq => by rw [hr]; exact a.fresh q (by omega)⟩

/-- The entry of pass `s.next` on lane l, on the ring and on the drain, keeps the agreement. -/
theorem ring_enter {max : Nat} {s t : State} (a : RingAgree max s) (l : Nat) (d : Drain.State)
    (hh : d.holder = some s.next) (he : d.ended = (s.drains l).ended) (reach : Integrated.Reach max t.ring)
    (htr : t.ring = ringEnter s.next l s.ring) (htd : t.drains = setD s.drains l d)
    (htn : t.next = s.next + 1) : RingAgree max t := by
  refine ⟨reach, fun L => ?_, fun L => ?_, fun q hq => ?_⟩
  · rw [htr, htd]
    simp only [ringEnter, Integrated.State.setWorker, Integrated.State.setLane, setD]
    split
    · simp [Integrated.laneEntered, hh]
    · exact a.holder L
  · rw [htr, htd]
    simp only [ringEnter, Integrated.State.setWorker, Integrated.State.setLane, setD]
    split
    · subst_vars; simp [Integrated.laneEntered, he, a.ended]
    · exact a.ended L
  · rw [htr]
    simp only [ringEnter, Integrated.State.setWorker]
    rw [ite_eq_right (by omega)]
    exact a.fresh q (by omega)

/-- Each step keeps the agreement of the ring. -/
theorem step_ring_agree {max k W : Nat} {s t : State} (i : Inv max k W s) (a : RingAgree max s)
    (st : Step max k W s t) : RingAgree max t := by
  have reach : Integrated.Reach max t.ring := by
    rcases step_ring i a st with e | e
    · exact .step a.reach e
    · rw [e]; exact a.reach
  have at_lane : ∀ l v, s.lanes.lane l = v → LaneAgree s.next v (s.drains l) := by
    intro l v e; have := i.drain l; rwa [e] at this
  have same : ∀ L, (s.drains L).holder = (s.drains L).holder ∧ (s.drains L).ended = (s.drains L).ended :=
    fun _ => ⟨rfl, rfl⟩
  cases st with
  | @enter w r l q => exact ring_enter a l (dEnter s.next (s.drains l)) rfl rfl reach rfl rfl rfl
  | @grow w l q b => exact ring_enter a l (dAdopt s.next (s.drains l)) rfl rfl reach rfl rfl rfl
  | @leave w l p hw h hp =>
    have hlt := (i.drain l).below p hp
    refine ⟨reach, fun L => ?_, fun L => ?_, fun q hq => ?_⟩
    · show ((ringLeave p l s.ring).lane L).holder = (setD s.drains l (dLeave p (s.drains l)) L).holder
      simp only [ringLeave, Integrated.State.setWorker, Integrated.State.setLane, setD]
      split
      · simp [Integrated.laneLeft, dLeave]
      · exact a.holder L
    · show ((ringLeave p l s.ring).lane L).ended = (setD s.drains l (dLeave p (s.drains l)) L).ended
      simp only [ringLeave, Integrated.State.setWorker, Integrated.State.setLane, setD]
      split
      · subst_vars; simp only [Integrated.laneLeft, dLeave]; rw [a.ended]
      · exact a.ended L
    · have hq' : s.next ≤ q := hq
      show (ringLeave p l s.ring).worker q = .idle
      simp only [ringLeave, Integrated.State.setWorker]
      rw [ite_eq_right (by show q ≠ p; omega)]
      exact a.fresh q hq'
  | takeFree _ _ hf =>
    exact ring_keeps a rfl (Nat.le_refl _) (setD_keeps (by simp [dClaim, agree_none (at_lane _ _ hf) (by simp)]) rfl)
  | claim _ _ hf =>
    exact ring_keeps a rfl (Nat.le_refl _) (setD_keeps (by simp [dClaim, agree_none (at_lane _ _ hf) (by simp)]) rfl)
  | takeClosed => exact ring_keeps a rfl (Nat.le_refl _) (setD_keeps rfl rfl)
  | @giveBack w l q b =>
    exact ring_keeps a rfl (Nat.le_refl _) (setD_keeps (by cases b <;> rfl) (by cases b <;> rfl))
  | release => exact ring_keeps a rfl (Nat.le_refl _) (setD_keeps rfl rfl)
  | finish => exact ring_keeps a rfl (Nat.le_refl _) (setD_keeps rfl rfl)
  | @ring r st =>
    refine ⟨reach, fun L => ?_, fun L => ?_, fun q hq => ?_⟩
    · show (r.lane L).holder = _; rw [st.lane]; exact a.holder L
    · show (r.lane L).ended = _; rw [st.lane]; exact a.ended L
    · show r.worker q = .idle
      rcases st.worker q with e | ⟨l, e, _⟩
      · rw [e]; exact a.fresh q hq
      · rw [a.fresh q hq] at e; cases e
  | start => exact ring_keeps a rfl (Nat.le_refl _) same
  | reread => exact ring_keeps a rfl (Nat.le_refl _) same
  | join => exact ring_keeps a rfl (Nat.le_refl _) same
  | readTop => exact ring_keeps a rfl (Nat.le_refl _) same
  | readQueue => exact ring_keeps a rfl (Nat.le_refl _) same
  | refused => exact ring_keeps a rfl (Nat.le_refl _) same
  | shut => exact ring_keeps a rfl (Nat.le_refl _) same
  | wake => exact ring_keeps a rfl (Nat.le_refl _) same
  | sleeper => exact ring_keeps a rfl (Nat.le_refl _) same

theorem ring_inv {max k W : Nat} (h : 1 ≤ max) {s : State} (r : Reach max k W s) : RingAgree max s := by
  induction r with
  | rest width => exact ring_rest max width
  | step r' st ih => exact step_ring_agree (reach_inv h r') ih st

/-- The ring of each reachable state is a state that the steps of `Integrated.lean` reach, on `max` lanes. So each
theorem of `Integrated.lean` on a reachable state holds of the ring of each reachable state of the whole. -/
theorem reach_ring {max k W : Nat} (h : 1 ≤ max) {s : State} (r : Reach max k W s) : Integrated.Reach max s.ring :=
  (ring_inv h r).reach

/-- The ring follows, in `Integrated.lean`, from its state at an earlier state of the whole. -/
theorem ring_follows {max k W : Nat} (h : 1 ≤ max) {s u : State} (r : Reach max k W s) (ss : Steps max k W s u) :
    Integrated.Follows max s.ring u.ring := by
  induction ss with
  | refl => exact .refl _
  | step ss' st ih =>
    have r' := steps_reach r ss'
    rcases step_ring (reach_inv h r') (ring_inv h r') st with e | e
    · exact .step ih e
    · rw [e]; exact ih

/-- A worker of the whole in a pass on lane l is a pass of the ring on lane l, live or killed, by the id that the
lane records. -/
theorem pass_in_ring {max k W : Nat} (h : 1 ≤ max) {s : State} (r : Reach max k W s) (w l : Nat) (hw : w < k)
    (hp : s.pc w = .pass l) :
    ∃ p, (s.drains l).holder = some p ∧ (s.ring.worker p = .inPass l ∨ s.ring.worker p = .dead l) := by
  obtain ⟨p, e⟩ := pass_recorded h r w l hw hp
  exact ⟨p, e, ring_holder (ring_inv h r) e⟩

/-- A pass of the ring on lane l, live or killed, is the pass that lane l of the drain records, and the lane is in a
pass in the open count. -/
theorem ring_in_pass {max k W : Nat} (h : 1 ≤ max) {s : State} (r : Reach max k W s) (p l : Nat)
    (hp : s.ring.worker p = .inPass l ∨ s.ring.worker p = .dead l) :
    (s.drains l).holder = some p ∧ s.lanes.lane l = .pass := by
  have a := ring_inv h r
  have hh : (s.drains l).holder = some p := by
    rw [← a.holder]; exact ((Integrated.reach_inv a.reach).holds p l hp).2
  exact ⟨hh, ((reach_inv h r).drain l).holder.mp (by rw [hh]; rfl)⟩

/-! ## The theorems of the whole -/

/-- Two workers that hold one lane are one worker. -/
theorem holders_apart {max k W : Nat} (h : 1 ≤ max) {s : State} (r : Reach max k W s) (a b l : Nat)
    (va vb : Open.Lane) (ha : a < k) (hb : b < k) (hha : (s.pc a).hold = some (l, va))
    (hhb : (s.pc b).hold = some (l, vb)) : a = b :=
  (reach_inv h r).holds.2 a b l va vb ha hb hha hhb

/-- A worker holds its lane in the state that its place names. -/
theorem holder_agrees {max k W : Nat} (h : 1 ≤ max) {s : State} (r : Reach max k W s) (w l : Nat) (v : Open.Lane)
    (hw : w < k) (hh : (s.pc w).hold = some (l, v)) : s.lanes.lane l = v :=
  (reach_inv h r).holds.1 w l v hw hh

/-- Each worker in a pass holds a lane below the open count. So a drain that reads the open count after its fence
reads the lane of each pass. -/
theorem pass_below_open {max k W : Nat} (h : 1 ≤ max) {s : State} (r : Reach max k W s) (w l : Nat) (hw : w < k)
    (hp : s.pc w = .pass l) : l < s.lanes.count :=
  (Open.passes_below_open max h (reach_open h r)).1 l (holder_agrees h r w l .pass hw (by rw [hp]; rfl))

/-- The queue word is the count of the workers in the queue. -/
theorem queue_counts_workers {max k W : Nat} (h : 1 ≤ max) {s : State} (r : Reach max k W s) :
    s.queue.word = countQ (fun w => (s.pc w).queued) k := by
  have i := reach_inv h r
  rw [i.word, i.queue]

/-- A read of the queue word at 0 finds no worker in the queue. -/
theorem empty_read_no_worker {max k W : Nat} (h : 1 ≤ max) {s : State} (r : Reach max k W s)
    (h0 : s.queue.word = 0) (w : Nat) (hw : w < k) : (s.pc w).queued = false := by
  have := queue_counts_workers h r
  exact queued_zero (fun v => (s.pc v).queued) k (by omega) w hw

/-- The busy bit of the watched word is set where the watched lane is not free. -/
theorem watched_busy {max k W : Nat} (h : 1 ≤ max) {s : State} (r : Reach max k W s) :
    s.watch.word.busy = true ↔ s.lanes.lane W ≠ .free :=
  (reach_inv h r).busy

/-- A sleeper asleep on the watched lane has a wake owed or out, or the word is the value it slept on. In that case
the lane is not free: a worker holds it, or it is closed. -/
theorem no_lost_wake {max k W : Nat} (h : 1 ≤ max) {s : State} (r : Reach max k W s) {t : Wake.Word}
    (ha : s.watch.sleeper = .asleep t) :
    (s.watch.word = t ∧ s.lanes.lane W ≠ .free) ∨ s.watch.pending = true ∨ s.watch.owed = true := by
  rcases Wake.no_lost_wake (reach_wake h r) ha with ⟨hw, hb⟩ | hp | ho
  · refine Or.inl ⟨hw, (watched_busy h r).mp ?_⟩
    rw [hw]; exact hb
  · exact Or.inr (Or.inl hp)
  · exact Or.inr (Or.inr ho)

/-! ## The clear comes -/

/-- A fetch-add that saw the bit has a worker that owes the clear, and the clear is the next step of that worker. -/
theorem pending_owed {max k W : Nat} (h : 1 ≤ max) {s : State} (r : Reach max k W s) (hp : s.watch.pending = true) :
    ∃ w n, w < k ∧ s.pc w = .clearing n ∧ Step max k W s { s with watch := wClear s.watch, pc := upd s.pc w n } := by
  obtain ⟨w, hw, n, hn⟩ := (reach_inv h r).owes hp
  exact ⟨w, n, hw, hn, .wake hw hn⟩

/-- A step of another worker keeps the place of w. -/
theorem stays_upd {f : Nat → Pc} {v w : Nat} {p n X : Pc} (h : f w = .clearing n) (hv : f v = X)
    (hX : ∀ m, X ≠ .clearing m) : upd f v p w = .clearing n := by
  have e : w ≠ v := fun e => hX n (by rw [← hv, ← e, h])
  rw [upd_other _ _ _ _ e, h]

/-- A worker in `clearing` stays there until its own step, and its step leaves no fetch-add marked. -/
theorem clearing_stays {max k W : Nat} {s t : State} {w : Nat} {n : Pc} (st : Step max k W s t)
    (h : s.pc w = .clearing n) : t.pc w = .clearing n ∨ t.watch.pending = false := by
  have no : ∀ X : Pc, (∀ m, X ≠ .clearing m) → ∀ v p, s.pc v = X → upd s.pc v p w = .clearing n :=
    fun X hX v p hv => stays_upd h hv hX
  cases st with
  | @start v hv hv' => exact Or.inl (no _ (fun _ e => by cases e) v _ hv')
  | @reread v _ _ hv hv' => exact Or.inl (no _ (fun _ e => by cases e) v _ hv')
  | @join v _ _ hv hv' => exact Or.inl (no _ (fun _ e => by cases e) v _ hv')
  | @enter v _ _ _ hv hv' => exact Or.inl (no _ (fun _ e => by cases e) v _ hv')
  | @takeFree v _ _ hv hv' => exact Or.inl (no _ (fun _ e => by cases e) v _ hv')
  | @takeClosed v _ _ hv hv' => exact Or.inl (no _ (fun _ e => by cases e) v _ hv')
  | @grow v _ _ _ hv hv' => exact Or.inl (no _ (fun _ e => by cases e) v _ hv')
  | @giveBack v _ _ _ hv hv' => exact Or.inl (no _ (fun _ e => by cases e) v _ hv')
  | @leave v _ _ hv hv' => exact Or.inl (no _ (fun _ e => by cases e) v _ hv')
  | @readTop v _ hv hv' => exact Or.inl (no _ (fun _ e => by cases e) v _ hv')
  | @readQueue v _ hv hv' => exact Or.inl (no _ (fun _ e => by cases e) v _ hv')
  | @claim v _ hv hv' => exact Or.inl (no _ (fun _ e => by cases e) v _ hv')
  | @refused v _ hv hv' => exact Or.inl (no _ (fun _ e => by cases e) v _ hv')
  | @shut v _ hv hv' => exact Or.inl (no _ (fun _ e => by cases e) v _ hv')
  | @release v _ hv hv' => exact Or.inl (no _ (fun _ e => by cases e) v _ hv')
  | @finish v _ hv hv' => exact Or.inl (no _ (fun _ e => by cases e) v _ hv')
  | @wake v m hv hv' =>
    by_cases e : w = v
    · exact Or.inr (wClear_pending s.watch)
    · exact Or.inl (by show upd s.pc v m w = _; rw [upd_other _ _ _ _ e, h])
  | sleeper => exact Or.inl h
  | ring => exact Or.inl h

/-- On the watched word, only the clear ends the mark of a fetch-add, and the clear marks the wake out. -/
theorem wake_pending_drop {x y : Wake.State} (st : Wake.Step x y) (hx : x.pending = true)
    (hy : y.pending = false) : y.owed = true := by
  cases st <;> simp_all

theorem pending_drop {max k W : Nat} (h : 1 ≤ max) {s t : State} (r : Reach max k W s) (st : Step max k W s t)
    (hs : s.watch.pending = true) (ht : t.watch.pending = false) : t.watch.owed = true := by
  rcases step_wake (reach_inv h r) st with ws | e
  · exact wake_pending_drop ws hs ht
  · rw [e, hs] at ht; cases ht

/-- A run of the steps from a state that they reach. -/
def Run (max k W : Nat) (ρ : Nat → State) : Prop :=
  Reach max k W (ρ 0) ∧ ∀ i, Step max k W (ρ i) (ρ (i + 1))

/-- Weak fairness for the clear. The step of a worker in `clearing` is enabled in each state where the worker is in
that place, so a fair scheduler moves the worker on at some later step. -/
def FairClear (k : Nat) (ρ : Nat → State) : Prop :=
  ∀ i w n, w < k → (ρ i).pc w = .clearing n → ∃ j, i ≤ j ∧ (ρ j).pc w ≠ .clearing n

theorem run_reach {max k W : Nat} {ρ : Nat → State} (run : Run max k W ρ) : ∀ i, Reach max k W (ρ i)
  | 0 => run.1
  | i + 1 => .step (run_reach run i) (run.2 i)

/-- A true test at 0 and a false test at M has a step below M where the test goes from true to false. -/
theorem first_drop (P : Nat → Prop) (h0 : P 0) : ∀ M, ¬P M → ∃ m, m < M ∧ P m ∧ ¬P (m + 1)
  | 0, hM => absurd h0 hM
  | M + 1, hM => by
    by_cases e : P M
    · exact ⟨M, by omega, e, hM⟩
    · obtain ⟨m, hm, hp, hn⟩ := first_drop P h0 M e
      exact ⟨m, by omega, hp, hn⟩

/-- In a fair run, a fetch-add that saw the bit ends in a clear: a later state has no mark and the wake out. -/
theorem pending_cleared {max k W : Nat} (h : 1 ≤ max) {ρ : Nat → State} (run : Run max k W ρ)
    (fair : FairClear k ρ) (i : Nat) (hp : (ρ i).watch.pending = true) :
    ∃ j, i < j ∧ (ρ j).watch.pending = false ∧ (ρ j).watch.owed = true := by
  obtain ⟨w, hw, n, hn⟩ := (reach_inv h (run_reach run i)).owes hp
  have stays : ∀ m, (ρ (i + m)).pc w = .clearing n ∨
      ∃ j, i < j ∧ j ≤ i + m ∧ (ρ j).watch.pending = false := by
    intro m
    induction m with
    | zero => exact Or.inl hn
    | succ m ih =>
      rcases ih with hc | ⟨j, hj, hjm, hf⟩
      · rcases clearing_stays (run.2 (i + m)) hc with hc' | hf
        · exact Or.inl hc'
        · exact Or.inr ⟨i + m + 1, by omega, by omega, hf⟩
      · exact Or.inr ⟨j, hj, by omega, hf⟩
  obtain ⟨j, hij, hj⟩ := fair i w n hw hn
  have hdrop : ∃ j, i < j ∧ (ρ j).watch.pending = false := by
    rcases stays (j - i) with hc | ⟨j', hj', _, hf⟩
    · rw [show i + (j - i) = j by omega] at hc; exact absurd hc hj
    · exact ⟨j', hj', hf⟩
  obtain ⟨j', hj', hf⟩ := hdrop
  obtain ⟨m, _, hm, hm1⟩ := first_drop (fun m => (ρ (i + m)).watch.pending = true) (by simpa using hp) (j' - i)
    (by rw [show i + (j' - i) = j' by omega, hf]; simp)
  have hf1 : (ρ (i + m + 1)).watch.pending = false := by
    rw [show i + m + 1 = i + (m + 1) by omega]; simpa using hm1
  exact ⟨i + m + 1, by omega, hf1, pending_drop h (run_reach run (i + m)) (run.2 (i + m)) hm hf1⟩

/-- In a fair run, a sleeper asleep on a word that moved has the wake out, now or at a later state. A sleep ends only
at a wake, and a new sleep clears `owed`, so while the sleeper sleeps that wake is for its sleep. -/
theorem moved_word_woken {max k W : Nat} (h : 1 ≤ max) {ρ : Nat → State} (run : Run max k W ρ)
    (fair : FairClear k ρ) (i : Nat) {t : Wake.Word} (ha : (ρ i).watch.sleeper = .asleep t)
    (hm : (ρ i).watch.word ≠ t) : ∃ j, i ≤ j ∧ (ρ j).watch.owed = true := by
  rcases no_lost_wake h (run_reach run i) ha with ⟨hw, _⟩ | hp | ho
  · exact absurd hw hm
  · obtain ⟨j, hj, _, ho⟩ := pending_cleared h run fair i hp
    exact ⟨j, by omega, ho⟩
  · exact ⟨i, Nat.le_refl _, ho⟩

/-- The steps reach a contraction. Worker 1 joins the queue, grows the manifold to two lanes, and leaves the queue.
It ends its pass, reads the queue at 0, and closes lane 1, while worker 0 holds lane 0. Lane 1 of the drain records
the end of the pass of worker 1, and lane 0 records the pass of worker 0. So the theorems above hold of states where
a growth and a contraction ran. -/
theorem contraction_reachable :
    ∃ s, Reach 2 2 0 s ∧ s.pc 0 = .pass 0 ∧ s.pc 1 = .cascade 1 ∧ s.lanes.count = 1 ∧
      s.lanes.lane 1 = .closed ∧ (s.drains 1).ended 1 = true ∧ (s.drains 0).holder = some 0 := by
  have r1 := Reach.step (Reach.rest (max := 2) (k := 2) (W := 0) 32) (Step.start (w := 0) (by decide) rfl)
  have r2 := Reach.step r1 (Step.enter (w := 0) (l := 0) (by decide) rfl (by decide) rfl)
  have r3 := Reach.step r2 (Step.start (w := 1) (by decide) rfl)
  have r4 := Reach.step r3 (Step.join (w := 1) (by decide) rfl)
  have r5 := Reach.step r4 (Step.takeFree (w := 1) (by decide) rfl rfl)
  have r6 := Reach.step r5 (Step.grow (w := 1) (by decide) rfl rfl (by decide))
  have r7 := Reach.step r6 (Step.leave (w := 1) (p := 1) (by decide) rfl rfl)
  have r8 := Reach.step r7 (Step.readTop (w := 1) (by decide) rfl)
  have r9 := Reach.step r8 (Step.readQueue (w := 1) (by decide) rfl)
  have r10 := Reach.step r9 (Step.claim (w := 1) (c := 2) (by decide) (by decide) (by decide))
  have r11 := Reach.step r10 (Step.shut (w := 1) (by decide) rfl rfl)
  have r12 := Reach.step r11 (Step.finish (w := 1) (by decide) rfl)
  exact ⟨_, r12, rfl, rfl, rfl, rfl, rfl, rfl⟩

/-- The steps reach a free by the supervisor. Worker 0 enters lane 0 as pass 0, grants slot 0 the ticket 0, pushes a
job that passes its check, and pops it. The supervisor kills pass 0, and the leave on its behalf frees lane 0. So the
theorems of the ring hold of states where a pass popped, died and was freed. -/
theorem free_reachable :
    ∃ s, Reach 1 1 0 s ∧ s.ring.slot 0 = .popped 0 0 true ∧ s.ring.worker 0 = .gone ∧ s.lanes.lane 0 = .free ∧
      (s.ring.lane 0).busy = false ∧ (s.drains 0).ended 0 = true := by
  have r1 := Reach.step (Reach.rest (max := 1) (k := 1) (W := 0) 32) (Step.start (w := 0) (by decide) rfl)
  have r2 := Reach.step r1 (Step.enter (w := 0) (l := 0) (by decide) rfl (by decide) rfl)
  have r3 := Reach.step r2 (Step.ring (Integrated.PassStep.grant 0 0 0 rfl (Or.inl rfl)))
  have r4 := Reach.step r3 (Step.ring (Integrated.PassStep.push 0 0 0 0 true rfl rfl))
  have r5 := Reach.step r4 (Step.ring (Integrated.PassStep.pop 0 0 0 0 true rfl rfl))
  have r6 := Reach.step r5 (Step.ring (Integrated.PassStep.kill 0 0 rfl))
  have r7 := Reach.step r6 (Step.leave (w := 0) (p := 0) (by decide) rfl rfl)
  exact ⟨_, r7, rfl, rfl, rfl, rfl, rfl⟩

end EmbeddedTypes.Manifold.Compose
