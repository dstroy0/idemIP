/-!
# embedded_types, the memory order of the C11 arm under RC11

The models of `Manifold/` take each atomic operation as one step of a sequentially consistent run. This file checks
that assumption for the patterns of the turnstile under RC11, the model of C11 of Lahav, Vafeiadis, Kang, Hur and
Dreyer (PLDI 2017). Each pattern is a test: a few threads, each a sequence of the operations of the C11 arm, with the
memory order of that arm. A test also names a bad outcome: the values that some reads return. The bad outcome of a
test is the outcome that a run of sequentially consistent steps cannot give.

An execution of a test is a graph. Each read takes its value from one write to its location, the relation `rf`. The
writes of each location have a total order, the relation `mo`, with the write of the initial value first. Each choice
of `rf` and `mo` is a candidate execution (`candidates`). RC11 takes a candidate as an execution of the program where
it is consistent (`consistent`):

- coherence: `hb ; eco?` is irreflexive
- atomicity: no write comes between the write that a read-modify-write reads and the read-modify-write, in `fr ; mo`
- SC: `psc` is acyclic
- no thin air: `po ∪ rf` is acyclic

Here `hb` is `(po ∪ sw)+`, `eco` is `(rf ∪ mo ∪ fr)+`, and `sw` is the synchronization of a release with an acquire
through a release sequence. `psc` is the union of `psc_base` and `psc_F` of that paper.

A read-modify-write is one event that reads and writes. Each event holds the value that it writes. `values_exact`
checks, for each test, that each read-modify-write writes the value that its operation gives on each value that it
can read. A relaxed access stands for each access that a test does not order, the plain read and write of the data
of a pass among them. A program with a plain access in a race has no defined behavior in C11. So a bad outcome that
RC11 forbids with the relaxed access is one that the C cannot give either.

The kernel decides each theorem over every candidate of its test. `forbidden` states that no consistent execution
gives the bad outcome, and that a candidate gives it. So the test is not empty. `allowed` states that a consistent
execution gives it.

The tests take the C11 arm: a load with acquire, a store with release, a read-modify-write with acquire and release,
and `EMBED_ATOMIC_ORDERED` as a sequentially consistent fence. The theorems:

- `entry_drain_forbidden`. The fetch-or of an entry, the fence, and the read of the published pointer, against the
  store of the pointer by a writer, the fence of its drain, and its read of the lane. The pass reads the new pointer,
  or the drain reads the lane busy.

- `entry_drain_acq_rel_allowed` and `entry_drain_unfenced_allowed`. With each fence an acquire and release fence, or
  with no fence, a consistent execution gives the bad outcome. So the entry and the drain need the sequentially
  consistent fence.

- `grow_drain_forbidden`, `grow_drain_acq_rel_allowed` and `grow_drain_unfenced_allowed`. The same for the
  compare-and-swap of a growth on the open count, against the read of the count by the drain.

- `leave_drain_forbidden`. The pass reads its data and leaves with the fetch-add. The drain reads the lane, and where
  it reads the leave, it writes over the data. The pass does not read that write. The release of the fetch-add and the
  acquire of the read of the lane forbid it. `leave_drain_relaxed_forbidden`: RC11 forbids it with relaxed accesses
  and no fence too, as `po ∪ rf` is acyclic. The PTX model allows that relaxed copy (`test/prove/ptx`), so on the
  device the fences of the leave are what forbid it.

- `lane_once_forbidden`. Two fetch-ors on one free lane: at most one reads the lane free.
-/

namespace EmbeddedTypes.RC11

/-- The kind of an event. An update is a read-modify-write. -/
inductive Kind where
  | read
  | write
  | update
  | fence
  deriving DecidableEq

/-- The memory order of an event. -/
inductive Mode where
  | rlx
  | acq
  | rel
  | acqRel
  | sc
  deriving DecidableEq

def Mode.isAcq : Mode → Bool
  | .acq | .acqRel | .sc => true
  | _ => false

def Mode.isRel : Mode → Bool
  | .rel | .acqRel | .sc => true
  | _ => false

def Mode.isSc : Mode → Bool
  | .sc => true
  | _ => false

/-- The operation of an update, and the value that it writes on a value that it reads. A compare-and-swap that does
not find its expected value writes nothing. -/
inductive Op where
  | none
  | fetchOr (k : Nat)
  | fetchAdd (k : Nat)
  | swapIf (expected new : Nat)
  deriving DecidableEq

def Op.apply : Op → Nat → Option Nat
  | .none, _ => Option.none
  | .fetchOr k, v => some (v ||| k)
  | .fetchAdd k, v => some (v + k)
  | .swapIf e n, v => if v = e then some n else Option.none

/-- An event. Thread 0 holds the writes of the initial values. `val` is the value that a write or an update writes. -/
structure Event where
  thread : Nat
  kind : Kind
  loc : Nat
  val : Nat
  mode : Mode
  op : Op

def Event.isRead (e : Event) : Bool :=
  match e.kind with
  | .read | .update => true
  | _ => false

def Event.isWrite (e : Event) : Bool :=
  match e.kind with
  | .write | .update => true
  | _ => false

def Event.isUpdate (e : Event) : Bool :=
  match e.kind with
  | .update => true
  | _ => false

def Event.isFence (e : Event) : Bool :=
  match e.kind with
  | .fence => true
  | _ => false

/-- The event at an index past the end of a test: a relaxed fence of thread 0, which no relation holds. -/
def noEvent : Event := ⟨0, .fence, 0, 0, .rlx, .none⟩

/-- The constructors of the events of a test. -/
def init (loc : Nat) : Event := ⟨0, .write, loc, 0, .rlx, .none⟩
def rd (t loc : Nat) (m : Mode) : Event := ⟨t, .read, loc, 0, m, .none⟩
def wr (t loc v : Nat) (m : Mode) : Event := ⟨t, .write, loc, v, m, .none⟩
def upd (t loc v : Nat) (m : Mode) (op : Op) : Event := ⟨t, .update, loc, v, m, op⟩
def fn (t : Nat) (m : Mode) : Event := ⟨t, .fence, 0, 0, m, .none⟩

/-! ## Relations

A relation on the n events of a test is a list of n rows. Row i is a mask, and bit j of it is set where the relation
holds from event i to event j. -/

def rows (n : Nat) (p : Nat → Nat → Bool) : List Nat :=
  (List.range n).map fun i => (List.range n).foldl (fun acc j => if p i j then acc ||| (1 <<< j) else acc) 0

def holds (r : List Nat) (i j : Nat) : Bool := (r.getD i 0).testBit j

def union (r s : List Nat) : List Nat := List.zipWith (· ||| ·) r s

def comp (r s : List Nat) : List Nat :=
  r.map fun row => (List.range s.length).foldl (fun acc k => if row.testBit k then acc ||| s.getD k 0 else acc) 0

/-- The transitive closure: n rounds of `r ∪ r ; r`. -/
def plus (r : List Nat) : List Nat := (List.range r.length).foldl (fun acc _ => union acc (comp acc acc)) r

def ident (n : Nat) (p : Nat → Bool) : List Nat := rows n fun i j => i == j && p i

def irreflexive (r : List Nat) : Bool := (List.range r.length).all fun i => !holds r i i

def acyclic (r : List Nat) : Bool := irreflexive (plus r)

/-! ## Executions -/

/-- A candidate execution: the source of each read, at the index of the read, and the place of each write in the order
of its location. -/
structure Exec where
  rf : List Nat
  rank : List Nat

/-- The value that event i reads. -/
def readVal (P : List Event) (X : Exec) (i : Nat) : Nat := (P.getD (X.rf.getD i P.length) noEvent).val

/-- RC11 consistency of a candidate execution of the test P. -/
def consistent (P : List Event) (X : Exec) : Bool :=
  let n := P.length
  let ev := fun i => P.getD i noEvent
  let sameLoc := fun a b => !(ev a).isFence && !(ev b).isFence && (ev a).loc == (ev b).loc
  let po := rows n fun a b =>
    ((ev a).thread == 0 && (ev b).thread != 0) || ((ev a).thread != 0 && (ev a).thread == (ev b).thread && a < b)
  let rf := rows n fun a b => (ev b).isRead && X.rf.getD b n == a
  let mo := rows n fun a b =>
    (ev a).isWrite && (ev b).isWrite && sameLoc a b && decide (X.rank.getD a 0 < X.rank.getD b 0)
  let fr := rows n fun a b => a != b && (ev a).isRead && holds mo (X.rf.getD a n) b
  let eco := plus (union rf (union mo fr))
  let chain := rows n fun a b => holds rf a b && (ev b).isUpdate
  let rs := comp (rows n fun a b => (ev a).isWrite && (ev b).isWrite && (a == b || (holds po a b && sameLoc a b)))
    (union (ident n fun _ => true) (plus chain))
  let relStart := rows n fun a b =>
    (ev a).mode.isRel && ((a == b && (ev a).isWrite) || ((ev a).isFence && holds po a b))
  let acqEnd := rows n fun c d =>
    (ev d).mode.isAcq && (ev c).isRead && ((c == d) || ((ev d).isFence && holds po c d))
  let sw := comp (comp (comp relStart rs) rf) acqEnd
  let hb := plus (union po sw)
  let hbq := union hb (ident n fun _ => true)
  let coherence := irreflexive (union hb (comp hb eco))
  let atomicity := (List.range n).all fun u => !(ev u).isUpdate || !holds (comp fr mo) u u
  let poOther := rows n fun a b => holds po a b && !sameLoc a b
  let hbLoc := rows n fun a b => holds hb a b && sameLoc a b
  let scb := union po (union (comp (comp poOther hb) poOther) (union hbLoc (union mo fr)))
  let eSc := ident n fun i => (ev i).mode.isSc && !(ev i).isFence
  let fSc := ident n fun i => (ev i).mode.isSc && (ev i).isFence
  let pscBase := comp (comp (union eSc (comp fSc hbq)) scb) (union eSc (comp hbq fSc))
  let pscF := comp (comp fSc (union hb (comp (comp hb eco) hb))) fSc
  coherence && atomicity && acyclic (union pscBase pscF) && acyclic (union po rf)

/-- Each choice of one element from each list. -/
def product : List (List Nat) → List (List Nat)
  | [] => [[]]
  | xs :: rest => xs.flatMap fun x => (product rest).map (x :: ·)

def insertAll (x : Nat) : List Nat → List (List Nat)
  | [] => [[x]]
  | y :: ys => (x :: y :: ys) :: (insertAll x ys).map (y :: ·)

def perms : List Nat → List (List Nat)
  | [] => [[]]
  | x :: xs => (perms xs).flatMap (insertAll x)

/-- Each candidate execution of the test P. Each read takes any write to its location as its source, apart from
itself. The writes of each location other than the initial one take each order after the initial one. -/
def candidates (P : List Event) : List Exec :=
  let n := P.length
  let ev := fun i => P.getD i noEvent
  let idx := List.range n
  let sources := idx.map fun i =>
    if (ev i).isRead then idx.filter fun j => (ev j).isWrite && (ev j).loc == (ev i).loc && j != i else [n]
  let locs := (idx.filter fun i => (ev i).thread == 0 && (ev i).isWrite).map fun i => (ev i).loc
  let orderChoices := product' locs (fun l => perms (idx.filter fun i =>
    (ev i).thread != 0 && (ev i).isWrite && (ev i).loc == l))
  (product sources).flatMap fun rf => orderChoices.map fun order =>
    { rf := rf, rank := idx.map fun i => (order.findIdx? (· == i)).map (· + 1) |>.getD 0 }
where
  /-- Each choice of one order for each location, joined into one list in the order of the locations. -/
  product' (locs : List Nat) (f : Nat → List (List Nat)) : List (List Nat) :=
    match locs with
    | [] => [[]]
    | l :: rest => (f l).flatMap fun o => (product' rest f).map (o ++ ·)

/-- Each read of the outcome returns its value. -/
def gives (P : List Event) (X : Exec) (outcome : List (Nat × Nat)) : Bool :=
  outcome.all fun (i, v) => readVal P X i == v

/-- No consistent execution gives the outcome, and a candidate gives it. -/
def forbidden (P : List Event) (outcome : List (Nat × Nat)) : Bool :=
  (candidates P).all (fun X => !gives P X outcome || !consistent P X) && (candidates P).any (gives P · outcome)

/-- A consistent execution gives the outcome. -/
def allowed (P : List Event) (outcome : List (Nat × Nat)) : Bool :=
  (candidates P).any fun X => gives P X outcome && consistent P X

/-- In each candidate, each update writes the value that its operation gives on the value that it reads. -/
def valuesExact (P : List Event) : Bool :=
  (candidates P).all fun X => (List.range P.length).all fun u =>
    let e := P.getD u noEvent
    !e.isUpdate || e.op.apply (readVal P X u) == some e.val

/-- A consistent execution exists. So `consistent` does not refuse the test as a whole. -/
def runs (P : List Event) : Bool := (candidates P).any (consistent P)

/-! ## The tests

The locations: 0 the lane word, or the open count, and 1 the published pointer, or the data of a pass. Events 0 and 1
are the initial writes. The outcome names each read by its index. -/

/-- The entry and the drain, with the fence `f` of each thread. Thread 1 takes the lane with the fetch-or, then the
fence, then reads the pointer. Thread 2 stores the pointer, then the fence, then reads the lane. -/
def entryDrain (f : Option Mode) : List Event :=
  [init 0, init 1, upd 1 0 1 .acqRel (.fetchOr 1)] ++ (f.map (fn 1 ·)).toList ++ [rd 1 1 .acq, wr 2 1 1 .rel] ++
    (f.map (fn 2 ·)).toList ++ [rd 2 0 .acq]

/-- The growth and the drain: the compare-and-swap of the open count from 0 to 1 in place of the fetch-or. -/
def growDrain (f : Option Mode) : List Event :=
  [init 0, init 1, upd 1 0 1 .acqRel (.swapIf 0 1)] ++ (f.map (fn 1 ·)).toList ++ [rd 1 1 .acq, wr 2 1 1 .rel] ++
    (f.map (fn 2 ·)).toList ++ [rd 2 0 .acq]

/-- The bad outcome of the entry and the growth: the update reads the lane free, the pass reads the old pointer, and
the drain reads the lane free. -/
def entryBad (f : Option Mode) : List (Nat × Nat) :=
  match f with
  | some _ => [(2, 0), (4, 0), (7, 0)]
  | none => [(2, 0), (3, 0), (5, 0)]

/-- The leave and the drain. Thread 1 reads the data, then leaves with the fetch-add. Thread 2 reads the lane, then
the fence, then writes over the data. -/
def leaveDrain (access update : Mode) (f : Option Mode) : List Event :=
  [init 0, init 1, rd 1 1 .rlx, upd 1 0 8 update (.fetchAdd 8), rd 2 0 access] ++ (f.map (fn 2 ·)).toList ++
    [wr 2 1 1 .rlx]

/-- The bad outcome of the leave: the pass reads the write of the drain, and the drain read the leave. -/
def leaveBad : List (Nat × Nat) := [(2, 1), (4, 8)]

/-- Two entries on one free lane. -/
def laneOnce : List Event := [init 0, upd 1 0 1 .acqRel (.fetchOr 1), upd 2 0 1 .acqRel (.fetchOr 1)]

def laneOnceBad : List (Nat × Nat) := [(1, 0), (2, 0)]

theorem entry_drain_forbidden :
    forbidden (entryDrain (some .sc)) (entryBad (some .sc)) = true ∧ runs (entryDrain (some .sc)) = true ∧
      valuesExact (entryDrain (some .sc)) = true := by
  decide +kernel

theorem entry_drain_acq_rel_allowed :
    allowed (entryDrain (some .acqRel)) (entryBad (some .acqRel)) = true ∧
      valuesExact (entryDrain (some .acqRel)) = true := by
  decide +kernel

theorem entry_drain_unfenced_allowed :
    allowed (entryDrain none) (entryBad none) = true ∧ valuesExact (entryDrain none) = true := by
  decide +kernel

theorem grow_drain_forbidden :
    forbidden (growDrain (some .sc)) (entryBad (some .sc)) = true ∧ runs (growDrain (some .sc)) = true ∧
      valuesExact (growDrain (some .sc)) = true := by
  decide +kernel

theorem grow_drain_acq_rel_allowed :
    allowed (growDrain (some .acqRel)) (entryBad (some .acqRel)) = true ∧
      valuesExact (growDrain (some .acqRel)) = true := by
  decide +kernel

theorem grow_drain_unfenced_allowed :
    allowed (growDrain none) (entryBad none) = true ∧ valuesExact (growDrain none) = true := by
  decide +kernel

theorem leave_drain_forbidden :
    forbidden (leaveDrain .acq .acqRel (some .sc)) leaveBad = true ∧ runs (leaveDrain .acq .acqRel (some .sc)) = true ∧
      valuesExact (leaveDrain .acq .acqRel (some .sc)) = true := by
  decide +kernel

theorem leave_drain_relaxed_forbidden :
    forbidden (leaveDrain .rlx .rlx none) leaveBad = true ∧ runs (leaveDrain .rlx .rlx none) = true ∧
      valuesExact (leaveDrain .rlx .rlx none) = true := by
  decide +kernel

theorem lane_once_forbidden :
    forbidden laneOnce laneOnceBad = true ∧ runs laneOnce = true ∧ valuesExact laneOnce = true := by
  decide +kernel

end EmbeddedTypes.RC11
