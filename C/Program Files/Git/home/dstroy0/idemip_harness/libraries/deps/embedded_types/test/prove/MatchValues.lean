import EmbeddedTypes

/-!
# The values of the Lean definitions on one row

The lines of `match_values.c`, from the Lean definitions. The arguments are the inputs of the row: the pointer width,
the vector width and the word width that the build sets, 0 where the header derives it. Each other value comes from
a definition of `EmbeddedTypes`, and `harness.py prove --arm match` compares the two outputs line by line.
-/

open EmbeddedTypes

/-- A value in hex, as the C writes it. -/
def hex (n : Nat) : String := String.ofList (Nat.toDigits 16 n)

/-- One line: the name, the index and the value. -/
def line (name : String) (index value : Nat) : String := s!"{name} {index} {hex value}"

/-- splitmix64, as `match_values.c` runs it: the next state, and the value. -/
def nextValue (state : UInt64) : UInt64 × Nat :=
  let s := state + 0x9e3779b97f4a7c15
  let a := (s ^^^ (s >>> 30)) * 0xbf58476d1ce4e5b9
  let b := (a ^^^ (a >>> 27)) * 0x94d049bb133111eb
  (s, (b ^^^ (b >>> 31)).toNat)

/-- The class of a target as the C numbers it. -/
def targetNumber : Widths.Target → Nat
  | .host => 1
  | .device => 2
  | .embedded => 3

/-- The lines of one row. -/
def rowLines (p v wordSet : Nat) : Array String := Id.run do
  let w := if wordSet ≠ 0 then wordSet else (Widths.wordBits (2 ^ p - 1)).getD 0
  let laneBits := Widths.laneBits false v w
  let u32s := laneBits / 32
  let maskBits := Widths.maskBits (laneBits / 8)
  let lanes := Widths.turnstileLanes false v
  let a := Widths.atomicBits w
  let mut out : Array String := #[]
  out := out.push (line "pointer" 0 p)
  out := out.push (line "vector" 0 v)
  out := out.push (line "word_set" 0 wordSet)
  out := out.push (line "word" 0 w)
  out := out.push (line "index" 0 (Widths.indexBits w))
  out := out.push (line "target" 0 (targetNumber (Widths.target false v)))
  out := out.push (line "lane_bits" 0 laneBits)
  out := out.push (line "lane_u32s" 0 u32s)
  out := out.push (line "mask_bits" 0 maskBits)
  out := out.push (line "turnstile_lanes" 0 lanes)
  out := out.push (line "unit_shift" 0 (Widths.unitShift false v))
  out := out.push (line "exponent_max" 0 (Manifold.Backoff.kMost w))
  out := out.push (line "wait_infinite" 0 (2 ^ w - 1))
  out := out.push (line "atomic_bits" 0 a)
  out := out.push (line "generation_bits" 0 (Widths.generationBits w))
  out := out.push (line "busy" 0 (Manifold.LaneWord.busy a).toNat)
  out := out.push (line "closed" 0 (Manifold.LaneWord.closed a).toNat)
  out := out.push (line "sleeper" 0 (Manifold.LaneWord.sleeper a).toNat)
  out := out.push (line "unit" 0 (Manifold.LaneWord.unit a).toNat)
  for n in [1, 2, 3, 8, 16, 24] do
    out := out.push (line "narg" n ((Widths.narg n).getD 0))
  let ticketBits := (Flags.rows.find? (fun r => r.1 = w)).map (·.2)
  let mut state : UInt64 := 0x0123456789abcdef
  for index in [0:2000] do
    -- The lane: the byte mask of two lanes, then the first byte of a mask
    let mut ones : Array (BitVec 32) := #[]
    let mut others : Array (BitVec 32) := #[]
    for _ in [0:u32s] do
      let (s1, one) := nextValue state
      let (s2, flip) := nextValue s1
      state := s2
      ones := ones.push (BitVec.ofNat 32 one)
      others := others.push (BitVec.ofNat 32 one ^^^ (BitVec.ofNat 32 flip &&& 0x0101ff00))
    let nibble (i : Nat) : BitVec 64 := (Lane.equalNibble (ones.getD i 0) (others.getD i 0)).setWidth 64
    out := out.push (line "bytes_equal" index (Lane.assemble nibble u32s).toNat)
    let (s3, maskValue) := nextValue state
    state := s3
    let mask := (maskValue % 2 ^ maskBits) ||| (2 ^ (index % 32))
    out := out.push (line "mask_first" index (Lane.lowestFallback (BitVec.ofNat 64 mask)).toNat)
    -- The compare-and-swap and the raise of each width
    let (s4, start32) := nextValue state
    state := s4
    let mut expected32 := start32
    if index % 2 = 0 then
      let (s5, other32) := nextValue state
      state := s5
      expected32 := other32
    let (s6, value32) := nextValue state
    let (s7, start64) := nextValue s6
    state := s7
    let mut expected64 := start64
    if index % 2 = 0 then
      let (s8, other64) := nextValue state
      state := s8
      expected64 := other64
    let (s9, value64) := nextValue state
    state := s9
    let cas32 := Atomic.cas (BitVec.ofNat 32 start32) (BitVec.ofNat 32 expected32) (BitVec.ofNat 32 value32)
    out := out.push (line "cas32_word" index cas32.1.toNat)
    out := out.push (line "cas32_found" index cas32.2.1.toNat)
    out := out.push (line "cas32_swapped" index (if cas32.2.2 then 1 else 0))
    let cas64 := Atomic.cas (BitVec.ofNat 64 start64) (BitVec.ofNat 64 expected64) (BitVec.ofNat 64 value64)
    out := out.push (line "cas64_word" index cas64.1.toNat)
    out := out.push (line "cas64_found" index cas64.2.1.toNat)
    out := out.push (line "cas64_swapped" index (if cas64.2.2 then 1 else 0))
    let start32v := BitVec.ofNat 32 start32
    out := out.push (line "raise32" index (Atomic.raiseRound start32v start32v (BitVec.ofNat 32 value32)).1.toNat)
    let start64v := BitVec.ofNat 64 start64
    out := out.push (line "raise64" index (Atomic.raiseRound start64v start64v (BitVec.ofNat 64 value64)).1.toNat)
    -- The stored form of a 64-bit count: a get after two sets
    let (s10, first) := nextValue state
    state := s10
    let mut second := 0
    if index % 2 = 1 then
      let (s11, low) := nextValue state
      state := s11
      second := (first / 2 ^ 32) * 2 ^ 32 + low / 2 ^ 32
    else
      let (s11, other) := nextValue state
      state := s11
      second := other
    let afterFirst := Widths.storedSet (0, 0) (BitVec.ofNat 64 first)
    let afterSecond := Widths.storedSet afterFirst (BitVec.ofNat 64 second)
    out := out.push (line "stored" index (Widths.storedGet afterSecond).toNat)
    -- The ring, on a word that has one
    match ticketBits with
    | none => pure ()
    | some t =>
      let (r1, epochValue) := nextValue state
      let (r2, ticketValue) := nextValue r1
      let (r3, flagsValue) := nextValue r2
      let (r4, currentValue) := nextValue r3
      let (r5, jobValue) := nextValue r4
      let (r6, laneValue) := nextValue r5
      state := r6
      let epoch := BitVec.ofNat w epochValue
      let ticket := BitVec.ofNat w ticketValue
      let flags := BitVec.ofNat w flagsValue
      let current := BitVec.ofNat w currentValue
      let job := BitVec.ofNat p jobValue
      let lane := BitVec.ofNat w (laneValue % lanes)
      let stamp := TicketRing.stamp w t epoch ticket
      out := out.push (line "stamp" index stamp.toNat)
      out := out.push (line "ticket_of" index (TicketRing.ticketOf w t stamp).toNat)
      out := out.push (line "epoch_of" index (TicketRing.epochOf t stamp).toNat)
      out := out.push (line "fields_of" index (Flags.fields t current).toNat)
      out := out.push (line "expected" index (Flags.expected w t current flags).toNat)
      out := out.push (line "guarded_pass" index (Flags.guarded w t current true).toNat)
      out := out.push (line "guarded_fail" index (Flags.guarded w t current false).toNat)
      let check := Flags.check job
      out := out.push (line "check" index check.toNat)
      let parity := BitVec.ofNat w check.toNat
      out := out.push (line "state_granted" index (Flags.stateGranted w t stamp).toNat)
      out := out.push (line "state_pushed" index (Flags.statePushed w t stamp parity).toNat)
      out := out.push (line "state_popped" index (Flags.statePopped w t stamp parity lane).toNat)
      out := out.push (line "state_replayed" index (Flags.stateReplayed w t stamp parity lane).toNat)
      let released := Flags.stateReleased w t stamp parity lane
      out := out.push (line "state_released" index released.toNat)
      out := out.push (line "pop_lane" index ((released &&& Flags.laneMask w t) >>> (t + 8)).toNat)
  -- One pass through the turnstile from a lane word of zero
  let entered := Manifold.LaneWord.entered (0 : BitVec a)
  out := out.push (line "lane_entered" 0 entered.toNat)
  out := out.push (line "lane_left" 0 (Manifold.LaneWord.left entered).toNat)
  return out

def main (args : List String) : IO Unit := do
  match args.map String.toNat! with
  | [p, v, wordSet] => for text in rowLines p v wordSet do IO.println text
  | _ => IO.eprintln "usage: MatchValues <pointer bits> <vector bits> <word bits that the build sets, or 0>"
