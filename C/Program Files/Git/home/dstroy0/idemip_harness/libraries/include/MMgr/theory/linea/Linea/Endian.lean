import Std.Tactic.BVDecide

/-!
# Linea, the byte orders of endian.c

`endian.c` moves one to eight bytes between a value and memory. `endian_scattered` and `endian_gathered` move them in
the widest steps of the width. Eight bytes take one step. A narrower width takes a step of four, then two, then one,
as the bits of the width select. Each step is one load or store of `proxim`, in the order of the host.
`endian_piece` reverses the piece of a step at its own width where the order that the entry names is not the order
of the host. The pieces then join in the order that the entry names. `EMBED_BIG_ENDIAN` names the order of the host.
This file holds both orders of the host as the Boolean `big`, and both orders of an entry as the Boolean `hi`.

Memory is the byte at each address, as `Walk.lean` holds it. A byte here is a `BitVec 8`, and a value a `BitVec 64`,
the `uint64_t` of the C. A load or a store of `proxim` moves `k` bytes at one address in the order of the host. A
little endian host puts byte `j` of the value at place `j`, and a big endian host at place `k - 1 - j`.

The theorems hold for each width from 1 to 8 and on each host.

- `store_piece` and `load_piece`. A store or a load of `endian_store` or `endian_load` moves its piece in the order
  that the entry names, on each host.
- `wr_le_wire` and `wr_be_wire`. `parva_extremitas.wr` puts the low byte at the first address, and
  `magna_extremitas.wr` the high byte. So the bytes in memory are the same on each host.
- `rd_le_wire` and `rd_be_wire`. `parva_extremitas.rd` takes the first address as the low byte, and
  `magna_extremitas.rd` as the high byte.
- `le_round_trip` and `be_round_trip`. A read on one host of the bytes that a write on any host put gives the low
  `w` bytes of the value back. So the two tables carry a value between hosts of the two orders.
- `rev_byte` and `rev_rev`. `endian_rev` puts byte `j` of the value at place `w - 1 - j`, and two reversals give the
  low `w` bytes of the value back.
- `scattered_eight` and `gathered_eight`. A width with the 8 bit set moves eight bytes in one step.
  `scattered_none` and `gathered_none`: a width of 0 writes nothing and reads 0.
-/

namespace Linea.Endian

/-- Memory: the byte at each address. -/
abbrev Mem := Nat → BitVec 8

/-- Byte `j` of a value, from the low end: bits `8 * j` to `8 * j + 7`. -/
def byte (v : BitVec 64) (j : Nat) : BitVec 8 := (v >>> (8 * j)).setWidth 8

/-! ## The primitives of `proxim` -/

/-- A store of `proxim`, or the store of one byte. It puts the low `k` bytes of `v` at `a` and up, in the order of
the host. -/
def store (big : Bool) (a k : Nat) (v : BitVec 64) (m : Mem) : Mem :=
  fun x => if a ≤ x ∧ x < a + k then byte v (if big then k - 1 - (x - a) else x - a) else m x

/-- A load of `proxim`, or the load of one byte: the `k` bytes at `a`, in the order of the host. -/
def load (big : Bool) (a k : Nat) (m : Mem) : BitVec 64 :=
  (List.range k).foldl (fun acc i => acc ||| ((m (a + i)).setWidth 64 <<< (8 * (if big then k - 1 - i else i)))) 0

/-! ## The backends of `endian.c` -/

/-- The swap of the bytes of a value, as `endian_rev` writes it. It swaps the bytes of each pair, then the halves of
each 32 bits, then the two halves of the value. -/
def swap (v : BitVec 64) : BitVec 64 :=
  let r1 := ((v &&& 0x00FF00FF00FF00FF#64) <<< 8) ||| ((v >>> 8) &&& 0x00FF00FF00FF00FF#64)
  let r2 := ((r1 &&& 0x0000FFFF0000FFFF#64) <<< 16) ||| ((r1 >>> 16) &&& 0x0000FFFF0000FFFF#64)
  (r2 <<< 32) ||| (r2 >>> 32)

/-- `endian_rev` at two bytes. The low 16 bits of the value go into a 32-bit word, the `uint32_t` of the C, and its
two bytes swap places. -/
def rev2 (v : BitVec 64) : BitVec 64 :=
  let half := (v &&& 0xFFFF#64).setWidth 32
  (((half &&& 0x00FF#32) <<< 8) ||| (half >>> 8)).setWidth 64

/-- `endian_rev` at four bytes. The low 32 bits of the value go into a 32-bit word. It swaps the bytes of each pair,
then the two halves of the word. -/
def rev4 (v : BitVec 64) : BitVec 64 :=
  let word := (v &&& 0xFFFFFFFF#64).setWidth 32
  let r1 := ((word &&& 0x00FF00FF#32) <<< 8) ||| ((word >>> 8) &&& 0x00FF00FF#32)
  ((r1 <<< 16) ||| (r1 >>> 16)).setWidth 64

/-- `endian_rev`: a width of two or four in a 32-bit word, and each other width the swap, then a shift down of
`8 * (8 - w)` bits. -/
def rev (v : BitVec 64) (w : Nat) : BitVec 64 :=
  if w = 2 then rev2 v else if w = 4 then rev4 v else swap v >>> (8 * (8 - w))

/-- `endian_piece`. The piece as it is where the order `hi` is the order of the host, or reversed at its width `k`. -/
def piece (big hi : Bool) (k : Nat) (v : BitVec 64) : BitVec 64 := if hi = big then v else rev v k

/-- `endian_store`: one store of `k` bytes, 1, 2, 4 or 8, in the order `hi`. A byte is stored as it is. The store of
two or four bytes masks the value to its width, then puts the piece in the order `hi`. Each other width stores
eight. -/
def storeOne (big hi : Bool) (a k : Nat) (v : BitVec 64) (m : Mem) : Mem :=
  match k with
  | 1 => store big a 1 v m
  | 2 => store big a 2 (piece big hi 2 (v &&& 0xFFFF#64)) m
  | 4 => store big a 4 (piece big hi 4 (v &&& 0xFFFFFFFF#64)) m
  | _ => store big a 8 (piece big hi 8 v) m

/-- `endian_load`: one load of `k` bytes, 1, 2, 4 or 8, in the order `hi`. A byte is loaded as it is. Each other
width loads eight. -/
def loadOne (big hi : Bool) (a k : Nat) (m : Mem) : BitVec 64 :=
  match k with
  | 1 => load big a 1 m
  | 2 => piece big hi 2 (load big a 2 m)
  | 4 => piece big hi 4 (load big a 4 m)
  | _ => piece big hi 8 (load big a 8 m)

/-- `endian_scattered`. The 8 bit of the width takes one store of eight bytes. Otherwise the 4, the 2 and the 1 bits
each take one store, in that order, each at the address after the one before. The order `hi` stores the top of the
bits still to store each time. The other order stores the low bits and shifts the rest down. The byte of the 1 bit
is stored as it is. -/
def scattered (big hi : Bool) (dst : Nat) (v : BitVec 64) (w : Nat) (m : Mem) : Mem :=
  if w &&& 8 ≠ 0 then storeOne big hi dst 8 v m
  else
    let four := w &&& 4 ≠ 0
    let two := w &&& 2 ≠ 0
    let one := w &&& 1 ≠ 0
    let at4 := dst + (if four then 4 else 0)
    let at2 := at4 + (if two then 2 else 0)
    let left4 := 8 * w - (if four then 32 else 0)
    let left2 := left4 - (if two then 16 else 0)
    let rest4 := if four then v >>> 32 else v
    let rest2 := if two then rest4 >>> 16 else rest4
    let m4 := if four then storeOne big hi dst 4 (if hi then v >>> left4 else v) m else m
    let m2 := if two then storeOne big hi at4 2 (if hi then v >>> left2 else rest4) m4 else m4
    if one then store big at2 1 (if hi then v else rest2) m2 else m2

/-- `endian_gathered`. The loads follow the bits of the width as the stores of `scattered` do. The order `hi` shifts
what it gathered up and puts each piece below it. The other order puts each piece above what it gathered. The byte
of the 1 bit is loaded as it is. -/
def gathered (big hi : Bool) (src w : Nat) (m : Mem) : BitVec 64 :=
  if w &&& 8 ≠ 0 then loadOne big hi src 8 m
  else
    let four := w &&& 4 ≠ 0
    let two := w &&& 2 ≠ 0
    let one := w &&& 1 ≠ 0
    let at4 := src + (if four then 4 else 0)
    let at2 := at4 + (if two then 2 else 0)
    let shift4 := if four then 32 else 0
    let shift2 := shift4 + (if two then 16 else 0)
    let g4 : BitVec 64 := if four then loadOne big hi src 4 m else 0
    let p2 := loadOne big hi at4 2 m
    let g2 := if two then (if hi then (g4 <<< 16) ||| p2 else g4 ||| (p2 <<< shift4)) else g4
    let p1 := load big at2 1 m
    if one then (if hi then (g2 <<< 8) ||| p1 else g2 ||| (p1 <<< shift2)) else g2

/-- `endian_wr_le`, the `wr` of `parva_extremitas`. -/
def wrLe (big : Bool) (dst : Nat) (v : BitVec 64) (w : Nat) (m : Mem) : Mem := scattered big false dst v w m

/-- `endian_wr_be`, the `wr` of `magna_extremitas`. -/
def wrBe (big : Bool) (dst : Nat) (v : BitVec 64) (w : Nat) (m : Mem) : Mem := scattered big true dst v w m

/-- `endian_rd_le`, the `rd` of `parva_extremitas`. -/
def rdLe (big : Bool) (src w : Nat) (m : Mem) : BitVec 64 := gathered big false src w m

/-- `endian_rd_be`, the `rd` of `magna_extremitas`. -/
def rdBe (big : Bool) (src w : Nat) (m : Mem) : BitVec 64 := gathered big true src w m

/-! ## The wire orders -/

/-- The `w` bytes of `v` at `a`, the low byte first. Every other address as `m` holds it. -/
def wireLe (a w : Nat) (v : BitVec 64) (m : Mem) : Mem :=
  fun x => if a ≤ x ∧ x < a + w then byte v (x - a) else m x

/-- The `w` bytes of `v` at `a`, the high byte first. Every other address as `m` holds it. -/
def wireBe (a w : Nat) (v : BitVec 64) (m : Mem) : Mem :=
  fun x => if a ≤ x ∧ x < a + w then byte v (w - 1 - (x - a)) else m x

/-- The `w` bytes of `v` at `a`, in the order `hi`. -/
def wire (hi : Bool) (a w : Nat) (v : BitVec 64) (m : Mem) : Mem := if hi then wireBe a w v m else wireLe a w v m

/-- The value of the `w` bytes at `a`, the first address the low byte. -/
def readLe (a w : Nat) (m : Mem) : BitVec 64 :=
  (List.range w).foldl (fun acc i => acc ||| ((m (a + i)).setWidth 64 <<< (8 * i))) 0

/-- The value of the `w` bytes at `a`, the first address the high byte. -/
def readBe (a w : Nat) (m : Mem) : BitVec 64 :=
  (List.range w).foldl (fun acc i => acc ||| ((m (a + i)).setWidth 64 <<< (8 * (w - 1 - i)))) 0

/-- The value of the `w` bytes at `a`, in the order `hi`. -/
def read (hi : Bool) (a w : Nat) (m : Mem) : BitVec 64 := if hi then readBe a w m else readLe a w m

/-- The low `w` bytes of `v`. -/
def low (v : BitVec 64) (w : Nat) : BitVec 64 := v &&& (0xFFFFFFFFFFFFFFFF#64 >>> (8 * (8 - w)))

/-! ## The proofs -/

/-- A width from 1 to 8 is one of the eight counts. -/
theorem widths {w : Nat} (hw : 1 ≤ w ∧ w ≤ 8) :
    w = 1 ∨ w = 2 ∨ w = 3 ∨ w = 4 ∨ w = 5 ∨ w = 6 ∨ w = 7 ∨ w = 8 := by
  omega

/-- Two memories are one where they agree below `a` and at each `a + i`. -/
theorem mem_ext (a : Nat) {f g : Mem} (below : ∀ x, x < a → f x = g x) (above : ∀ i, f (a + i) = g (a + i)) :
    f = g := by
  funext x
  by_cases hx : x < a
  · exact below x hx
  · obtain ⟨i, rfl⟩ : ∃ i, x = a + i := ⟨x - a, by omega⟩
    exact above i

/-- `endian_rev` at a width `w` puts byte `j` of the value at place `w - 1 - j`, and zero above the width. -/
theorem rev_byte (w : Nat) (hw : 1 ≤ w ∧ w ≤ 8) (v : BitVec 64) (j : Nat) (hj : j < 8) :
    byte (rev v w) j = if j < w then byte v (w - 1 - j) else 0 := by
  rcases widths hw with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    rcases j with _ | _ | _ | _ | _ | _ | _ | _ | j <;> first | omega | (simp [byte, rev, rev2, rev4, swap]; bv_decide)

/-- Two reversals at one width give back the low `w` bytes. -/
theorem rev_rev (w : Nat) (hw : 1 ≤ w ∧ w ≤ 8) (v : BitVec 64) : rev (rev v w) w = low v w := by
  rcases widths hw with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> simp [rev, rev2, rev4, swap, low] <;> bv_decide

/-- A store of `endian_store` puts its piece in the order `hi`, on each host. -/
theorem store_piece (big hi : Bool) (a k : Nat) (hk : k = 1 ∨ k = 2 ∨ k = 4 ∨ k = 8) (v : BitVec 64) (m : Mem) :
    storeOne big hi a k v m = wire hi a k v m := by
  apply mem_ext a
  · intro x hx
    rcases hk with rfl | rfl | rfl | rfl <;> cases big <;> cases hi <;>
      simp [storeOne, store, wire, wireLe, wireBe] <;> (repeat' split) <;> first | rfl | omega
  · intro i
    rcases hk with rfl | rfl | rfl | rfl <;> cases big <;> cases hi <;>
      rcases i with _ | _ | _ | _ | _ | _ | _ | _ | i <;>
      simp [storeOne, store, wire, wireLe, wireBe, piece] <;> (repeat' split) <;>
      first | rfl | omega | (simp only [byte, rev, rev2, rev4, swap]; bv_decide)

/-- A load of `endian_load` reads its piece in the order `hi`, on each host. -/
theorem load_piece (big hi : Bool) (a k : Nat) (hk : k = 1 ∨ k = 2 ∨ k = 4 ∨ k = 8) (m : Mem) :
    loadOne big hi a k m = read hi a k m := by
  rcases hk with rfl | rfl | rfl | rfl <;> cases big <;> cases hi <;>
    simp [loadOne, load, read, readLe, readBe, piece, rev, rev2, rev4, swap, List.range, List.range.loop] <;>
    bv_decide

theorem wr_le_wire (big : Bool) (a w : Nat) (hw : 1 ≤ w ∧ w ≤ 8) (v : BitVec 64) (m : Mem) :
    wrLe big a v w m = wireLe a w v m := by
  apply mem_ext a
  · intro x hx
    rcases widths hw with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> cases big <;>
      simp [wrLe, scattered, storeOne, store, wireLe] <;> (repeat' split) <;> first | rfl | omega
  · intro i
    rcases widths hw with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> cases big <;>
      rcases i with _ | _ | _ | _ | _ | _ | _ | _ | i <;>
      simp [wrLe, scattered, storeOne, store, wireLe, piece] <;> (repeat' split) <;>
      first | rfl | omega | (simp only [byte, rev, rev2, rev4, swap]; bv_decide)

theorem wr_be_wire (big : Bool) (a w : Nat) (hw : 1 ≤ w ∧ w ≤ 8) (v : BitVec 64) (m : Mem) :
    wrBe big a v w m = wireBe a w v m := by
  apply mem_ext a
  · intro x hx
    rcases widths hw with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> cases big <;>
      simp [wrBe, scattered, storeOne, store, wireBe] <;> (repeat' split) <;> first | rfl | omega
  · intro i
    rcases widths hw with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> cases big <;>
      rcases i with _ | _ | _ | _ | _ | _ | _ | _ | i <;>
      simp [wrBe, scattered, storeOne, store, wireBe, piece] <;> (repeat' split) <;>
      first | rfl | omega | (simp only [byte, rev, rev2, rev4, swap]; bv_decide)

theorem rd_le_wire (big : Bool) (a w : Nat) (hw : 1 ≤ w ∧ w ≤ 8) (m : Mem) : rdLe big a w m = readLe a w m := by
  rcases widths hw with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> cases big <;>
    simp [rdLe, gathered, loadOne, load, readLe, piece, rev, rev2, rev4, swap, List.range, List.range.loop, Nat.add_assoc] <;>
    bv_decide

theorem rd_be_wire (big : Bool) (a w : Nat) (hw : 1 ≤ w ∧ w ≤ 8) (m : Mem) : rdBe big a w m = readBe a w m := by
  rcases widths hw with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> cases big <;>
    simp [rdBe, gathered, loadOne, load, readBe, piece, rev, rev2, rev4, swap, List.range, List.range.loop, Nat.add_assoc] <;>
    bv_decide

/-- The read of the low byte first gives back the low `w` bytes of a value that the bytes of `wireLe` hold. -/
theorem wire_le_read (a w : Nat) (hw : 1 ≤ w ∧ w ≤ 8) (v : BitVec 64) (m : Mem) :
    readLe a w (wireLe a w v m) = low v w := by
  rcases widths hw with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    simp [readLe, wireLe, low, byte, List.range, List.range.loop] <;> bv_decide

/-- The read of the high byte first gives back the low `w` bytes of a value that the bytes of `wireBe` hold. -/
theorem wire_be_read (a w : Nat) (hw : 1 ≤ w ∧ w ≤ 8) (v : BitVec 64) (m : Mem) :
    readBe a w (wireBe a w v m) = low v w := by
  rcases widths hw with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    simp [readBe, wireBe, low, byte, List.range, List.range.loop] <;> bv_decide

/-- A write of `parva_extremitas` on one host and a read of it on any host give back the low `w` bytes. -/
theorem le_round_trip (put_big get_big : Bool) (a w : Nat) (hw : 1 ≤ w ∧ w ≤ 8) (v : BitVec 64) (m : Mem) :
    rdLe get_big a w (wrLe put_big a v w m) = low v w := by
  rw [wr_le_wire put_big a w hw, rd_le_wire get_big a w hw, wire_le_read a w hw]

/-- A write of `magna_extremitas` on one host and a read of it on any host give back the low `w` bytes. -/
theorem be_round_trip (put_big get_big : Bool) (a w : Nat) (hw : 1 ≤ w ∧ w ≤ 8) (v : BitVec 64) (m : Mem) :
    rdBe get_big a w (wrBe put_big a v w m) = low v w := by
  rw [wr_be_wire put_big a w hw, rd_be_wire get_big a w hw, wire_be_read a w hw]

/-- A width with the 8 bit set writes eight bytes in one store. -/
theorem scattered_eight (big hi : Bool) (a w : Nat) (h : w &&& 8 ≠ 0) (v : BitVec 64) (m : Mem) :
    scattered big hi a v w m = storeOne big hi a 8 v m := by
  simp [scattered, h]

/-- A width with the 8 bit set reads eight bytes in one load. -/
theorem gathered_eight (big hi : Bool) (a w : Nat) (h : w &&& 8 ≠ 0) (m : Mem) :
    gathered big hi a w m = loadOne big hi a 8 m := by
  simp [gathered, h]

/-- A width of 0 writes nothing. -/
theorem scattered_none (big hi : Bool) (a : Nat) (v : BitVec 64) (m : Mem) : scattered big hi a v 0 m = m := by
  simp [scattered]

/-- A width of 0 reads 0. -/
theorem gathered_none (big hi : Bool) (a : Nat) (m : Mem) : gathered big hi a 0 m = 0 := by
  simp [gathered]

end Linea.Endian
