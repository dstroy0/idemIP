import TwiddleConstants.Tables

/-!
# TwiddleConstants, the check at the time of use

`kem_hold` and `dsa_hold` of the C test one equation for each twiddle that a butterfly took. A place with more than one bit
has the product of two other places. A place with one bit has the square of the place above it, the place with the highest bit
has the root of the standard, and the square of the first place is -1.

Only one table obeys all of them. So a fault that replaces any number of twiddles, by zero or by any other number, breaks
an equation. A fault that leaves each equation true has changed no twiddle.
-/

namespace TwiddleConstants

/-- The lowest bit of a place. -/
def lowBit : Nat → Nat → Nat
  | 0, _ => 1
  | fuel + 1, i => if i % 2 = 1 then 1 else 2 * lowBit fuel (i / 2)

/-- The equation at a place, as the C has it. `mul` is the product of the transform, `top` is the highest bit, `first` is the
root of the standard and `minus` is -1. -/
def holds (mul : Nat → Nat → Nat) (bits top first minus : Nat) (t : Nat → Nat) (i : Nat) : Prop :=
  if lowBit bits i ≠ i then t i = mul (t (i - lowBit bits i)) (t (lowBit bits i))
  else t i = (if i = top then first else mul (t (2 * i)) (t (2 * i))) ∧ (i = 1 → mul (t i) (t i) = minus)

/-- **One table.** Two tables that obey each equation below `2^(m + 1)` are the same there. -/
theorem table_unique (mul : Nat → Nat → Nat) (m first minus : Nat) (t u : Nat → Nat)
    (ht : ∀ i, 0 < i → i < 2 ^ (m + 1) → holds mul (m + 1) (2 ^ m) first minus t i)
    (hu : ∀ i, 0 < i → i < 2 ^ (m + 1) → holds mul (m + 1) (2 ^ m) first minus u i)
    (hlow : ∀ i, 0 < i → i < 2 ^ (m + 1) → 0 < lowBit (m + 1) i ∧ lowBit (m + 1) i ≤ i)
    (hbit : ∀ b, b ≤ m → lowBit (m + 1) (2 ^ b) = 2 ^ b)
    (hone : ∀ i, 0 < i → i < 2 ^ (m + 1) → lowBit (m + 1) i = i → ∃ b, b ≤ m ∧ i = 2 ^ b) :
    ∀ i, 0 < i → i < 2 ^ (m + 1) → t i = u i := by
  have hlt : ∀ b, b ≤ m → 2 ^ b < 2 ^ (m + 1) := fun b hb => Nat.pow_lt_pow_right (by decide) (by omega)
  -- The places with one bit, from the highest one down.
  have hdown : ∀ d, d ≤ m → t (2 ^ (m - d)) = u (2 ^ (m - d)) := by
    intro d
    induction d with
    | zero =>
      intro _
      have h1 := ht (2 ^ m) (Nat.two_pow_pos m) (hlt m (Nat.le_refl m))
      have h2 := hu (2 ^ m) (Nat.two_pow_pos m) (hlt m (Nat.le_refl m))
      simp only [holds, hbit m (Nat.le_refl m), ne_eq, not_true_eq_false, ite_false, ite_true] at h1 h2
      rw [Nat.sub_zero, h1.1, h2.1]
    | succ d ih =>
      intro hd
      have hs : m - d = (m - (d + 1)) + 1 := by omega
      have h1 := ht (2 ^ (m - (d + 1))) (Nat.two_pow_pos _) (hlt _ (by omega))
      have h2 := hu (2 ^ (m - (d + 1))) (Nat.two_pow_pos _) (hlt _ (by omega))
      have hne : 2 ^ (m - (d + 1)) ≠ 2 ^ m := by
        have := Nat.pow_lt_pow_right (a := 2) (by decide) (show m - (d + 1) < m by omega)
        omega
      have hup : 2 * 2 ^ (m - (d + 1)) = 2 ^ (m - d) := by
        rw [hs, Nat.pow_succ, Nat.mul_comm]
      simp only [holds, hbit (m - (d + 1)) (by omega), ne_eq, not_true_eq_false, ite_false, hne, hup] at h1 h2
      rw [h1.1, h2.1, ih (by omega)]
  intro i
  induction i using Nat.strongRecOn with
  | _ i ih =>
    intro hi hn
    by_cases hb : lowBit (m + 1) i = i
    · obtain ⟨b, hbm, he⟩ := hone i hi hn hb
      have h := hdown (m - b) (by omega)
      rw [show m - (m - b) = b by omega] at h
      rw [he]
      exact h
    · have h1 := ht i hi hn
      have h2 := hu i hi hn
      have hl := hlow i hi hn
      simp only [holds, ne_eq, hb, not_false_eq_true, ite_true] at h1 h2
      rw [h1, h2, ih (i - lowBit (m + 1) i) (by omega) (by omega) (by omega), ih (lowBit (m + 1) i) (by omega) hl.1 (by omega)]

/-- The product of the transform of ML-KEM: 169 is the inverse of `2^16` modulo 3329. -/
def kemMul (x y : Nat) : Nat := x * y * 169 % kemQ

/-- The product of the transform of ML-DSA. -/
def dsaMul (x y : Nat) : Nat := x * y * 8265825 % dsaQ

/-- The inverses are right. -/
theorem inverses : 2 ^ 16 * 169 % kemQ = 1 ∧ 2 ^ 32 * 8265825 % dsaQ = 1 := by decide

/-- The first root and -1 that the C has. -/
def kemFirst : Nat := c_define% "src/crypto/pqc/ml_kem.c" "KEM_FIRST"
def kemOne : Nat := c_define% "src/crypto/pqc/ml_kem.c" "KEM_ONE"
def dsaFirst : Nat := c_define% "src/crypto/pqc/ml_dsa.c" "DSA_FIRST"
def dsaOne : Nat := c_define% "src/crypto/pqc/ml_dsa.c" "DSA_ONE"

/-- The equation at a place can be decided. -/
instance (mul : Nat → Nat → Nat) (bits top first minus : Nat) (t : Nat → Nat) (i : Nat) :
    Decidable (holds mul bits top first minus t i) := by
  unfold holds
  exact inferInstance

/-- A place with one bit is a power of two, for the sizes of the two tables. -/
def places (bits n : Nat) : Bool :=
  (List.range n).all fun i => i == 0 || (decide (0 < lowBit bits i ∧ lowBit bits i ≤ i) &&
    (lowBit bits i != i || (List.range bits).any fun b => i == 2 ^ b))

theorem places_spec (m : Nat) (h : places (m + 1) (2 ^ (m + 1)) = true) (i : Nat) (hi : 0 < i) (hn : i < 2 ^ (m + 1)) :
    (0 < lowBit (m + 1) i ∧ lowBit (m + 1) i ≤ i) ∧ (lowBit (m + 1) i = i → ∃ b, b ≤ m ∧ i = 2 ^ b) := by
  have h1 := List.all_eq_true.mp h i (List.mem_range.mpr hn)
  have h0 : (i == 0) = false := by simp; omega
  simp only [h0, Bool.false_or, Bool.and_eq_true, decide_eq_true_eq] at h1
  refine ⟨h1.1, fun he => ?_⟩
  have h2 := h1.2
  simp only [he, bne_self_eq_false, Bool.false_or, List.any_eq_true, beq_iff_eq] at h2
  obtain ⟨b, hb, hib⟩ := h2
  exact ⟨b, by have := List.mem_range.mp hb; omega, hib⟩

set_option maxRecDepth 100000 in
/-- The table of the standard obeys each equation, so the check passes with no fault. -/
theorem kem_obeys : ∀ i, i < 128 → 0 < i → holds kemMul 7 64 kemFirst (kemQ - kemOne) (entry 17 kemQ 7 16) i := by decide

set_option maxRecDepth 100000 in
/-- **The check of ML-KEM.** A table that passes at each place is the table of FIPS 203. -/
theorem kem_check (t : Nat → Nat) (h : ∀ i, 0 < i → i < 128 → holds kemMul 7 64 kemFirst (kemQ - kemOne) t i) :
    ∀ i, 0 < i → i < 128 → t i = entry 17 kemQ 7 16 i :=
  table_unique kemMul 6 kemFirst (kemQ - kemOne) t (entry 17 kemQ 7 16) h
    (fun i hi hn => kem_obeys i hn hi) (fun i hi hn => (places_spec 6 (by decide) i hi hn).1) (by decide)
    (fun i hi hn => (places_spec 6 (by decide) i hi hn).2)

set_option maxRecDepth 100000 in
/-- The table of the standard obeys each equation, so the check passes with no fault. -/
theorem dsa_obeys : ∀ i, i < 256 → 0 < i → holds dsaMul 8 128 dsaFirst (dsaQ - dsaOne) (entry 1753 dsaQ 8 32) i := by decide

set_option maxRecDepth 100000 in
/-- **The check of ML-DSA.** A table that passes at each place is the table of FIPS 204. -/
theorem dsa_check (t : Nat → Nat) (h : ∀ i, 0 < i → i < 256 → holds dsaMul 8 128 dsaFirst (dsaQ - dsaOne) t i) :
    ∀ i, 0 < i → i < 256 → t i = entry 1753 dsaQ 8 32 i :=
  table_unique dsaMul 7 dsaFirst (dsaQ - dsaOne) t (entry 1753 dsaQ 8 32) h
    (fun i hi hn => dsa_obeys i hn hi) (fun i hi hn => (places_spec 7 (by decide) i hi hn).1) (by decide)
    (fun i hi hn => (places_spec 7 (by decide) i hi hn).2)

end TwiddleConstants
