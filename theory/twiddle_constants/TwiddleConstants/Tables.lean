import TwiddleConstants.Proth
import TwiddleConstants.Root
import TwiddleConstants.Source

/-!
# TwiddleConstants, the tables of ML-KEM and ML-DSA

Each modulus is prime by a witness of Proth, each root has its order by two exponentiations, and each entry of the C is
the power of the root that its standard gives, with the factor of the Montgomery form.
-/

namespace TwiddleConstants

/-- The low `bits` bits of `i` from the last one to the first one: BitRev7 of FIPS 203 and BitRev8 of FIPS 204. -/
def bitRev : Nat → Nat → Nat
  | 0, _ => 0
  | bits + 1, i => (i % 2) * 2 ^ bits + bitRev bits (i / 2)

/-- The entry `i` of a table: the root to the power of the reversed place, with the factor `2^form`. -/
def entry (root q bits form i : Nat) : Nat := root ^ bitRev bits i * 2 ^ form % q

/-! ## ML-KEM, FIPS 203 -/

/-- The modulus in the C. -/
def kemQ : Nat := c_define% "src/crypto/pqc/ml_kem.c" "KEM_Q"

/-- The table in the C. -/
def kemRoots : List Nat := c_table% "src/crypto/pqc/ml_kem.c" "KEM_ROOTS"

set_option exponentiation.threshold 2000 in
/-- 3329 is `13 * 2^8 + 1`, and 3 is its witness. -/
theorem kem_prime : IsPrime kemQ := proth 3 13 7 (by decide) (by decide) (by decide)

/-- The root 17 has the order 256. -/
theorem kem_order : IsOrder 17 kemQ 256 := order_two_pow 17 kemQ 7 (by decide) (by decide) (by decide)

set_option maxRecDepth 100000 in
/-- Each entry of the C is its power of 17, with the factor `2^16`. -/
theorem kem_table : kemRoots = (List.range 128).map (entry 17 kemQ 7 16) := by decide

/-! ## ML-DSA, FIPS 204 -/

/-- The modulus in the C. -/
def dsaQ : Nat := c_define% "src/crypto/pqc/ml_dsa.c" "DSA_Q"

/-- The table in the C. -/
def dsaRoots : List Nat := c_table% "src/crypto/pqc/ml_dsa.c" "DSA_ROOTS"

set_option exponentiation.threshold 5000 in
/-- 8380417 is `1023 * 2^13 + 1`, and 5 is its witness. The first power goes down modulo the modulus before the second one,
so each number is short. -/
theorem dsa_witness : 5 ^ (1023 * 2 ^ 12) % (1023 * 2 ^ (12 + 1) + 1) = 1023 * 2 ^ (12 + 1) := by
  have first : 5 ^ 1023 % (1023 * 2 ^ (12 + 1) + 1) = 283817 := by decide
  rw [Nat.pow_mul, Nat.pow_mod, first]

/-- The modulus is prime. -/
theorem dsa_prime : IsPrime dsaQ := proth 5 1023 12 (by decide) (by decide) dsa_witness

set_option exponentiation.threshold 600 in
/-- The root 1753 has the order 512. -/
theorem dsa_order : IsOrder 1753 dsaQ 512 := order_two_pow 1753 dsaQ 8 (by decide) (by decide) (by decide)

set_option maxRecDepth 100000 in
/-- Each entry of the C from the place 1 on is its power of 1753, with the factor `2^32`. The transform never reads the
place 0, and the C has 0 there. -/
theorem dsa_table : dsaRoots = 0 :: (List.range 255).map (fun i => entry 1753 dsaQ 8 32 (i + 1)) := by decide

end TwiddleConstants
