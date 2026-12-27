import TwiddleConstants.Order

/-!
# TwiddleConstants, the root of a table

A root `w` has the order `2^n` where `w^(2^n)` is 1 and `w^(2^(n - 1))` is not. Two exponentiations decide it, and no
number is factored.

The law of the table holds for a root of a shorter order too. Thus no relation between the entries of a table shows that
its root is the right one, and the order must come first.
-/

namespace TwiddleConstants

/-- **Two exponentiations.** The order of `w` is `2^(m + 1)`. -/
theorem order_two_pow (w q m : Nat) (hq : 1 < q) (h1 : w ^ 2 ^ (m + 1) % q = 1) (h2 : w ^ 2 ^ m % q ≠ 1) :
    IsOrder w q (2 ^ (m + 1)) := by
  obtain ⟨d, ho⟩ := order_exists w q (2 ^ (m + 1)) (Nat.two_pow_pos _) h1
  have hdvd := order_dvd w q d _ hq ho h1
  have hnot : ¬ d ∣ 1 * 2 ^ m := by
    rw [Nat.one_mul]
    rintro ⟨c, hc⟩
    apply h2
    rw [hc, Nat.pow_mul]
    exact pow_one_mod _ q c hq ho.2.1
  have hback := two_pow_dvd d 1 m (by rw [Nat.one_mul]; exact hdvd) hnot
  rw [← Nat.dvd_antisymm hdvd hback]
  exact ho

/-- The powers of a root below its order are all different. So a table of them has each root of unity one time. -/
theorem entries_differ (w q n i j : Nat) (h : IsOrder w q n) (hij : i < j) (hj : j < n) : w ^ i % q ≠ w ^ j % q :=
  pow_differs w q n i j h hij hj

/-- The law of the table: the product of two entries is the entry of the sum of their places. It asks for `w^n = 1` and
not for the order. -/
theorem table_law (w q n i j : Nat) (hq : 1 < q) (h : w ^ n % q = 1) :
    (w ^ i % q) * (w ^ j % q) % q = w ^ ((i + j) % n) % q := by
  rw [← Nat.mul_mod, ← Nat.pow_add]
  have hs : w ^ (i + j) = (w ^ n) ^ ((i + j) / n) * w ^ ((i + j) % n) := by
    rw [← Nat.pow_mul, ← Nat.pow_add, Nat.div_add_mod]
  rw [hs]
  exact mul_one_mod _ _ q (pow_one_mod _ q _ hq h)

/-- **The wrong table obeys the same law.** The square of a root has half of the order, and its table obeys the law at the
full length. -/
theorem half_order_obeys (w q m i j : Nat) (hq : 1 < q) (h : IsOrder w q (2 ^ (m + 1))) :
    ((w ^ 2) ^ i % q) * ((w ^ 2) ^ j % q) % q = (w ^ 2) ^ ((i + j) % 2 ^ (m + 1)) % q ∧ (w ^ 2) ^ 2 ^ m % q = 1 := by
  have hhalf : (w ^ 2) ^ 2 ^ m % q = 1 := by
    rw [← Nat.pow_mul, Nat.mul_comm, ← Nat.pow_succ]
    exact h.2.1
  refine ⟨table_law (w ^ 2) q (2 ^ (m + 1)) i j hq ?_, hhalf⟩
  rw [show 2 ^ (m + 1) = 2 ^ m * 2 from Nat.pow_succ .., Nat.pow_mul]
  exact pow_one_mod _ q 2 hq hhalf

end TwiddleConstants
