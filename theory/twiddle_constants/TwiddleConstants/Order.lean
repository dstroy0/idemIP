/-!
# TwiddleConstants, the order of a number modulo q

The order of `a` modulo `q` is the least exponent above 0 that gives 1. Two facts carry the proof of a twiddle table.
An exponent that gives 1 is a multiple of the order. The order is less than `q`, because the powers below it are all
different and none of them is 0.
-/

namespace TwiddleConstants

/-- `d` is the order of `a` modulo `q`: the least exponent above 0 that gives 1. -/
def IsOrder (a q d : Nat) : Prop :=
  0 < d ∧ a ^ d % q = 1 ∧ ∀ m, 0 < m → m < d → a ^ m % q ≠ 1

/-- A property that some number has, has a least one. -/
theorem exists_least (P : Nat → Prop) (n : Nat) (h : P n) : ∃ d, P d ∧ ∀ m, m < d → ¬ P m := by
  induction n using Nat.strongRecOn with
  | _ n ih =>
    by_cases hs : ∃ m, m < n ∧ P m
    · obtain ⟨m, hm, hp⟩ := hs
      exact ih m hm hp
    · exact ⟨n, h, fun m hm hp => hs ⟨m, hm, hp⟩⟩

/-- Each number with a power of 1 has an order. -/
theorem order_exists (a q n : Nat) (hn : 0 < n) (h : a ^ n % q = 1) : ∃ d, IsOrder a q d := by
  obtain ⟨d, ⟨hd, h1⟩, hl⟩ := exists_least (fun m => 0 < m ∧ a ^ m % q = 1) n ⟨hn, h⟩
  exact ⟨d, hd, h1, fun m hm hlt he => hl m hlt ⟨hm, he⟩⟩

/-- A factor that is 1 modulo `q` goes away. -/
theorem mul_one_mod (x y q : Nat) (h : x % q = 1) : x * y % q = y % q := by
  rw [Nat.mul_mod, h, Nat.one_mul, Nat.mod_mod]

/-- A power of a number that is 1 modulo `q` is 1. -/
theorem pow_one_mod (x q n : Nat) (hq : 1 < q) (h : x % q = 1) : x ^ n % q = 1 := by
  rw [Nat.pow_mod, h, Nat.one_pow, Nat.mod_eq_of_lt hq]

/-- An exponent that gives 1 is a multiple of the order. -/
theorem order_dvd (a q d n : Nat) (hq : 1 < q) (hd : IsOrder a q d) (h : a ^ n % q = 1) : d ∣ n := by
  obtain ⟨hpos, h1, hmin⟩ := hd
  have hsplit : a ^ n % q = a ^ (n % d) % q := by
    have hn : a ^ n = (a ^ d) ^ (n / d) * a ^ (n % d) := by
      rw [← Nat.pow_mul, ← Nat.pow_add, Nat.div_add_mod]
    rw [hn]
    exact mul_one_mod _ _ q (pow_one_mod _ q _ hq h1)
  apply Nat.dvd_of_mod_eq_zero
  by_cases hz : n % d = 0
  · exact hz
  · exact absurd (hsplit ▸ h) (hmin _ (Nat.pos_of_ne_zero hz) (Nat.mod_lt _ hpos))

/-- Two different powers below the order are different modulo `q`. -/
theorem pow_differs (a q d i j : Nat) (hd : IsOrder a q d) (hij : i < j) (hj : j < d) :
    a ^ i % q ≠ a ^ j % q := by
  obtain ⟨_, h1, hmin⟩ := hd
  intro he
  have hup : a ^ i * a ^ (d - i) % q = a ^ j * a ^ (d - i) % q := by
    rw [Nat.mul_mod, he, ← Nat.mul_mod]
  rw [← Nat.pow_add, ← Nat.pow_add] at hup
  have hi : i + (d - i) = d := by omega
  have hj' : j + (d - i) = d + (j - i) := by omega
  rw [hi, hj', Nat.pow_add, mul_one_mod _ _ q h1, h1] at hup
  exact hmin (j - i) (by omega) (by omega) hup.symm

/-- No power is 0 modulo `q`. -/
theorem pow_ne_zero (a q d i : Nat) (hd : IsOrder a q d) (hi : i < d) : a ^ i % q ≠ 0 := by
  obtain ⟨_, h1, _⟩ := hd
  intro hz
  have hup : a ^ i * a ^ (d - i) % q = 0 := by
    rw [Nat.mul_mod, hz, Nat.zero_mul, Nat.zero_mod]
  rw [← Nat.pow_add, show i + (d - i) = d by omega, h1] at hup
  exact absurd hup (by decide)

/-- The pigeonhole: `m` different numbers below `n` need `m ≤ n`. -/
theorem pigeonhole (n : Nat) : ∀ (m : Nat) (f : Nat → Nat), (∀ i, i < m → f i < n) →
    (∀ i j, i < j → j < m → f i ≠ f j) → m ≤ n := by
  induction n with
  | zero =>
    intro m f hlt _
    by_cases hm : m = 0
    · omega
    · exact absurd (hlt 0 (by omega)) (by omega)
  | succ n ih =>
    intro m f hlt hne
    by_cases hm : m = 0
    · omega
    -- The last number goes out, and the one that has the value `n` takes its value.
    · have key : m - 1 ≤ n := by
        apply ih (m - 1) (fun i => if f i = n then f (m - 1) else f i)
        · intro i hi
          have h1 := hlt i (by omega)
          have h2 := hlt (m - 1) (by omega)
          have h3 := hne i (m - 1) hi (by omega)
          by_cases hf : f i = n <;> simp only [hf, ite_true, ite_false] <;> omega
        · intro i j hij hj
          have h1 := hne i j hij (by omega)
          have h2 := hne i (m - 1) (by omega) (by omega)
          have h3 := hne j (m - 1) hj (by omega)
          by_cases hfi : f i = n <;> by_cases hfj : f j = n <;> simp only [hfi, hfj, ite_true, ite_false] <;> omega
      omega

/-- The order is less than `q`. -/
theorem order_lt (a q d : Nat) (hq : 1 < q) (hd : IsOrder a q d) : d < q := by
  have h : d ≤ q - 1 := by
    apply pigeonhole (q - 1) d (fun i => a ^ i % q - 1)
    · intro i hi
      have h1 := pow_ne_zero a q d i hd hi
      have h2 : a ^ i % q < q := Nat.mod_lt _ (by omega)
      show a ^ i % q - 1 < q - 1
      omega
    · intro i j hij hj
      have h1 := pow_ne_zero a q d i hd (by omega)
      have h2 := pow_ne_zero a q d j hd hj
      have h3 := pow_differs a q d i j hd hij hj
      show a ^ i % q - 1 ≠ a ^ j % q - 1
      omega
  omega

/-- A divisor of `k * 2^(m + 1)` that does not divide `k * 2^m` has the whole power of two. -/
theorem two_pow_dvd (d k m : Nat) (h : d ∣ k * 2 ^ (m + 1)) (hn : ¬ d ∣ k * 2 ^ m) : 2 ^ (m + 1) ∣ d := by
  obtain ⟨e, he⟩ := h
  have hodd : e % 2 = 1 := by
    by_cases h2 : e % 2 = 1
    · exact h2
    · exfalso
      apply hn
      refine ⟨e / 2, ?_⟩
      have h3 : e = 2 * (e / 2) := by omega
      have h4 : 2 * (k * 2 ^ m) = 2 * (d * (e / 2)) := by
        calc 2 * (k * 2 ^ m) = k * 2 ^ (m + 1) := by rw [Nat.pow_succ, Nat.mul_left_comm, Nat.mul_comm 2 (2 ^ m)]
          _ = d * e := he
          _ = d * (2 * (e / 2)) := by rw [← h3]
          _ = 2 * (d * (e / 2)) := by rw [Nat.mul_left_comm]
      exact Nat.eq_of_mul_eq_mul_left (by decide) h4
  have hco : Nat.Coprime (2 ^ (m + 1)) e := by
    apply Nat.Coprime.pow_left
    have hg : Nat.gcd 2 e = 1 := by
      rw [Nat.gcd_rec, hodd, Nat.gcd_one_left]
    exact hg
  exact hco.dvd_of_dvd_mul_right ⟨k, by rw [← he, Nat.mul_comm]⟩

end TwiddleConstants
