import TwiddleConstants.Order

/-!
# TwiddleConstants, the theorem of Proth

`N = k * 2^n + 1` with `k < 2^n` is prime where one number `a` has `a^((N - 1) / 2) = -1` modulo `N`. The witness `a` is
the certificate: one exponentiation shows it again.

The converse, that each prime of this shape has a witness, is not here. No theorem below needs it.
-/

namespace TwiddleConstants

/-- A prime: 2 or more, and no divisor but 1 and itself. -/
def IsPrime (p : Nat) : Prop := 2 ≤ p ∧ ∀ d, d ∣ p → d = 1 ∨ d = p

/-- The two halves of an exponent of -1: the full exponent gives 1 modulo each divisor, and the half does not. -/
theorem witness_at_divisor (a N p h : Nat) (hp : 2 < p) (hd : p ∣ N) (hw : a ^ h % N = N - 1) (hN : 1 < N) :
    a ^ (2 * h) % p = 1 ∧ a ^ h % p ≠ 1 := by
  have hmod : a ^ h % p = p - 1 := by
    rw [← Nat.mod_mod_of_dvd (a ^ h) hd, hw]
    obtain ⟨c, hc⟩ := hd
    have hc0 : 0 < c := by
      rcases Nat.eq_zero_or_pos c with h0 | h0
      · rw [h0, Nat.mul_zero] at hc
        omega
      · exact h0
    have hs : N - 1 = (p - 1) + p * (c - 1) := by
      have h1 : p * c = p * (c - 1) + p := by
        rw [← Nat.mul_succ]
        congr 1
        omega
      omega
    rw [hs, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt (by omega)]
  refine ⟨?_, by omega⟩
  rw [Nat.mul_comm, Nat.pow_mul, Nat.pow_two, Nat.mul_mod, hmod]
  have hsq : (p - 1) * (p - 1) = 1 + p * (p - 2) := by
    obtain ⟨r, hr⟩ : ∃ r, p = r + 2 := ⟨p - 2, by omega⟩
    subst hr
    simp only [Nat.add_sub_cancel, show r + 2 - 1 = r + 1 by omega]
    rw [Nat.add_mul, Nat.mul_add, Nat.add_mul]
    omega
  rw [hsq, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt (by omega)]

/-- Each divisor of `N` above 1 is more than `2^n`. -/
theorem divisor_large (a k m p : Nat) (hp : 2 ≤ p) (hd : p ∣ k * 2 ^ (m + 1) + 1)
    (hw : a ^ (k * 2 ^ m) % (k * 2 ^ (m + 1) + 1) = k * 2 ^ (m + 1)) (hk : 0 < k) : 2 ^ (m + 1) < p := by
  have htwo : 2 * (k * 2 ^ m) = k * 2 ^ (m + 1) := by
    rw [Nat.pow_succ, Nat.mul_left_comm, Nat.mul_comm 2 (2 ^ m)]
  have hpos : 0 < k * 2 ^ m := Nat.mul_pos hk (Nat.two_pow_pos m)
  have hp2 : 2 < p := by
    rcases Nat.lt_or_ge 2 p with h | h
    · exact h
    · have : p = 2 := by omega
      subst this
      obtain ⟨c, hc⟩ := hd
      omega
  obtain ⟨h1, h2⟩ := witness_at_divisor a (k * 2 ^ (m + 1) + 1) p (k * 2 ^ m) hp2 hd (by simpa using hw) (by omega)
  rw [htwo] at h1
  obtain ⟨d, ho⟩ := order_exists a p (k * 2 ^ (m + 1)) (by omega) h1
  have hdvd := order_dvd a p d _ (by omega) ho h1
  have hnot : ¬ d ∣ k * 2 ^ m := by
    rintro ⟨c, hc⟩
    apply h2
    rw [hc, Nat.pow_mul]
    exact pow_one_mod _ p c (by omega) ho.2.1
  have h3 := Nat.le_of_dvd ho.1 (two_pow_dvd d k m hdvd hnot)
  have h4 := order_lt a p d (by omega) ho
  omega

/-- **Proth, 1878.** A witness `a` proves that `k * 2^n + 1` is prime, where `k < 2^n`. Here `n` is `m + 1`. -/
theorem proth (a k m : Nat) (hk : 0 < k) (hkn : k < 2 ^ (m + 1))
    (hw : a ^ (k * 2 ^ m) % (k * 2 ^ (m + 1) + 1) = k * 2 ^ (m + 1)) : IsPrime (k * 2 ^ (m + 1) + 1) := by
  have hpos : 0 < k * 2 ^ (m + 1) := Nat.mul_pos hk (Nat.two_pow_pos _)
  refine ⟨by omega, ?_⟩
  intro d hd
  obtain ⟨e, he⟩ := hd
  by_cases hd1 : d = 1
  · exact Or.inl hd1
  by_cases he1 : e = 1
  · right
    rw [he, he1, Nat.mul_one]
  exfalso
  have hd0 : d ≠ 0 := by
    intro h
    rw [h, Nat.zero_mul] at he
    omega
  have he0 : e ≠ 0 := by
    intro h
    rw [h, Nat.mul_zero] at he
    omega
  have h1 := divisor_large a k m d (by omega) ⟨e, he⟩ hw hk
  have h2 := divisor_large a k m e (by omega) ⟨d, by rw [he, Nat.mul_comm]⟩ hw hk
  -- Two divisors above `2^n` have a product above `2^n * 2^n`, and `N` is not that large.
  have h3 : (2 ^ (m + 1) + 1) * (2 ^ (m + 1) + 1) ≤ d * e := Nat.mul_le_mul h1 h2
  have h4 : (k + 1) * 2 ^ (m + 1) ≤ 2 ^ (m + 1) * 2 ^ (m + 1) := Nat.mul_le_mul_right _ hkn
  have h5 : (2 ^ (m + 1) + 1) * (2 ^ (m + 1) + 1) = 2 ^ (m + 1) * 2 ^ (m + 1) + 2 ^ (m + 1) + 2 ^ (m + 1) + 1 := by
    rw [Nat.add_mul, Nat.mul_add, Nat.one_mul, Nat.mul_one]
    omega
  rw [Nat.add_mul, Nat.one_mul] at h4
  omega

end TwiddleConstants
