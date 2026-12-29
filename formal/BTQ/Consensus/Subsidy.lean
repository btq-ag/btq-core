/-
Distributed under the MIT software license, see the accompanying file COPYING.
-/
import Std

/-!
# BTQ-300 · Scheduled subsidy

The schedule counts every height starting at zero. Claims, spendability
and the existence of a chain of any particular length are independent.
-/
namespace BTQ.Subsidy

def mainnet : Nat := 2_100_000
def maximum : Nat := 21_000_000 * 100_000_000

def reward (k : Nat) : Nat :=
  if k ≥ 64 then 0 else (5 * 100_000_000) >>> k

def subsidy (interval height : Nat) : Nat := reward (height / interval)

theorem guarded (k : Nat) (h : 64 ≤ k) : reward k = 0 := by
  simp [reward, h]

private theorem quotient_zero {k : Nat} (h : 29 ≤ k) :
    500_000_000 / 2^k = 0 :=
  Nat.div_eq_of_lt (Nat.lt_of_lt_of_le (by decide : 500_000_000 < 2^29)
    (Nat.pow_le_pow_right (by decide : 0 < 2) h))

theorem reward_eq (k : Nat) : reward k = 500_000_000 / 2^k := by
  unfold reward
  split
  · exact (quotient_zero (by omega)).symm
  · rw [Nat.shiftRight_eq_div_pow]

theorem formula (interval height : Nat) :
    subsidy interval height = 500_000_000 / 2^(height / interval) :=
  reward_eq _

theorem zero_from_29 {k : Nat} (h : 29 ≤ k) : reward k = 0 :=
  (reward_eq k).trans (quotient_zero h)

theorem antitone {i h₁ h₂ : Nat} (positive : 0 < i) (order : h₁ ≤ h₂) :
    subsidy i h₂ ≤ subsidy i h₁ := by
  have e : h₁ / i ≤ h₂ / i :=
    (Nat.le_div_iff_mul_le positive).mpr (Nat.le_trans (Nat.div_mul_le_self h₁ i) order)
  rw [formula, formula]
  exact Nat.div_le_div_left (Nat.pow_le_pow_right (by decide) e) (Nat.pow_pos (by decide))

theorem halving {i : Nat} (positive : 0 < i) (k : Nat) :
    subsidy i (i * (k+1)) = subsidy i (i * k) / 2 := by
  simp only [formula, Nat.mul_div_cancel_left _ positive, Nat.div_div_eq_div_mul, Nat.pow_succ]

theorem regtest (k : Nat) :
    subsidy 1500 (1500 * (k+1)) = subsidy 1500 (1500 * k) / 2 :=
  halving (by decide) k

/-- The literal sum of the first n blocks. Height n is excluded. -/
def scheduled (i : Nat) : Nat → Nat
  | 0 => 0
  | n + 1 => scheduled i n + subsidy i n

def eras (i : Nat) : Nat → Nat
  | 0 => 0
  | k + 1 => eras i k + i * reward k

/-- Relate the per-height recurrence to a single, possibly partial, era. -/
theorem within_era (i k n : Nat) (hn : n ≤ i) :
    scheduled i (i*k + n) = scheduled i (i*k) + n * reward k := by
  induction n with
  | zero => simp
  | succ n ih =>
    have h : n < i := hn
    have he : (i*k + n) / i = k := by
      rw [Nat.mul_add_div (by omega), Nat.div_eq_of_lt h, Nat.add_zero]
    rw [← Nat.add_assoc, scheduled, ih (by omega), subsidy, he, Nat.succ_mul, Nat.add_assoc]

theorem complete_eras (i k : Nat) : scheduled i (i*k) = eras i k := by
  induction k with
  | zero => simp [scheduled, eras]
  | succ k ih =>
    rw [Nat.mul_succ, within_era i k i (Nat.le_refl _), ih, eras]

theorem era_total (k : Nat) (hk : 29 ≤ k) :
    eras mainnet k = 2_099_999_972_700_000 := by
  induction hk with
  | refl => decide
  | @step k hk ih => rw [eras, zero_from_29 hk, Nat.mul_zero, Nat.add_zero, ih]

/-- Every sufficiently long height prefix has the same sum, even mid-era. -/
theorem mainnet_total {n : Nat} (hn : mainnet * 29 ≤ n) :
    scheduled mainnet n = 2_099_999_972_700_000 ∧ scheduled mainnet n < maximum := by
  have pos : 0 < mainnet := by decide
  have hk : 29 ≤ n / mainnet := (Nat.le_div_iff_mul_le pos).mpr (by rwa [Nat.mul_comm])
  have h := within_era mainnet (n / mainnet) (n % mainnet) (Nat.le_of_lt (Nat.mod_lt _ pos))
  rw [Nat.div_add_mod, complete_eras, era_total _ hk, zero_from_29 hk, Nat.mul_zero,
    Nat.add_zero] at h
  rw [h]
  decide

theorem fixtures :
    subsidy mainnet 0 = 500_000_000 ∧
    subsidy mainnet 2_099_999 = 500_000_000 ∧ subsidy mainnet 2_100_000 = 250_000_000 ∧
    reward 28 = 1 ∧ reward 29 = 0 ∧ reward 63 = 0 ∧ reward 64 = 0 ∧
    subsidy 1500 1499 = 500_000_000 ∧ subsidy 1500 1500 = 250_000_000 := by decide

end BTQ.Subsidy

-- Pin the advertised conclusion separately from the model definitions.
example (n : Nat) (hn : 60_900_000 ≤ n) :
    BTQ.Subsidy.scheduled 2_100_000 n = 2_099_999_972_700_000 :=
  (BTQ.Subsidy.mainnet_total hn).1
