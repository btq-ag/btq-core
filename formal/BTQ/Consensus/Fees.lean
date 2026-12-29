/-
Distributed under the MIT software license, see the accompanying file COPYING.
-/
import Std

/-!
# BTQ-304 · Transaction and block value conservation

All amounts are signed satoshi values. Sums over the entire block are
mathematical sums only. The node accumulates transaction totals and fees.
-/
namespace BTQ.Fees

def maximum : Int := 21_000_000 * 100_000_000
def inRange (x : Int) : Bool := decide (0 ≤ x ∧ x ≤ maximum)
def fits (x : Int) : Prop := -(2^63 : Int) ≤ x ∧ x < 2^63

theorem signed_safe {x y : Int} (hx : inRange x = true) (hy : inRange y = true) :
    fits (x + y) ∧ fits (x - y) := by
  simp only [inRange, decide_eq_true_eq, maximum] at hx hy
  unfold fits
  omega

/-- Check every element and its new running total. -/
def amounts (acc : Int) : List Int → Bool
  | [] => true
  | x :: xs => inRange x && inRange (acc + x) && amounts (acc + x) xs

def prefixes (acc : Int) (xs : List Int) : Prop :=
  ∀ pre rest, xs = pre ++ rest → inRange (acc + pre.sum) = true

theorem amounts_safe (xs : List Int) (a : Int) (ha : inRange a = true)
    (h : amounts a xs = true) :
    prefixes a xs ∧ (∀ x ∈ xs, inRange x = true) ∧ inRange (a + xs.sum) = true := by
  induction xs generalizing a with
  | nil =>
    simp [prefixes, ha]
  | cons x xs ih =>
    simp only [amounts, Bool.and_eq_true] at h
    obtain ⟨hp, hi, ht⟩ := ih _ h.1.2 h.2
    refine ⟨?_, ?_, ?_⟩
    · intro pre rest he
      cases pre with
      | nil => simpa using ha
      | cons y ys =>
        simp only [List.cons_append, List.cons.injEq] at he
        rw [List.sum_cons, ← Int.add_assoc, ← he.1]
        exact hp ys rest he.2
    · intro v hv
      rcases List.mem_cons.mp hv with rfl | hv
      · exact h.1.1
      · exact hi _ hv
    · simpa only [List.sum_cons, Int.add_assoc] using ht

theorem totals {xs : List Int} (h : amounts 0 xs = true) :
    prefixes 0 xs ∧ inRange xs.sum = true := by
  have t := amounts_safe xs 0 (by decide) h
  exact ⟨t.1, by simpa using t.2.2⟩

structure Tx where
  inputs : List Int
  outputs : List Int

def fee (tx : Tx) := tx.inputs.sum - tx.outputs.sum

def valid (tx : Tx) : Bool :=
  amounts 0 tx.inputs && amounts 0 tx.outputs &&
    decide (tx.inputs.sum ≥ tx.outputs.sum) && inRange (fee tx)

theorem transaction {tx : Tx} (h : valid tx = true) :
    tx.inputs.sum = tx.outputs.sum + fee tx ∧
    inRange (fee tx) = true ∧ prefixes 0 tx.inputs ∧ prefixes 0 tx.outputs ∧
    fits (tx.inputs.sum - tx.outputs.sum) := by
  simp only [valid, Bool.and_eq_true] at h
  have hi := totals h.1.1.1
  have ho := totals h.1.1.2
  exact ⟨by unfold fee; omega, h.2, hi.1, ho.1, (signed_safe hi.2 ho.2).2⟩

def sumIn (xs : List Tx) := (xs.map (fun t => t.inputs.sum)).sum
def sumOut (xs : List Tx) := (xs.map (fun t => t.outputs.sum)).sum
def fees (xs : List Tx) := (xs.map fee).sum

theorem conservation (xs : List Tx) (h : xs.all valid = true) :
    sumIn xs = sumOut xs + fees xs := by
  induction xs with
  | nil => simp [sumIn, sumOut, fees]
  | cons x xs ih =>
    simp only [List.all_cons, Bool.and_eq_true] at h
    have tx := (transaction h.1).1
    have tail := ih h.2
    simp only [sumIn, sumOut, fees, List.map_cons, List.sum_cons] at *
    omega

/-- Successful checks are independent of the order of the two pure passes. -/
def ready (xs : List Tx) (cb : List Int) : Bool :=
  xs.all valid && amounts 0 (xs.map fee) && amounts 0 cb

def accepts (subsidy : Int) (xs : List Tx) (cb : List Int) : Bool :=
  ready xs cb && !(decide (cb.sum > fees xs + subsidy))

theorem reward_iff (s : Int) (xs : List Tx) (cb : List Int) :
    accepts s xs cb = true ↔ ready xs cb = true ∧ cb.sum ≤ s + fees xs := by
  simp [accepts, Int.not_lt, Int.add_comm]

theorem block {s : Int} {xs : List Tx} {cb : List Int}
    (hs : inRange s = true) (h : accepts s xs cb = true) :
    prefixes 0 (xs.map fee) ∧ inRange (fees xs) = true ∧
    prefixes 0 cb ∧ fits (fees xs + s) ∧ cb.sum + sumOut xs - sumIn xs ≤ s := by
  obtain ⟨ok, cap⟩ := (reward_iff _ _ _).mp h
  simp only [ready, Bool.and_eq_true] at ok
  have hf := totals ok.1.2
  have hc := conservation xs ok.1.1
  exact ⟨hf.1, hf.2, (totals ok.2).1, (signed_safe hf.2 hs).1, by omega⟩

theorem fixtures :
    valid ⟨[2, 3], [5]⟩ = true ∧ fee ⟨[2, 3], [5]⟩ = 0 ∧
    valid ⟨[5], [6]⟩ = false ∧ valid ⟨[5], [-1]⟩ = false ∧
    valid ⟨[maximum, 1], [1]⟩ = false ∧ amounts 0 [maximum, 1, -1] = false ∧
    accepts 0 [⟨[maximum-1], [0]⟩, ⟨[1], [0]⟩] [maximum] = true ∧
    accepts 0 [⟨[maximum], [0]⟩, ⟨[1], [0]⟩] [1] = false ∧
    accepts 10 [⟨[7], [5]⟩] [11] = true ∧
    accepts 10 [⟨[7], [5]⟩] [6, 6] = true ∧
    accepts 10 [⟨[7], [5]⟩] [13] = false := by decide

/-- Prove the signed add and subtract agree with the mathematical
    operations at every call site with range-checked operands. -/
theorem word_arithmetic {x y : Int} (hx : inRange x = true) (hy : inRange y = true) :
    ((BitVec.ofInt 64 x) + (BitVec.ofInt 64 y)).toInt = x + y ∧
    ((BitVec.ofInt 64 x) - (BitVec.ofInt 64 y)).toInt = x - y := by
  simp only [inRange, decide_eq_true_eq, maximum] at hx hy
  have ex : (BitVec.ofInt 64 x).toInt = x := by
    rw [BitVec.toInt_ofInt]
    exact Int.bmod_eq_self_of_le (by omega) (by omega)
  have ey : (BitVec.ofInt 64 y).toInt = y := by
    rw [BitVec.toInt_ofInt]
    exact Int.bmod_eq_self_of_le (by omega) (by omega)
  rw [BitVec.toInt_add, BitVec.toInt_sub, ex, ey]
  constructor <;> exact Int.bmod_eq_self_of_le (by omega) (by omega)

/-- Check and accumulate one transaction at a time, stopping on failure.
    The accumulator is the signed reading of the last machine addition. -/
def collect (a : Int) : List Tx → Option Int
  | [] => some a
  | t :: ts =>
    if valid t then
      let b := (BitVec.ofInt 64 a + BitVec.ofInt 64 (fee t)).toInt
      if inRange b then collect b ts else none
    else none

theorem collect_eq (xs : List Tx) (a : Int) (ha : inRange a = true) :
    collect a xs =
      if xs.all valid && amounts a (xs.map fee) then some (a + fees xs) else none := by
  induction xs generalizing a with
  | nil => simp [collect, amounts, fees]
  | cons t ts ih =>
    by_cases ht : valid t = true
    · have hf := (transaction ht).2.1
      rw [collect, if_pos ht, (word_arithmetic ha hf).1]
      by_cases hb : inRange (a + fee t) = true
      · simp only [hb, if_true, ih _ hb, List.all_cons, ht, Bool.true_and, List.map_cons,
          amounts, hf, fees, List.sum_cons, Int.add_assoc]
      · simp [hb, ht, amounts]
    · simp [collect, ht]

def machineAccepts (s : Int) (xs : List Tx) (cb : List Int) : Bool :=
  match collect 0 xs with
  | none => false
  | some f => amounts 0 cb &&
      decide (cb.sum ≤ (BitVec.ofInt 64 f + BitVec.ofInt 64 s).toInt)

theorem machine_iff (s : Int) (hs : inRange s = true) (xs : List Tx) (cb : List Int) :
    machineAccepts s xs cb = true ↔ accepts s xs cb = true := by
  rw [machineAccepts, collect_eq _ _ (by decide)]
  by_cases h : (xs.all valid && amounts 0 (xs.map fee)) = true
  · have hf : inRange (fees xs) = true := (totals (Bool.and_eq_true _ _ |>.mp h).2).2
    rw [if_pos h, Int.zero_add]
    simp only [ (word_arithmetic hf hs).1, Bool.and_eq_true,
      decide_eq_true_eq, reward_iff, ready]
    simp only [Bool.and_eq_true] at h
    rw [and_iff_right h, Int.add_comm s]
  · rw [if_neg h, reward_iff]
    simp only [ready, Bool.and_eq_true] at *
    simp_all

theorem net_iff (s : Int) (xs : List Tx) (cb : List Int)
    (ok : ready xs cb = true) :
    accepts s xs cb = true ↔ cb.sum + sumOut xs - sumIn xs ≤ s := by
  have validAll := ok
  simp only [ready, Bool.and_eq_true] at validAll
  have hc := conservation xs validAll.1.1
  rw [reward_iff, and_iff_right ok]
  omega

/-- Sum at the same signed width as CAmount. A rejected operand never
    enters the recursive call. For inputs, the C++ pre-addition also needs
    a bounded coin value, addressed separately below. -/
def countWord (a : BitVec 64) : List Int → Option (BitVec 64)
  | [] => some a
  | x :: xs =>
    let b := a + BitVec.ofInt 64 x
    if inRange x && inRange b.toInt then countWord b xs else none

theorem count_exact (xs : List Int) (a : BitVec 64) (h : inRange a.toInt = true) :
    (countWord a xs).map BitVec.toInt =
      if amounts a.toInt xs then some (a.toInt + xs.sum) else none := by
  induction xs generalizing a with
  | nil => simp [countWord, amounts]
  | cons x xs ih =>
    by_cases hx : inRange x = true
    · have plus := (word_arithmetic h hx).1
      rw [BitVec.ofInt_toInt] at plus
      by_cases hb : inRange (a.toInt + x) = true
      · have next := ih (a + BitVec.ofInt 64 x) (by rw [plus]; exact hb)
        simp only [countWord, hx, Bool.true_and, plus, hb, if_true, next, amounts,
          List.sum_cons, Int.add_assoc]
      · simp [countWord, hx, plus, hb, amounts]
    · simp [countWord, hx, amounts]

theorem input_add_safe (a x : Int) (ha : inRange a = true)
    (hx : -(2^63 : Int) ≤ x ∧ x < 2^63 - maximum) :
    fits (a + x) ∧ (BitVec.ofInt 64 a + BitVec.ofInt 64 x).toInt = a + x := by
  simp only [inRange, decide_eq_true_eq, maximum] at ha hx
  constructor
  · unfold fits; omega
  · rw [BitVec.toInt_add, BitVec.toInt_ofInt, BitVec.toInt_ofInt,
        Int.bmod_eq_self_of_le (n := a) (by omega) (by omega),
        Int.bmod_eq_self_of_le (n := x) (by omega) (by omega),
        Int.bmod_eq_self_of_le (by omega) (by omega)]

def transactionWord (t : Tx) : Option Int := do
  let o ← (countWord 0 t.outputs).map BitVec.toInt
  let i ← (countWord 0 t.inputs).map BitVec.toInt
  if i < o then none else
    let f := (BitVec.ofInt 64 i - BitVec.ofInt 64 o).toInt
    if inRange f then some f else none

theorem transaction_word (t : Tx) :
    transactionWord t = if valid t then some (fee t) else none := by
  unfold transactionWord
  rw [count_exact _ _ (by decide), count_exact _ _ (by decide)]
  simp only [show (0 : BitVec 64).toInt = 0 by decide, Int.zero_add]
  by_cases ho : amounts 0 t.outputs = true
  · by_cases hi : amounts 0 t.inputs = true
    · have sub := (word_arithmetic (totals hi).2 (totals ho).2).2
      by_cases h : t.inputs.sum < t.outputs.sum
      · simp [ho, hi, h, valid, show ¬t.inputs.sum ≥ t.outputs.sum by omega]
      · simp [ho, hi, h, valid, show t.inputs.sum ≥ t.outputs.sum by omega, sub, fee, -BitVec.toInt_sub]
    · simp [ho, hi, valid]
  · simp [ho, valid]

end BTQ.Fees

-- Independently state the public contract with literal parameters.
example (s : Int) (xs : List BTQ.Fees.Tx) (cb : List Int)
    (hs : BTQ.Fees.inRange s = true) (h : BTQ.Fees.accepts s xs cb = true) :
    cb.sum + BTQ.Fees.sumOut xs - BTQ.Fees.sumIn xs ≤ s :=
  (BTQ.Fees.block hs h).2.2.2.2

open BTQ.Fees in
example (s : Int) (xs : List Tx) (cb : List Int) (hs : inRange s = true) (h : ready xs cb = true) :
    machineAccepts s xs cb = true ↔ cb.sum + sumOut xs - sumIn xs ≤ s := by
  rw [machine_iff s hs, net_iff s xs cb h]
