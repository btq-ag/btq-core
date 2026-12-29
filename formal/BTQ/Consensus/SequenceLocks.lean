/-
Distributed under the MIT software license, see the accompanying file COPYING.
-/
import Std

/-!
# BTQ-305 · Relative locks

The MTP oracle is indexed by ancestor height. Candidate height and
parent MTP are nonnegative. Last-invalid bounds are signed because a
zero minimum becomes -1. Height and time arithmetic must be representable.
-/
namespace BTQ.SequenceLocks

structure Input where
  height : Nat
  seq : BitVec 32

abbrev MTP := Nat → Nat
abbrev Bounds := Int × Int

def enabled (version : Int) (flag : Bool) : Bool :=
  decide ((BitVec.ofInt 32 version).toNat ≥ 2) && flag

def low (s : BitVec 32) : BitVec 32 := s &&& 0xffff

theorem units (s : BitVec 32) :
    (low s).toNat = s.toNat % 65536 ∧
    (low s <<< 9).toNat = (s.toNat % 65536) * 512 := by
  have m : (low s).toNat = s.toNat % 65536 := by
    rw [low, BitVec.toNat_and]
    exact Nat.and_two_pow_sub_one_eq_mod s.toNat 16
  rw [BitVec.toNat_shiftLeft, m, Nat.shiftLeft_eq]
  omega

def step (mtp : MTP) (b : Bounds) (x : Input) : Bounds :=
  if x.seq[31] then b
  else if x.seq[22] then
    (b.1, max b.2 ((mtp (x.height - 1) : Int) + (low x.seq <<< 9).toNat - 1))
  else
    (max b.1 ((x.height : Int) + (low x.seq).toNat - 1), b.2)

def calculate (version : Int) (flag : Bool) (mtp : MTP) (xs : List Input) : Bounds :=
  if enabled version flag then xs.foldl (step mtp) (-1, -1) else (-1, -1)

def evaluate (height parentTime : Nat) (b : Bounds) : Bool :=
  if b.1 ≥ (height : Int) || b.2 ≥ (parentTime : Int) then false else true

def eligible (mtp : MTP) (height parentTime : Nat) (x : Input) : Prop :=
  x.seq[31] = false →
    if x.seq[22] then
      mtp (x.height - 1) + (x.seq.toNat % 65536) * 512 ≤ parentTime
    else x.height + x.seq.toNat % 65536 ≤ height

theorem last_invalid (required candidate : Nat) :
    (required : Int) - 1 < (candidate : Int) ↔ required ≤ candidate := by omega

theorem evaluate_iff (h t : Nat) (b : Bounds) :
    evaluate h t b = true ↔ b.1 < (h : Int) ∧ b.2 < (t : Int) := by
  simp [evaluate, Int.not_le]

theorem step_iff (mtp : MTP) (h t : Nat) (b : Bounds) (x : Input) :
    evaluate h t (step mtp b x) = true ↔
      evaluate h t b = true ∧ eligible mtp h t x := by
  cases hd : x.seq[31] <;> cases ht : x.seq[22] <;>
    simp [step, hd, ht, eligible, evaluate_iff, Int.max_lt, (units x.seq).1, (units x.seq).2] <;>
    omega

theorem fold_iff (mtp : MTP) (h t : Nat) (b : Bounds) (xs : List Input) :
    evaluate h t (xs.foldl (step mtp) b) = true ↔
      evaluate h t b = true ∧ ∀ x ∈ xs, eligible mtp h t x := by
  induction xs generalizing b with
  | nil => simp
  | cons x xs ih =>
    simp only [List.foldl_cons, ih, step_iff, List.forall_mem_cons, and_assoc]

theorem sequence_iff (v : Int) (flag : Bool) (mtp : MTP) (h t : Nat) (xs : List Input) :
    evaluate h t (calculate v flag mtp xs) = true ↔
      ((v % 4294967296 ≥ 2 ∧ flag = true) → ∀ x ∈ xs, eligible mtp h t x) := by
  have en : enabled v flag = true ↔ v % 4294967296 ≥ 2 ∧ flag = true := by
    simp only [enabled, Bool.and_eq_true, decide_eq_true_eq, BitVec.toNat_ofInt]
    apply and_congr_left'
    change (v % 4294967296).toNat ≥ 2 ↔ v % 4294967296 ≥ 2
    omega
  have init : evaluate h t (-1, -1) = true := by rw [evaluate_iff]; simp; omega
  rw [← en]
  cases e : enabled v flag <;> simp [calculate, e, fold_iff, init]

/-- The MTP at height 0 is 1000, then 100 seconds per height. -/
private def clock (n : Nat) : Nat := 1000 + n * 100
private def mixed : List Input := [⟨10, 2⟩, ⟨4, 0x00400002⟩, ⟨20, 0xffffffff⟩]

theorem fixtures :
    calculate 1 true clock mixed = (-1, -1) ∧ calculate 2 false clock mixed = (-1, -1) ∧
    calculate 2 true clock [⟨20, 0x80000001⟩, ⟨17, 0xffffffff⟩] = (-1, -1) ∧
    calculate 2 true clock [⟨0, 0⟩, ⟨0, 0x00400000⟩] = (-1, 999) ∧
    calculate 2 true clock [⟨10, 0x00200002⟩] = (11, -1) ∧
    calculate (-1) true clock mixed = (11, 2323) ∧
    evaluate 11 2324 (calculate 2 true clock mixed) = false ∧
    evaluate 12 2323 (calculate 2 true clock mixed) = false ∧
    evaluate 12 2324 (calculate 2 true clock mixed) = true ∧
    evaluate 0 1000 (calculate 2 true clock [⟨0, 0⟩, ⟨0, 0x00400000⟩]) = true := by decide

/-- A signed machine pair carries the last invalid indices. -/
abbrev Words := BitVec 32 × BitVec 64

def decode (w : Words) : Bounds := (w.1.toInt, w.2.toInt)

def encode (b : Bounds) : Words := (BitVec.ofInt 32 b.1, BitVec.ofInt 64 b.2)

def wordStep (mtp : MTP) (w : Words) (x : Input) : Words :=
  encode (step mtp (decode w) x)

def fitsPair (b : Bounds) : Prop :=
  -1 ≤ b.1 ∧ b.1 < 2^31 ∧ -1 ≤ b.2 ∧ b.2 < 2^63

/-- Room for the sum before subtracting one, on each enabled branch.
    The counts are bounded by their 16-bit field and MTP by header width. -/
def room (mtp : MTP) (x : Input) : Prop :=
  x.seq[31] = false →
    if x.seq[22] then mtp (x.height - 1) < 2^32
    else x.height + x.seq.toNat % 65536 < 2^31

theorem step_bounds {b : Bounds} {mtp : MTP} {x : Input}
    (hb : fitsPair b) (hx : room mtp x) :
    fitsPair (step mtp b x) := by
  cases hd : x.seq[31] <;> cases ht : x.seq[22] <;>
    simp [room, step, hd, ht, fitsPair, (units x.seq).1, (units x.seq).2] at * <;>
    omega

theorem round_trip {b : Bounds} (h : fitsPair b) : decode (encode b) = b := by
  unfold fitsPair at h
  simp only [decode, encode, BitVec.toInt_ofInt]
  rw [Int.bmod_eq_self_of_le (by omega) (by omega),
      Int.bmod_eq_self_of_le (by omega) (by omega)]

theorem word_fold (mtp : MTP) (xs : List Input) (b : Bounds) (hb : fitsPair b)
    (valid : ∀ x ∈ xs, room mtp x) :
    decode (xs.foldl (wordStep mtp) (encode b)) = xs.foldl (step mtp) b := by
  induction xs generalizing b with
  | nil => exact round_trip hb
  | cons x xs ih =>
    rw [List.foldl_cons, wordStep, round_trip hb, List.foldl_cons]
    exact ih _ (step_bounds hb (valid _ (by simp))) (fun y hy => valid _ (by simp [hy]))

/-- Read the evaluation time from the very same oracle as creation times,
    and use the predecessor of the candidate, including a clamped height 0. -/
theorem parent_iff (v : Int) (flag : Bool) (mtp : MTP) (parent : Nat) (xs : List Input)
    (valid : ∀ x ∈ xs, room mtp x) :
    let start := encode (-1, -1)
    let bounds := if enabled v flag then xs.foldl (wordStep mtp) start else start
    evaluate (parent+1) (mtp parent) (decode bounds) = true ↔
      ((v % 4294967296 ≥ 2 ∧ flag = true) → ∀ x ∈ xs, eligible mtp (parent+1) (mtp parent) x) := by
  have fits : fitsPair (-1, -1) := by unfold fitsPair; decide
  rw [← sequence_iff]
  cases en : enabled v flag <;> simp [calculate, en, round_trip fits,
    word_fold mtp xs _ fits valid]

/-- Reserved bits do not affect either of the computed maxima. -/
theorem reserved (m : MTP) (a b : BitVec 32) (n : Nat) (acc : Bounds)
    (hd : a[31] = b[31]) (ht : a[22] = b[22]) (hl : a.toNat % 65536 = b.toNat % 65536) :
    step m acc ⟨n, a⟩ = step m acc ⟨n, b⟩ := by
  simp only [step, hd, ht, (units a).1, (units b).1, (units a).2, (units b).2, hl]

/-- Form the sum at its actual width before decrementing, including the
    case where a zero sum becomes -1. Maxima use the signed readings. -/
def machineStep (mtp : MTP) (b : Words) (x : Input) : Words :=
  if x.seq[31] then b
  else if x.seq[22] then
    let t := BitVec.ofNat 64 (mtp (x.height - 1))
    let delay := (low x.seq <<< 9).setWidth 64
    (b.1, BitVec.ofInt 64 (max b.2.toInt (t + delay - 1).toInt))
  else
    let h := BitVec.ofNat 32 x.height
    (BitVec.ofInt 32 (max b.1.toInt (h + low x.seq - 1).toInt), b.2)

theorem height_word (s : BitVec 32) (n : Nat) (h : n + s.toNat % 65536 < 2^31) :
    (BitVec.ofNat 32 n + low s - 1).toInt = (n : Int) + (low s).toNat - 1 := by
  have u := (units s).1
  have a : (BitVec.ofNat 32 n).toInt = (n : Int) := by
    rw [BitVec.toInt_ofNat, Int.bmod_eq_self_of_le (by omega) (by omega)]
  have b : (low s).toInt = ((low s).toNat : Int) := by
    rw [BitVec.toInt_eq_toNat_cond]; split <;> omega
  rw [BitVec.toInt_sub, BitVec.toInt_add, a, b, show (1 : BitVec 32).toInt = 1 by decide,
    Int.bmod_eq_self_of_le (n := (n : Int) + (low s).toNat) (by omega) (by omega),
    Int.bmod_eq_self_of_le (by omega) (by omega)]

theorem time_word (s : BitVec 32) (n : Nat) (h : n < 2^32) :
    (BitVec.ofNat 64 n + (low s <<< 9).setWidth 64 - 1).toInt =
      (n : Int) + (low s <<< 9).toNat - 1 := by
  have u := (units s).2
  have a : (BitVec.ofNat 64 n).toInt = (n : Int) := by
    rw [BitVec.toInt_ofNat, Int.bmod_eq_self_of_le (by omega) (by omega)]
  have b : ((low s <<< 9).setWidth 64).toInt = ((low s <<< 9).toNat : Int) := by
    rw [BitVec.toInt_eq_toNat_cond, BitVec.toNat_setWidth]; split <;> omega
  rw [BitVec.toInt_sub, BitVec.toInt_add, a, b, show (1 : BitVec 64).toInt = 1 by decide,
    Int.bmod_eq_self_of_le (n := (n : Int) + (low s <<< 9).toNat) (by omega) (by omega),
    Int.bmod_eq_self_of_le (by omega) (by omega)]

theorem machine_step {m : MTP} (b : Words) (x : Input) (r : room m x) :
    machineStep m b x = wordStep m b x := by
  cases hd : x.seq[31]
  · specialize r hd
    cases ht : x.seq[22]
    · simp only [ht, Bool.false_eq_true, if_false] at r
      simp only [machineStep, wordStep, step, encode, decode, hd, ht, height_word x.seq _ r]
      simp
    · simp only [ht, if_true] at r
      simp only [machineStep, wordStep, step, encode, decode, hd, ht, time_word x.seq _ r]
      simp
  · simp [machineStep, wordStep, step, encode, decode, hd]

theorem machine_fold (m : MTP) (b : Words) (xs : List Input) (v : ∀ x ∈ xs, room m x) :
    xs.foldl (machineStep m) b = xs.foldl (wordStep m) b := by
  induction xs generalizing b with
  | nil => rfl
  | cons x xs ih =>
    rw [List.foldl_cons, machine_step _ _ (v _ (by simp)), List.foldl_cons]
    exact ih _ (fun y hy => v y (by simp [hy]))

def machineCalculate (version : Int) (flag : Bool) (m : MTP) (xs : List Input) : Bounds :=
  if enabled version flag then decode (xs.foldl (machineStep m) (encode (-1,-1))) else (-1,-1)

theorem machine_calculate (v : Int) (f : Bool) (m : MTP) (xs : List Input)
    (r : ∀ x ∈ xs, room m x) :
    machineCalculate v f m xs = calculate v f m xs := by
  have fits : fitsPair (-1, -1) := by unfold fitsPair; decide
  rw [machineCalculate, calculate, machine_fold m _ _ r, word_fold m _ _ fits r]

end BTQ.SequenceLocks

-- Independently state the public contract with literal parameters.
open BTQ.SequenceLocks in
example (v : Int) (f : Bool) (m : MTP) (h t : Nat) (xs : List Input)
    (r : ∀ x ∈ xs, room m x) :
    evaluate h t (machineCalculate v f m xs) = true ↔
      ((v % 4294967296 ≥ 2 ∧ f = true) → ∀ x ∈ xs, eligible m h t x) := by
  rw [machine_calculate v f m xs r, sequence_iff]
