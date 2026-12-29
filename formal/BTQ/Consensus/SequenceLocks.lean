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

end BTQ.SequenceLocks
