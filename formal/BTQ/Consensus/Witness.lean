/-
Distributed under the MIT software license, see the accompanying file COPYING.
-/
import Std

/-!
# BTQ-306 · P2MR witness structure

The caller selected the native 32-byte v2 branch with P2MR enabled.
Public stacks run bottom to top. Helpers consume reversed lists so that
popping the last witness item becomes taking the head. No hash is evaluated.
-/
namespace BTQ.Witness

abbrev Item := List (BitVec 8)
abbrev Stack := List Item
abbrev Call := Stack × Item × Item

def strip : Stack → Option Item × Stack
  | a :: b :: rest =>
    if a.head? = some 0x50 then (some a, b :: rest) else (none, a :: b :: rest)
  | xs => (none, xs)

def annex (xs : Stack) := (strip xs.reverse).1
def post (xs : Stack) := (strip xs.reverse).2.reverse

private theorem strip_iff (xs : Stack) (a : Item) :
    (strip xs).1 = some a ↔ 2 ≤ xs.length ∧ xs.head? = some a ∧ a.head? = some 0x50 := by
  match xs with
  | [] | [_] => simp [strip]
  | y :: z :: ys =>
    by_cases tag : y.head? = some 0x50
    · rw [strip, if_pos tag]; simp; rintro rfl; exact tag
    · rw [strip, if_neg tag]; simp; rintro rfl; exact tag

theorem annex_iff (xs : Stack) (a : Item) :
    annex xs = some a ↔ 2 ≤ xs.length ∧ xs.getLast? = some a ∧ a.head? = some 0x50 := by
  simp [annex, strip_iff]

theorem removal (xs : Stack) :
    xs = post xs ++ (annex xs).toList := by
  have h : ∀ r : Stack, r.reverse = (strip r).2.reverse ++ (strip r).1.toList := by
    intro r
    match r with
    | [] | [_] => simp [strip]
    | a :: b :: rest => rw [strip]; split <;> simp
  simpa only [post, annex, List.reverse_reverse] using h xs.reverse

def sizeOK (n : Nat) : Bool :=
  !(decide (n < 1) || decide (n > 1 + 32 * 128) || decide ((n - 1) % 32 ≠ 0))

theorem size_iff (n : Nat) :
    sizeOK n = true ↔ ∃ d : Nat, d ≤ 128 ∧ n = 1 + 32 * d := by
  simp only [sizeOK, Bool.not_eq_true', Bool.or_eq_false_iff, decide_eq_false_iff_not]
  constructor
  · intro h
    exact ⟨(n-1)/32, by omega, by omega⟩
  · rintro ⟨d, hd, he⟩
    omega

def checkControl (c : Item) : Bool :=
  sizeOK c.length && (match c with
    | [] => false
    | b :: _ => decide (b &&& 1 = 1))

def wellFormed (c : Item) : Prop :=
  (∃ d : Nat, d ≤ 128 ∧ c.length = 1 + 32 * d) ∧
    ∃ b, c.head? = some b ∧ b.toNat % 2 = 1

theorem control_iff (c : Item) : checkControl c = true ↔ wellFormed c := by
  cases c with
  | nil => simp [checkControl, wellFormed]
  | cons b bs =>
    have low : (b &&& 1) = 1 ↔ b.toNat % 2 = 1 := by
      rw [BitVec.toNat_eq, BitVec.toNat_and]
      change (b.toNat &&& (2^1 - 1)) = 1 ↔ _
      rw [Nat.and_two_pow_sub_one_eq_mod]
    simp only [checkControl, Bool.and_eq_true, decide_eq_true_eq, low, wellFormed, size_iff]
    simp

def pop : Stack → Option Call
  | c :: script :: rest =>
    if checkControl c then some (rest.reverse, script, c) else none
  | _ => none

def commitment (xs : Stack) : Option Call := pop (strip xs.reverse).2

private theorem pop_iff (rev args : Stack) (script c : Item) :
    pop rev = some (args, script, c) ↔
      rev = c :: script :: args.reverse ∧ wellFormed c := by
  match rev with
  | [] | [_] => simp [pop]
  | y :: z :: ys =>
    simp only [pop]
    split
    · rename_i h
      simp only [Option.some.injEq, Prod.mk.injEq, List.cons.injEq, List.reverse_eq_iff]
      constructor
      · rintro ⟨hr, rfl, rfl⟩
        exact ⟨⟨rfl, rfl, hr⟩, (control_iff _).mp h⟩
      · rintro ⟨⟨rfl, rfl, hr⟩, _⟩
        exact ⟨hr, rfl, rfl⟩
    · rename_i h
      simp only [reduceCtorEq, List.cons.injEq, false_iff]
      rintro ⟨⟨rfl, _, _⟩, good⟩
      exact h ((control_iff _).mpr good)

/-- Exact call arguments, including the untouched order of all preceding items. -/
theorem commitment_iff (xs args : Stack) (script c : Item) :
    commitment xs = some (args, script, c) ↔
      post xs = args ++ [script, c] ∧ wellFormed c := by
  rw [commitment, pop_iff, post, List.reverse_eq_iff]
  simp

theorem singleton (x : Item) : commitment [x] = none := by
  simp [commitment, strip, pop]

set_option synthInstance.maxSize 4096 in
theorem fixtures :
    commitment [] = none ∧ annex [[0x50]] = none ∧
    commitment [[0x51], [0x50]] = none ∧ annex [[0x51], []] = none ∧
    commitment [[1], [2], [0x51], [0xc1], [0x50, 7]] = some ([[1], [2]], [0x51], [0xc1]) ∧
    commitment [[0x51], [0xc1]] = some ([], [0x51], [0xc1]) ∧
    commitment [[0x51], [0xc0]] = none ∧ commitment [[0x51], []] = none ∧
    sizeOK 0 = false ∧ sizeOK 1 = true ∧ sizeOK 32 = false ∧ sizeOK 33 = true ∧
    sizeOK 4097 = true ∧ sizeOK 4098 = false := by decide

end BTQ.Witness
