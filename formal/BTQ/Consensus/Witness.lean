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

/-- Reconstruct every admissible path from the arguments without
    reordering them. A valid control cannot be confused with an annex. -/
theorem control_not_annex {c : Item} (good : wellFormed c) : c.head? ≠ some 0x50 := by
  obtain ⟨_, b, hb, bit⟩ := good
  rw [hb]
  intro eq
  have : b = 0x50 := Option.some.inj eq
  rw [this] at bit
  contradiction

theorem construct (args : Stack) (script c : Item) (good : wellFormed c) :
    commitment (args ++ [script, c]) = some (args, script, c) := by
  have h := control_not_annex good
  apply (commitment_iff _ _ _ _).mpr
  refine ⟨?_, good⟩
  rw [post, List.reverse_append]
  change (strip (c :: script :: args.reverse)).2.reverse = _
  rw [strip, if_neg h]
  simp

theorem construct_annex (args : Stack) (script c a : Item) (good : wellFormed c)
    (tag : a.head? = some 0x50) :
    annex (args ++ [script, c, a]) = some a ∧
    commitment (args ++ [script, c, a]) = some (args, script, c) := by
  constructor
  · rw [annex, List.reverse_append]
    change (strip (a :: c :: script :: args.reverse)).1 = _
    rw [strip, if_pos tag]
  · apply (commitment_iff _ _ _ _).mpr
    refine ⟨?_, good⟩
    rw [post, List.reverse_append]
    change (strip (a :: c :: script :: args.reverse)).2.reverse = _
    rw [strip, if_pos tag]
    simp

/-- A characterization on the original byte stack, eliminating post and
    giving a left and right inverse for both possible witness shapes. -/
theorem original_iff (xs args : Stack) (script c : Item) :
    commitment xs = some (args, script, c) ↔ wellFormed c ∧
      (xs = args ++ [script, c] ∨
        ∃ a, a.head? = some 0x50 ∧ xs = args ++ [script, c, a]) := by
  constructor
  · intro ok
    obtain ⟨shape, good⟩ := (commitment_iff _ _ _ _).mp ok
    have h := removal xs
    rw [shape] at h
    refine ⟨good, ?_⟩
    cases e : annex xs with
    | none => left; simpa [e] using h
    | some a =>
      right
      exact ⟨a, ((annex_iff xs a).mp e).2.2, by simpa [e] using h⟩
  · rintro ⟨good, rfl | ⟨a, tag, rfl⟩⟩
    · exact construct _ _ _ good
    · exact (construct_annex _ _ _ _ good tag).2

theorem unique_depth {c : Item} (good : wellFormed c) :
    ∃ d : Nat, d ≤ 128 ∧ c.length = 1 + 32*d ∧
      ∀ d' : Nat, c.length = 1 + 32*d' → d' = d := by
  obtain ⟨d, bound, size⟩ := good.1
  exact ⟨d, bound, size, fun _ _ => by omega⟩

/-- Split the path following the first control byte, in wire order. -/
def nodes : Nat → Item → List Item
  | 0, _ => []
  | n+1, bs => bs.take 32 :: nodes n (bs.drop 32)

theorem path_roundtrip (n : Nat) (bs : Item) (h : bs.length = 32 * n) :
    (nodes n bs).length = n ∧ (nodes n bs).flatten = bs ∧
      ∀ node ∈ nodes n bs, node.length = 32 := by
  induction n generalizing bs with
  | zero =>
    have e : bs = [] := List.length_eq_zero_iff.mp (by omega)
    simp [e, nodes]
  | succ n ih =>
    obtain ⟨len, flat, every⟩ := ih (bs.drop 32) (by rw [List.length_drop]; omega)
    rw [nodes, List.length_cons, len, List.flatten_cons, flat, List.take_append_drop]
    refine ⟨rfl, rfl, ?_⟩
    intro a ha
    rcases List.mem_cons.mp ha with rfl|ha
    · rw [List.length_take]; omega
    · exact every _ ha

/-- Bounds for every Core subspan, including the exact starting offset
    of the terminal node. The path is fully consumed with no trailing bytes. -/
theorem control_path {xs args : Stack} {script c : Item}
    (pass : commitment xs = some (args, script, c)) :
    ∃ d : Nat, d ≤ 128 ∧ (nodes d c.tail).flatten = c.tail ∧
      (nodes d c.tail).length = d ∧ (∀ a ∈ nodes d c.tail, a.length = 32) ∧
      (∀ i, i < d → 1 + 32*i + 32 ≤ c.length) ∧ 1 + 32*d = c.length := by
  obtain ⟨d, hd, hc, _⟩ := unique_depth ((original_iff _ _ _ _).mp pass).1
  obtain ⟨len, flat, every⟩ := path_roundtrip d c.tail (by rw [List.length_tail]; omega)
  exact ⟨d, hd, flat, len, every, by intro i hi; omega, hc.symm⟩

theorem encoded_path (b : BitVec 8) (siblings : List Item)
    (odd : b.toNat % 2 = 1) (maxDepth : siblings.length ≤ 128)
    (width : ∀ s ∈ siblings, s.length = 32) :
    wellFormed (b :: siblings.flatten) := by
  have len : siblings.flatten.length = 32 * siblings.length := by
    clear maxDepth
    induction siblings with
    | nil => simp
    | cons s ss ih =>
      rw [List.flatten_cons, List.length_append, width s (by simp),
          ih (fun a h => width _ (by simp [h])), List.length_cons]; omega
  exact ⟨⟨siblings.length, maxDepth, by rw [List.length_cons, len]; omega⟩, b, rfl, odd⟩

end BTQ.Witness

-- Independently state the public contract with literal parameters.
open BTQ.Witness in
example (xs args : Stack) (s c : Item) :
    commitment xs = some (args, s, c) ↔
      ((∃ d : Nat, d ≤ 128 ∧ c.length = 1 + 32 * d) ∧
       ∃ b, c.head? = some b ∧ b.toNat % 2 = 1) ∧
      (xs = args ++ [s, c] ∨ ∃ a, a.head? = some 0x50 ∧ xs = args ++ [s, c, a]) :=
  original_iff xs args s c
