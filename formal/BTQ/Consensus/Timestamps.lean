/-
Distributed under the MIT software license, see the accompanying file COPYING.
-/
import Std

/-!
# BTQ-299 · Header timestamps

The input history runs from the parent backwards. Each prepend models
writing to *--pbegin. Times are seconds. We assume now + 900 is representable.
-/
namespace BTQ.Timestamps

def gather : Nat → List Int → List Int → List Int
  | 0, _, buf => buf
  | _ + 1, [], buf => buf
  | k + 1, x :: xs, buf => gather k xs (x :: buf)

theorem gather_eq (k : Nat) (xs buf : List Int) :
    gather k xs buf = (xs.take k).reverse ++ buf := by
  induction k generalizing xs buf with
  | zero => simp [gather]
  | succ k ih => cases xs <;> simp [gather, ih, List.append_assoc]

/-- A small executable sort with comparison by integer timestamp. -/
def insert (x : Int) : List Int → List Int
  | [] => [x]
  | y :: ys => if x ≤ y then x :: y :: ys else y :: insert x ys

def sort : List Int → List Int
  | [] => []
  | x :: xs => insert x (sort xs)

private theorem insert_perm (x : Int) (xs : List Int) :
    (insert x xs).Perm (x :: xs) := by
  induction xs with
  | nil => exact .refl _
  | cons y ys ih =>
    rw [insert]
    split
    · exact .refl _
    · exact (ih.cons y).trans (.swap x y ys)

private theorem insert_sorted (x : Int) {xs : List Int} (h : xs.Pairwise (· ≤ ·)) :
    (insert x xs).Pairwise (· ≤ ·) := by
  induction xs with
  | nil => simp [insert]
  | cons y ys ih =>
    obtain ⟨hy, hs⟩ := List.pairwise_cons.mp h
    rw [insert]
    split
    · exact List.pairwise_cons.mpr ⟨by
        intro v hv
        rcases List.mem_cons.mp hv with rfl | hv
        · assumption
        · have := hy v hv
          omega, List.pairwise_cons.mpr ⟨hy, hs⟩⟩
    · refine List.pairwise_cons.mpr ⟨?_, ih hs⟩
      intro v hv
      rcases List.mem_cons.mp ((insert_perm x ys).mem_iff.mp hv) with rfl | hv
      · omega
      · exact hy _ hv

theorem sort_spec (xs : List Int) :
    (sort xs).Perm xs ∧ (sort xs).Pairwise (· ≤ ·) := by
  induction xs with
  | nil => exact ⟨.refl _, .nil⟩
  | cons x xs ih => exact ⟨(insert_perm x _).trans (ih.1.cons x), insert_sorted x ih.2⟩

def samples (xs : List Int) : List Int := sort (gather 11 xs [])

theorem window (xs : List Int) :
    (samples xs).Perm (xs.take 11) ∧ (samples xs).length = min 11 xs.length ∧
    (samples xs).Pairwise (· ≤ ·) := by
  unfold samples
  rw [gather_eq, List.append_nil]
  obtain ⟨p, h⟩ := sort_spec (xs.take 11).reverse
  exact ⟨p.trans (List.reverse_perm _), by rw [p.length_eq]; simp, h⟩

def mtp (xs : List Int) : Int :=
  let ts := samples xs
  ts.getD (ts.length / 2) 0

/-- In particular the totalizing default cannot be selected with a parent. -/
theorem median_index (xs : List Int) (parent : xs ≠ []) :
    (samples xs)[min 11 xs.length / 2]? = some (mtp xs) := by
  have h := (window xs).2.1
  have hp : 0 < xs.length := by cases xs <;> simp_all
  have idx : (samples xs).length / 2 < (samples xs).length := by omega
  rw [← h, mtp, List.getD_eq_getElem?_getD, List.getElem?_eq_getElem idx]
  rfl

def accepts (xs : List Int) (now header : Int) : Bool :=
  if header ≤ mtp xs then false
  else if header > now + 15 * 60 then false
  else true

theorem bounds (xs : List Int) (now header : Int) :
    accepts xs now header = true ↔ mtp xs < header ∧ header ≤ now + 900 := by
  simp [accepts, Int.not_le, Int.not_lt]

theorem older_irrelevant (xs older : List Int) (full : 11 ≤ xs.length) :
    mtp (xs ++ older) = mtp xs ∧ accepts (xs ++ older) = accepts xs := by
  have eq : samples (xs ++ older) = samples xs := by
    simp only [samples, gather_eq, List.take_append_of_le_length full]
  exact ⟨by simp [mtp, eq], by funext now header; simp [accepts, mtp, eq]⟩

theorem fixtures :
    mtp [7] = 7 ∧ mtp [9, 3] = 9 ∧
    mtp [7, 4, 10, 1, 2, 3, 5, 6, 8, 9] = 6 ∧
    mtp [7, 4, 10, 1, 2, 3, 5, 6, 8, 9, 11] = 6 ∧
    mtp [7, 4, 10, 1, 2, 3, 5, 6, 8, 9, 11, 999] = 6 ∧
    mtp [8, 5, 5, 5, 1] = 5 ∧
    accepts [8, 5, 5, 5, 1] 10 5 = false ∧
    accepts [8, 5, 5, 5, 1] 10 6 = true ∧
    accepts [10] 10 910 = true ∧ accepts [10] 10 911 = false := by decide

private theorem ordered_at (xs : List Int) (sorted : xs.Pairwise (· ≤ ·))
    (i j : Nat) (hi : i < xs.length) (hj : j < xs.length) (h : i < j) :
    xs[i] ≤ xs[j] := by
  induction xs generalizing i j with
  | nil => simp at hi
  | cons x xs ih =>
    obtain ⟨hx, hs⟩ := List.pairwise_cons.mp sorted
    cases j with
    | zero => omega
    | succ j =>
      cases i with
      | zero => exact hx _ (List.getElem_mem (by simp at hj; omega : j < xs.length))
      | succ i =>
        simp only [List.length_cons] at hi hj
        exact ih hs i j (by omega) (by omega) (by omega)

/-- An order-statistic statement independent of the particular sort.
    Ties are admitted on either side and the median occurs in the window. -/
theorem rank (xs : List Int) (parent : xs ≠ []) :
    mtp xs ∈ xs.take 11 ∧
      (∀ i (hi : i < (samples xs).length), i < (samples xs).length / 2 →
        (samples xs)[i] ≤ mtp xs) ∧
      (∀ i (hi : i < (samples xs).length), (samples xs).length / 2 < i →
        mtp xs ≤ (samples xs)[i]) := by
  obtain ⟨perm, len, sorted⟩ := window xs
  have hp : 0 < xs.length := by cases xs <;> simp_all
  have idx : (samples xs).length / 2 < (samples xs).length := by omega
  have m : mtp xs = (samples xs)[(samples xs).length / 2] := by
    rw [mtp, List.getD_eq_getElem?_getD, List.getElem?_eq_getElem idx]
    rfl
  rw [m]
  exact ⟨perm.mem_iff.mp (List.getElem_mem idx),
    fun i hi h => ordered_at _ sorted i _ hi idx h,
    fun i hi h => ordered_at _ sorted _ i idx hi h⟩

/-- Fixed-width inputs and the node's signed 64-bit addition. -/
def wordAccepts (xs : List Int) (now : BitVec 64) (t : BitVec 32) : Bool :=
  if (t.toNat : Int) ≤ mtp xs then false else
    if (t.toNat : Int) > (now + 900).toInt then false else true

theorem word_iff (xs : List Int) (now : BitVec 64) (t : BitVec 32)
    (room : now.toInt + 900 < 2^63) :
    wordAccepts xs now t = true ↔
      mtp xs < (t.toNat : Int) ∧ (t.toNat : Int) ≤ now.toInt + 900 := by
  have lo : -(2^63 : Int) ≤ now.toInt := by
    rw [BitVec.toInt_eq_toNat_cond]
    have h := now.isLt
    split <;> omega
  have add : (now + 900).toInt = now.toInt + 900 := by
    rw [BitVec.toInt_add, show (900 : BitVec 64).toInt = 900 by decide]
    exact Int.bmod_eq_self_of_le (by omega) (by omega)
  rw [wordAccepts, add]
  simp [Int.not_le, Int.not_lt]

/-- Existence includes the unsigned header horizon. The witness is MTP+1. -/
theorem feasible (xs : List Int) (now : Int) (nonneg : 0 ≤ mtp xs) :
    (∃ t : BitVec 32, accepts xs now t.toNat = true) ↔
      mtp xs < now + 900 ∧ mtp xs < 4294967295 := by
  constructor
  · rintro ⟨t, ok⟩
    have ht := t.isLt
    rw [bounds] at ok
    omega
  · intro h
    refine ⟨BitVec.ofNat 32 (mtp xs + 1).toNat, ?_⟩
    rw [bounds, BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega)]
    omega

theorem endpoints :
    accepts [1000] 100 1000 = false ∧ accepts [1000] 100 1001 = false ∧
    accepts [1000] 101 1001 = true ∧ mtp [4, 9] ≠ 4 := by decide

/-- Any sorting algorithm meeting the two postconditions gives exactly the
    same list. In particular, ties and reversal of the gather buffer agree. -/
theorem sorted_unique {xs ys : List Int} (p : xs.Perm ys)
    (a : xs.Pairwise (· ≤ ·)) (b : ys.Pairwise (· ≤ ·)) : xs = ys := by
  induction xs generalizing ys with
  | nil => simpa using p.symm
  | cons x xs ih =>
    cases ys with
    | nil => simp at p
    | cons y ys =>
      obtain ⟨hx, ax⟩ := List.pairwise_cons.mp a
      obtain ⟨hy, bys⟩ := List.pairwise_cons.mp b
      have xy : x ≤ y := by
        rcases List.mem_cons.mp (p.mem_iff.mpr (List.mem_cons_self (a := y) (l := ys))) with
          h|h
        · omega
        · exact hx _ h
      have yx : y ≤ x := by
        rcases List.mem_cons.mp (p.mem_iff.mp (List.mem_cons_self (a := x) (l := xs))) with
          h|h
        · omega
        · exact hy _ h
      obtain rfl := show x = y by omega
      exact congrArg (x :: ·) (ih ((List.perm_cons x).mp p) ax bys)

theorem interchangeable (xs : List Int) (ys : List Int)
    (p : ys.Perm (xs.take 11)) (s : ys.Pairwise (· ≤ ·)) :
    mtp xs = ys.getD (ys.length / 2) 0 := by
  have h := sorted_unique ((window xs).1.trans p.symm) (window xs).2.2 s
  rw [mtp, h]

theorem same_window {xs ys : List Int} (p : (xs.take 11).Perm (ys.take 11)) :
    mtp xs = mtp ys :=
  interchangeable xs _ ((window ys).1.trans p.symm) (window ys).2.2

theorem header_range (xs : List (BitVec 32)) (hp : xs ≠ []) :
    let m := mtp (xs.map (fun x => (x.toNat : Int)))
    0 ≤ m ∧ m < 2^32 := by
  let ts := xs.map (fun x => (x.toNat : Int))
  have mem := List.mem_of_mem_take (rank ts (by simp [ts, hp])).1
  obtain ⟨x, _, hx⟩ := List.mem_map.mp mem
  change 0 ≤ mtp ts ∧ mtp ts < 2^32
  rw [← hx]
  have h := x.isLt
  omega

end BTQ.Timestamps

-- Independently state the public contract with literal parameters.
example (xs : List Int) (now t : Int) :
    BTQ.Timestamps.accepts xs now t = true ↔ BTQ.Timestamps.mtp xs < t ∧ t ≤ now + 900 :=
  BTQ.Timestamps.bounds xs now t
