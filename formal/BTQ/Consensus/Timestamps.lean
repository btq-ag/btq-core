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

end BTQ.Timestamps

-- Pin the advertised conclusion separately from the model definitions.
example (xs : List Int) (now t : Int) :
    BTQ.Timestamps.accepts xs now t = true ↔ BTQ.Timestamps.mtp xs < t ∧ t ≤ now + 900 :=
  BTQ.Timestamps.bounds xs now t
