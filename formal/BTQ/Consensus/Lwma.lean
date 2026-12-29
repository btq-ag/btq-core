/-
Distributed under the MIT software license, see the accompanying file COPYING.
-/
import Std

/-!
# BTQ-298 · Mainnet linearly weighted moving average

The starting timestamp is the ancestor at height h - 144. The samples
are its successors in increasing height order through the parent.
Compact targets have already been decoded. Encoding is a parameter.
-/
namespace BTQ.Lwma

def limit : Nat := 0x00000377ae000000000000000000000000000000000000000000000000000000
def k : Nat := 144 * (144 + 1) * 60 / 2

structure Sample where
  time : Int
  target : Nat

structure Totals where
  q : Nat
  r : Nat
  seconds : Int

def empty : Totals := ⟨0, 0, 0⟩

/-- The three running totals in the loop. i is the next weight. -/
def scan (i : Nat) (prev : Int) (s : Totals) : List Sample → Totals
  | [] => s
  | x :: xs =>
    let t := max (min (x.time - prev) (6 * 60)) (-(6 * 60))
    let q := x.target / 144
    scan (i + 1) x.time
      ⟨s.q + q, s.r + (x.target - q * 144), s.seconds + t * i⟩ xs

def average (s : Totals) : Nat := s.q + s.r / 144
def weight (s : Totals) : Nat := (max s.seconds 1).toNat

/-- The guarded quotient product and the final saturation are distinct. -/
def rescale (a w : Nat) : Nat :=
  let q := a / k
  let r := a - q * k
  if q > limit / w then limit
  else
    let raw := q * w + (r * w) / k
    if raw > limit then limit else raw

def next (encode : Nat → Nat) (height : Nat) (start : Int) (xs : List Sample) : Nat :=
  if height < 144 then encode limit else
    let s := scan 1 start empty xs
    encode (rescale (average s) (weight s))

/- Independent sums. The weighted sum multiplies on the other side
   and clamps with the lower endpoint first. -/
def total (xs : List Sample) := (xs.map Sample.target).sum

def clamp (t : Int) := min 360 (max (-360) t)

def weighted (i : Nat) (prev : Int) : List Sample → Int
  | [] => 0
  | x :: xs => i * clamp (x.time - prev) + weighted (i + 1) x.time xs

def W (start : Int) (xs : List Sample) : Nat := (max 1 (weighted 1 start xs)).toNat

theorem scan_spec (i : Nat) (prev : Int) (s : Totals) (xs : List Sample) :
    let z := scan i prev s xs
    z.q * 144 + z.r = s.q * 144 + s.r + total xs ∧
    z.r ≤ s.r + 143 * xs.length ∧
    z.seconds = s.seconds + weighted i prev xs := by
  induction xs generalizing i prev s with
  | nil => simp [scan, total, weighted]
  | cons x xs ih =>
    simp only [scan, weighted, List.length_cons]
    have h := ih (i+1) x.time
      ⟨s.q + x.target / 144, s.r + (x.target - x.target / 144 * 144),
        s.seconds + max (min (x.time - prev) (6 * 60)) (-(6 * 60)) * i⟩
    have hc : max (min (x.time - prev) (6 * 60)) (-(6 * 60)) = clamp (x.time - prev) := by
      unfold clamp
      omega
    rw [hc, Int.mul_comm (clamp _)] at h ⊢
    simp only [total, List.map_cons, List.sum_cons] at *
    omega

theorem average_eq (start : Int) (xs : List Sample) :
    average (scan 1 start empty xs) = total xs / 144 := by
  have h := (scan_spec 1 start empty xs).1
  simp only [empty, Nat.zero_mul, Nat.zero_add] at h ⊢
  unfold average
  omega

theorem weight_eq (start : Int) (xs : List Sample) :
    weight (scan 1 start empty xs) = W start xs := by
  rw [weight, (scan_spec 1 start empty xs).2.2, W]
  simp [empty, Int.max_comm]

/-- Dividing before multiplying preserves the floor when the remainder is retained. -/
theorem split_exact (a w : Nat) :
    (a / k) * w + (a - (a / k) * k) * w / k = a * w / 626400 := by
  have h : a * w = k * (a / k * w) + (a - a / k * k) * w := by
    rw [← Nat.mul_assoc, ← Nat.add_mul, Nat.mul_comm k, Nat.add_sub_of_le (Nat.div_mul_le_self _ _)]
  rw [h]
  exact (Nat.mul_add_div (by decide : 0 < k) _ _).symm

theorem rescale_eq (a w : Nat) (positive : 0 < w) :
    rescale a w = min limit (a * w / 626400) := by
  unfold rescale
  simp only
  rw [split_exact]
  split
  · rename_i h
    have hq : limit < a / k * w := (Nat.div_lt_iff_lt_mul positive).mp h
    apply (Nat.min_eq_left _).symm
    rw [← split_exact]
    exact Nat.le_trans (Nat.le_of_lt hq) (Nat.le_add_right _ _)
  · split <;> omega

theorem early (encode : Nat → Nat) {height : Nat} (h : height < 144)
    (start : Int) (xs : List Sample) : next encode height start xs = encode limit := by
  simp [next, h]

/-- The arithmetic identity is valid for any list. The mainnet window has length 144. -/
theorem formula (encode : Nat → Nat) {height : Nat} (h : 144 ≤ height)
    (start : Int) (xs : List Sample) :
    next encode height start xs =
      encode (min limit ((total xs / 144) * W start xs / 626400)) := by
  have hw : 0 < W start xs := by unfold W; omega
  simp only [next, if_neg (Nat.not_lt.mpr h), average_eq, weight_eq, rescale_eq _ _ hw]

/-- Sum of successive indices, so that the bound also covers every loop prefix. -/
def indices (i : Nat) : Nat → Nat
  | 0 => 0
  | n + 1 => i + indices (i+1) n

private theorem indices_mono (i n m : Nat) (h : n ≤ m) :
    indices i n ≤ indices i m := by
  induction m generalizing n i with
  | zero => have : n = 0 := by omega
            simp [this]
  | succ m ih =>
    cases n with
    | zero => simp [indices]
    | succ n => exact Nat.add_le_add_left (ih (i+1) n (by omega)) i

private theorem weighted_bound (i : Nat) (prev : Int) (xs : List Sample) :
    -(360 * (indices i xs.length : Int)) ≤ weighted i prev xs ∧
    weighted i prev xs ≤ 360 * (indices i xs.length : Int) := by
  induction xs generalizing prev i with
  | nil => simp [indices, weighted]
  | cons x xs ih =>
    have hi := ih (i+1) x.time
    have lo := Int.mul_le_mul_of_nonneg_left
      (show -360 ≤ clamp (x.time - prev) by unfold clamp; omega) (Int.ofNat_nonneg i)
    have up := Int.mul_le_mul_of_nonneg_left
      (show clamp (x.time - prev) ≤ 360 by unfold clamp; omega) (Int.ofNat_nonneg i)
    rw [Int.mul_neg] at lo
    simp only [weighted, List.length_cons, indices, Int.natCast_add]
    omega

private theorem target_bound (xs : List Sample) (valid : ∀ x ∈ xs, x.target ≤ limit) :
    total xs ≤ xs.length * limit := by
  induction xs with
  | nil => simp [total]
  | cons x xs ih =>
    have hx := valid x (by simp)
    have ht := ih (fun y hy => valid y (by simp [hy]))
    rw [List.length_cons, Nat.succ_mul]
    simp only [total, List.map_cons, List.sum_cons] at *
    omega

set_option maxRecDepth 4096 in
theorem prefix_bounds (start : Int) (xs : List Sample) (size : xs.length ≤ 144)
    (valid : ∀ x ∈ xs, x.target ≤ limit) :
    let z := scan 1 start empty xs
    z.q ≤ limit ∧ z.r ≤ 20592 ∧ average z ≤ limit ∧
    -3758400 ≤ z.seconds ∧ z.seconds ≤ 3758400 ∧ 1 ≤ weight z ∧ weight z ≤ 3758400 := by
  have hi := indices_mono 1 xs.length 144 size
  have he : indices 1 144 = 10440 := by decide
  rw [he] at hi
  have hw := weighted_bound 1 start xs
  have ht := Nat.le_trans (target_bound xs valid) (Nat.mul_le_mul_right limit size)
  have h := scan_spec 1 start empty xs
  simp only [empty, average, weight, Nat.zero_mul, Nat.zero_add, Int.zero_add] at *
  omega

theorem time_width (a b : Nat) (ha : a < 2^32) (hb : b < 2^32) :
    -(2^63 : Int) ≤ (a : Int) - b ∧ (a : Int) - b < 2^63 := by omega

/-- Numeric bounds for both uint256 remainder constructions and the casts to uint32. -/
theorem widths {a w : Nat} (ha : a ≤ limit) (hw : w ≤ 3758400) :
    a / 144 * 144 ≤ a ∧ a / k * k ≤ a ∧
    a / k * w < 2^256 ∧ (a - a / k * k) * w < 2^256 ∧
    a / k * w + (a - a / k * k) * w / k < 2^256 ∧
    limit < 2^256 ∧ k < 2^32 ∧ w < 2^32 := by
  have hq : a / k ≤ limit / k := by unfold k; omega
  have hr : a - a / k * k < 626400 := by unfold k; omega
  have qp := Nat.mul_le_mul hq hw
  have rp := Nat.mul_le_mul (Nat.le_of_lt hr) hw
  have room : limit / k * 3758400 + 626400 * 3758400 < 2^256 := by decide
  have small := Nat.div_le_self ((a - a / k * k) * w) k
  refine ⟨Nat.div_mul_le_self _ _, Nat.div_mul_le_self _ _, ?_, ?_, ?_,
    by decide, by decide, by omega⟩ <;> omega

/-- Constant spacing and target, starting at the given ancestor. -/
def spaced (prev step : Int) (a : Nat) : Nat → List Sample
  | 0 => []
  | n+1 => ⟨prev + step, a⟩ :: spaced (prev + step) step a n

theorem spaced_sums (prev step : Int) (a i n : Nat) :
    total (spaced prev step a n) = n * a ∧
    weighted i prev (spaced prev step a n) = indices i n * clamp step := by
  induction n generalizing i prev with
  | zero => simp [spaced, weighted, total, indices]
  | succ n ih =>
    obtain ⟨ht, hw⟩ := ih (prev + step) (i+1)
    constructor
    · simp only [total, spaced, List.map_cons, List.sum_cons, Nat.succ_mul] at *
      omega
    · rw [spaced, weighted, hw, indices, Int.natCast_add, Int.add_mul]
      rw [show prev + step - prev = step by omega]

set_option maxRecDepth 4096 in
theorem constant_window (step : Int) (a : Nat) :
    next id 144 0 (spaced 0 step a 144) =
    min limit (a * (max 1 (10440 * clamp step)).toNat / 626400) := by
  obtain ⟨ht, hw⟩ := spaced_sums 0 step a 1 144
  have he : indices 1 144 = 10440 := by decide
  rw [formula id (Nat.le_refl 144), ht, W, hw, he, Nat.mul_div_cancel_left _ (by decide)]
  rfl

/-- Test the shortcut, the final cap alone, and nonzero remainders in both divisions. -/
theorem fixtures :
    next id 143 0 [] = limit ∧
    next id 144 0 (spaced 0 60 626401 144) = 626401 ∧
    next id 144 0 (spaced 0 0 1252800 144) = 2 ∧
    next id 144 0 (spaced 0 (-1) 1252800 144) = 2 ∧
    next id 144 0 (spaced 0 (-361) 1252800 144) = 2 ∧
    next id 144 0 (spaced 0 361 limit 144) = limit ∧
    clamp (-361) = -360 ∧ clamp (-360) = -360 ∧ clamp 360 = 360 ∧ clamp 361 = 360 ∧
    limit / k > limit / 3758400 ∧ rescale limit 3758400 = limit ∧
    (limit / 2 + 1) / k ≤ limit / 1252800 ∧
    rescale (limit / 2 + 1) 1252800 = limit ∧
    average (scan 1 0 empty [⟨1, 143⟩, ⟨2, 2⟩]) = 1 ∧
    rescale 626401 1252801 = 1252803 := by
  simp only [constant_window]
  decide

end BTQ.Lwma

-- Pin the advertised conclusion separately from the model definitions.
example (enc : Nat → Nat) (h : Nat) (hh : 144 ≤ h) (t : Int) (xs : List BTQ.Lwma.Sample) :
    BTQ.Lwma.next enc h t xs =
      enc (min 0x00000377ae000000000000000000000000000000000000000000000000000000
        (BTQ.Lwma.total xs / 144 * BTQ.Lwma.W t xs / 626400)) :=
  BTQ.Lwma.formula enc hh t xs
