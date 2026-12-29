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

abbrev U256 := BitVec 256

private def u (a : Nat) : U256 := BitVec.ofNat 256 a

private theorem u_eq {a : Nat} (h : a < 2^256) : (u a).toNat = a := by
  rw [u, BitVec.toNat_ofNat, Nat.mod_eq_of_lt h]

/-- The exact quotient and reconstructed remainder, including the fixed-width
    multiplication and subtraction. This works for both divisors in the node. -/
def divParts (x d : U256) := (x / d, x - (x / d) * d)

theorem divParts_exact (x d : U256) :
    (divParts x d).1.toNat = x.toNat / d.toNat ∧
    (divParts x d).2.toNat = x.toNat - x.toNat / d.toNat * d.toNat := by
  have lo := Nat.div_mul_le_self x.toNat d.toNat
  have product : (x / d * d).toNat = x.toNat / d.toNat * d.toNat := by
    rw [BitVec.toNat_mul, BitVec.toNat_udiv, Nat.mod_eq_of_lt (Nat.lt_of_le_of_lt lo x.isLt)]
  have le : x / d * d ≤ x := by rw [BitVec.le_def, product]; exact lo
  exact ⟨BitVec.toNat_udiv, by simp only [divParts, BitVec.toNat_sub_of_le le, product]⟩

def wordSums : List Sample → U256 × U256
  | [] => (0, 0)
  | x :: xs =>
    let here := divParts (u x.target) (u 144)
    let tail := wordSums xs
    (here.1 + tail.1, here.2 + tail.2)

theorem sums_exact (xs : List Sample) (size : xs.length ≤ 144)
    (valid : ∀ x ∈ xs, x.target ≤ limit) :
    (wordSums xs).1.toNat * 144 + (wordSums xs).2.toNat = total xs ∧
    (wordSums xs).2.toNat ≤ 143 * xs.length := by
  induction xs with
  | nil => decide
  | cons x xs ih =>
    have lt : limit < 2^256 := by decide
    have hx := valid x (by simp)
    have ht : ∀ y ∈ xs, y.target ≤ limit := fun y hy => valid _ (by simp [hy])
    rw [List.length_cons] at size
    have tail := ih (by omega) ht
    have bound := Nat.le_trans (target_bound (x :: xs) valid)
      (Nat.mul_le_mul_right limit size)
    have sum : total (x :: xs) = x.target + total xs := by simp [total]
    obtain ⟨q, r⟩ := divParts_exact (u x.target) (u 144)
    rw [u_eq (Nat.lt_of_le_of_lt hx lt), u_eq (by decide : 144 < 2^256)] at q r
    simp only [wordSums, BitVec.toNat_add, q, r, List.length_cons]
    omega

def wordAverage (xs : List Sample) : U256 :=
  (wordSums xs).1 + (wordSums xs).2 / u 144

theorem average_word_exact (xs : List Sample) (size : xs.length ≤ 144)
    (valid : ∀ x ∈ xs, x.target ≤ limit) :
    (wordAverage xs).toNat = total xs / 144 := by
  have ht := Nat.le_trans (target_bound xs valid) (Nat.mul_le_mul_right limit size)
  have lt : limit < 2^256 := by decide
  have h := (sums_exact xs size valid).1
  rw [wordAverage, BitVec.toNat_add, BitVec.toNat_udiv, u_eq (by decide : 144 < 2^256)]
  omega

/-- The guarded multiply and final clamp executed on 256-bit words. -/
def wordRescale (a : U256) (w : BitVec 32) : U256 :=
  let s := w.setWidth 256
  let qr := divParts a (u k)
  if qr.1 > u limit / s then u limit else
    let raw := qr.1 * s + qr.2 * s / u k
    if raw > u limit then u limit else raw

theorem rescale_word_exact (a : U256) (w : BitVec 32)
    (ha : a.toNat ≤ limit) (hw : w.toNat ≤ 3758400) :
    (wordRescale a w).toNat = rescale a.toNat w.toNat := by
  have hw' : (w.setWidth 256).toNat = w.toNat := by
    rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by omega)]
  have hl := u_eq (by decide : limit < 2^256)
  have hk := u_eq (by decide : k < 2^256)
  obtain ⟨q, r⟩ := divParts_exact a (u k)
  rw [hk] at q r
  obtain ⟨_, _, prod, rem, sum, _⟩ := widths ha hw
  have p1 : ((divParts a (u k)).1 * w.setWidth 256).toNat = a.toNat / k * w.toNat := by
    rw [BitVec.toNat_mul, q, hw', Nat.mod_eq_of_lt prod]
  have p2 : ((divParts a (u k)).2 * w.setWidth 256 / u k).toNat =
      (a.toNat - a.toNat / k * k) * w.toNat / k := by
    rw [BitVec.toNat_udiv, BitVec.toNat_mul, r, hw', hk, Nat.mod_eq_of_lt rem]
  have p3 : ((divParts a (u k)).1 * w.setWidth 256 +
      (divParts a (u k)).2 * w.setWidth 256 / u k).toNat =
      a.toNat / k * w.toNat + (a.toNat - a.toNat / k * k) * w.toNat / k := by
    rw [BitVec.toNat_add, p1, p2, Nat.mod_eq_of_lt sum]
  simp only [wordRescale, rescale, gt_iff_lt, BitVec.lt_def, p3, q, hl,
    BitVec.toNat_udiv, hw']
  split <;> first | exact hl | split <;> first | exact hl | exact p3

theorem target_word (t : Int) (xs : List Sample) (size : xs.length = 144)
    (valid : ∀ x ∈ xs, x.target ≤ limit) :
    (wordRescale (wordAverage xs) (BitVec.ofNat 32 (W t xs))).toNat =
      min limit (total xs / 144 * W t xs / 626400) := by
  have ha := average_word_exact xs (by omega) valid
  have bounds := prefix_bounds t xs (by omega) valid
  simp only [average_eq, weight_eq] at bounds
  obtain ⟨_, _, bound, _, _, lo, hi⟩ := bounds
  have hw : (BitVec.ofNat 32 (W t xs)).toNat = W t xs := by
    rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega)]
  rw [rescale_word_exact _ _ (by rwa [ha]) (by rwa [hw]), ha, hw, rescale_eq _ _ lo]

/-- Positive compact encoding. The exponent counts big-endian bytes. When
    the leading sign bit is occupied, give the mantissa one fewer byte. -/
def byteCount (x : Nat) := if x = 0 then 0 else x.log2 / 8 + 1

def leading (x : Nat) :=
  let n := byteCount x
  if n ≤ 3 then x * 256^(3 - n) else x / 256^(n - 3)

def exponent (x : Nat) := byteCount x + (if 2^23 ≤ leading x then 1 else 0)
def magnitude (x : Nat) := if 2^23 ≤ leading x then leading x / 256 else leading x
def compact (x : Nat) := exponent x * 2^24 + magnitude x

def unpack (c : Nat) :=
  let n := c / 2^24
  let m := c % 2^23
  if n ≤ 3 then m / 256^(3-n) else m * 256^(n-3)

theorem byte_bound (x : Nat) : x < 256^(byteCount x) := by
  by_cases h : x = 0
  · subst x; decide
  rw [show 256 = 2^8 by decide, ← Nat.pow_mul, ← Nat.log2_lt h, byteCount, if_neg h]
  omega

theorem leading_bound (x : Nat) : leading x < 2^24 := by
  have h := byte_bound x
  change leading x < 256^3
  simp only [leading]
  split
  · rename_i small
    have a := Nat.mul_lt_mul_of_pos_right h (Nat.pow_pos (n := 3 - byteCount x) (by decide : 0 < 256))
    rwa [← Nat.pow_add, Nat.add_sub_of_le small] at a
  · rename_i large
    rw [Nat.div_lt_iff_lt_mul (Nat.pow_pos (by decide)), ← Nat.pow_add, Nat.add_sub_of_le (by omega)]
    exact h

theorem compact_fields {x : Nat} (hx : x < 2^256) :
    compact x < 2^32 ∧ compact x / 2^24 = exponent x ∧
      compact x % 2^24 = magnitude x ∧ magnitude x < 2^23 := by
  have hb : byteCount x ≤ 32 := by
    unfold byteCount
    split
    · decide
    · rename_i ne; have := (Nat.log2_lt ne).mpr hx; omega
  have ha := leading_bound x
  unfold compact magnitude exponent
  split <;> omega

/-- The exact loss of precision at the compact-format boundary. -/
theorem compact_rounding {x : Nat} (hx : x < 2^256) :
    let u := 256^(exponent x - 3)
    unpack (compact x) = x / u * u := by
  obtain ⟨_,he,hm,hs⟩ := compact_fields hx
  have hm' : compact x % 2^23 = magnitude x := by omega
  simp only [unpack, he, hm']
  unfold exponent magnitude
  by_cases short : byteCount x ≤ 3
  · have lead : leading x = x * 256^(3 - byteCount x) := by simp [leading, short]
    simp only [lead]
    have cases' : byteCount x = 0 ∨ byteCount x = 1 ∨ byteCount x = 2 ∨ byteCount x = 3 := by omega
    rcases cases' with h|h|h|h <;> rw [h] <;>
      split <;> simp (config := { decide := true }) only [Nat.reduceAdd, Nat.reduceSub,
        Nat.reducePow, Nat.reduceLeDiff, if_true, if_false] <;> omega
  · have lead : leading x = x / 256^(byteCount x - 3) := by simp [leading, short]
    split
    · rw [if_neg (by omega), lead, Nat.div_div_eq_div_mul,
          show byteCount x + 1 - 3 = (byteCount x - 3) + 1 by omega, Nat.pow_succ]
    · rw [Nat.add_zero, if_neg short, lead]

theorem compact_error {x : Nat} (hx : x < 2^256) :
    unpack (compact x) ≤ x ∧ x < unpack (compact x) + 256^(exponent x - 3) := by
  rw [compact_rounding hx]
  let u := 256^(exponent x - 3)
  have h := Nat.mod_lt x (show 0 < u from Nat.pow_pos (by decide))
  have t := Nat.mod_add_div x u
  rw [Nat.mul_comm u] at t
  unfold u at h t
  exact ⟨Nat.div_mul_le_self _ _, by omega⟩

abbrev I64 := BitVec 64
def timestamp (t : Int) := 0 ≤ t ∧ t < 2^32

def wordTerm (i : Nat) (t prev : Int) : I64 :=
  let delta := BitVec.ofInt 64 t - BitVec.ofInt 64 prev
  let clipped := max (min delta.toInt 360) (-360)
  BitVec.ofInt 64 clipped * BitVec.ofNat 64 i

def wordTime (i : Nat) (prev : Int) (acc : I64) : List Sample → I64
  | [] => acc
  | x :: xs => wordTime (i+1) x.time (acc + wordTerm i x.time prev) xs

theorem term_exact (i : Nat) (hi : i ≤ 144) {t prev : Int}
    (ht : timestamp t) (hp : timestamp prev) :
    (wordTerm i t prev).toInt = i * clamp (t - prev) ∧
      -(360 * (i : Int)) ≤ (wordTerm i t prev).toInt ∧
      (wordTerm i t prev).toInt ≤ 360 * (i : Int) := by
  unfold timestamp at ht hp
  have hdelta : (BitVec.ofInt 64 t - BitVec.ofInt 64 prev).toInt = t - prev := by
    rw [BitVec.toInt_sub, BitVec.toInt_ofInt, BitVec.toInt_ofInt,
        Int.bmod_eq_self_of_le (n := t) (by omega) (by omega),
        Int.bmod_eq_self_of_le (n := prev) (by omega) (by omega),
        Int.bmod_eq_self_of_le (by omega) (by omega)]
  have hclamp : max (min (t-prev) 360) (-360) = clamp (t-prev) := by unfold clamp; omega
  have lo : -360 ≤ clamp (t-prev) := by unfold clamp; omega
  have up : clamp (t-prev) ≤ 360 := by unfold clamp; omega
  have h1 := Int.mul_le_mul_of_nonneg_left lo (Int.ofNat_nonneg i)
  have h2 := Int.mul_le_mul_of_nonneg_left up (Int.ofNat_nonneg i)
  rw [Int.mul_neg] at h1
  simp only [wordTerm, hdelta, hclamp, BitVec.toInt_mul, BitVec.toInt_ofInt, BitVec.toInt_ofNat]
  rw [Int.bmod_eq_self_of_le (n := clamp (t-prev)) (by omega) (by omega),
      Int.bmod_eq_self_of_le (n := (i : Int)) (by omega) (by omega),
      Int.mul_comm (clamp (t-prev)) (i : Int), Int.bmod_eq_self_of_le (by omega) (by omega)]
  omega

theorem time_exact (xs : List Sample) (i : Nat) (prev : Int) (acc : I64)
    (size : i + xs.length ≤ 145) (before : timestamp prev)
    (valid : ∀ x ∈ xs, timestamp x.time)
    (lo : -3758400 ≤ acc.toInt - 360 * (indices i xs.length : Int))
    (hi : acc.toInt + 360 * (indices i xs.length : Int) ≤ 3758400) :
    (wordTime i prev acc xs).toInt = acc.toInt + weighted i prev xs := by
  induction xs generalizing i prev acc with
  | nil => simp [wordTime, weighted]
  | cons x xs ih =>
    have t := valid x (by simp)
    obtain ⟨eq,lower,upper⟩ := term_exact i (by simp at size; omega) t before
    simp only [List.length_cons, indices, Int.natCast_add, Int.mul_add] at lo hi
    have add : (acc + wordTerm i x.time prev).toInt = acc.toInt + (wordTerm i x.time prev).toInt := by
      rw [BitVec.toInt_add, Int.bmod_eq_self_of_le (by omega) (by omega)]
    rw [wordTime, weighted, ih (i+1) x.time _ (by simp at size; omega) t
      (fun y hy => valid y (by simp [hy])) (by rw [add]; omega) (by rw [add]; omega),
      add, eq, Int.add_assoc]

/-- Result of the selected LWMA branch for an existing window, using the
    signed loop, unsigned target operations, and a 32-bit compact return. -/
def computed (start : Int) (xs : List Sample) : BitVec 32 :=
  let w := (max 1 (wordTime 1 start 0 xs).toInt).toNat
  let raw := (wordRescale (wordAverage xs) (BitVec.ofNat 32 w)).toNat
  BitVec.ofNat 32 (compact raw)

set_option maxRecDepth 4096 in
theorem computed_eq (start : Int) (xs : List Sample) (count : xs.length = 144)
    (first : timestamp start) (valid : ∀ x ∈ xs, timestamp x.time ∧ x.target ≤ limit) :
    (computed start xs).toNat = compact (min limit (total xs / 144 * W start xs / 626400)) := by
  have i : indices 1 xs.length = 10440 := by rw [count]; decide
  have ht := time_exact xs 1 start 0 (by omega) first (fun x h => (valid x h).1)
    (by rw [i]; decide) (by rw [i]; decide)
  have bound : min limit (total xs / 144 * W start xs / 626400) < 2^256 :=
    Nat.lt_of_le_of_lt (Nat.min_le_left _ _) (by decide)
  have eq : (max 1 (wordTime 1 start 0 xs).toInt).toNat = W start xs := by
    rw [ht, show (0 : I64).toInt = 0 by decide, Int.zero_add]; rfl
  unfold computed
  simp only [eq]
  rw [target_word start xs count (fun x h => (valid x h).2), BitVec.toNat_ofNat,
    Nat.mod_eq_of_lt (compact_fields bound).1]

end BTQ.Lwma

-- Independently state the public contract with literal parameters.
example (enc : Nat → Nat) (h : Nat) (hh : 144 ≤ h) (t : Int) (xs : List BTQ.Lwma.Sample) :
    BTQ.Lwma.next enc h t xs =
      enc (min 0x00000377ae000000000000000000000000000000000000000000000000000000
        (BTQ.Lwma.total xs / 144 * BTQ.Lwma.W t xs / 626400)) :=
  BTQ.Lwma.formula enc hh t xs

open BTQ.Lwma in
example (s : Int) (xs : List Sample) (count : xs.length = 144)
    (start : timestamp s) (all : ∀ x ∈ xs, timestamp x.time ∧ x.target ≤ limit) :
    (computed s xs).toNat = compact (min limit (total xs / 144 * W s xs / 626400)) :=
  computed_eq s xs count start all
