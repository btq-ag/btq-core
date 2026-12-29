/-
Distributed under the MIT software license, see the accompanying file COPYING.
-/
import Std

/-!
# BTQ block weight

Sizes are byte counts. The stripped encoding omits witness data. The full
encoding includes the marker, flag and stack framing when present.
Only the two size comparisons are modeled, not block acceptance.
-/
namespace BTQ.BlockWeight

def scale : Nat := 16
def limit : Nat := 8_000_000

/-- CheckBlock's stripped-size term, before its comparison with the limit. -/
def early (s : Nat) : Nat := s * scale

/-- GetBlockWeight, used by ContextualCheckBlock. -/
def weight (s t : Nat) : Nat := s * (scale - 1) + t

/-- An independent budget in stripped and additional bytes. -/
def budget (s extra : Nat) : Prop :=
  s ≤ 500_000 ∧ extra ≤ 8_000_000 - 16 * s

theorem decomposition {s t : Nat} (ordered : s ≤ t) :
    weight s t = 16 * s + (t - s) := by
  unfold weight scale
  omega

theorem bounds {s t : Nat} (ordered : s ≤ t) (fits : weight s t ≤ limit) :
    early s ≤ limit ∧ s ≤ 500_000 ∧ t ≤ 8_000_000 := by
  unfold weight limit scale at fits
  unfold early limit scale
  omega

/-- The first conjunct of budget guards subtraction in Nat. -/
theorem final_iff {s t : Nat} (ordered : s ≤ t) :
    weight s t ≤ limit ↔ budget s (t - s) := by
  unfold weight limit scale budget
  omega

theorem both_iff {s t : Nat} (ordered : s ≤ t) :
    (early s ≤ limit ∧ weight s t ≤ limit) ↔ budget s (t - s) := by
  rw [← final_iff ordered]
  exact ⟨And.right, fun h => ⟨(bounds ordered h).1, h⟩⟩

theorem marginal_cost (s t : Nat) :
    weight s (t + 1) = weight s t + 1 ∧
    weight (s + 1) (t + 1) = weight s t + 16 := by
  unfold weight scale
  omega

/-- Every possible stripped size has a sharp frontier in the size model. -/
theorem frontier {s : Nat} (hs : s ≤ 500_000) :
    let t := s + (8_000_000 - 16 * s)
    weight s t = limit ∧ weight s (t + 1) > limit := by
  unfold weight scale limit
  omega

/- Sizes of the unchanged fields and, when present, the encoded input
   stacks (including their length prefixes). The two extra framing bytes
   are the empty input vector marker and the flag in SerializeTransaction. -/
structure TxSize where
  base : Nat
  stacks : Option (List Nat)

def TxSize.extra (tx : TxSize) : Nat :=
  match tx.stacks with
  | none => 0
  | some lengths => 2 + lengths.sum

def TxSize.full (tx : TxSize) : Nat := tx.base + tx.extra

/-- The common prefix covers the header and encoded transaction count. -/
theorem serialization (common : Nat) (txs : List TxSize) :
    common + (txs.map TxSize.full).sum =
    common + (txs.map TxSize.base).sum + (txs.map TxSize.extra).sum := by
  induction txs with
  | nil => simp
  | cons tx rest ih =>
    simp only [List.map_cons, List.sum_cons, TxSize.full]
    omega

/- Machine arithmetic. Each size_t multiplication and addition takes
   place at width n. GetBlockWeight returns the result as int64_t. -/
def earlyWord (n s : Nat) : BitVec n :=
  BitVec.ofNat n s * BitVec.ofNat n scale

def weightWord (n s t : Nat) : BitVec n :=
  BitVec.ofNat n s * BitVec.ofNat n (scale - 1) + BitVec.ofNat n t

def signedWeight (n s t : Nat) : Int :=
  ((weightWord n s t).setWidth 64).toInt

/-- Sufficient input bound independent of whether either test passes.
    Covers size_t of 32 or 64 bits. No conversion loses information. -/
theorem exact_words {n s t : Nat} (width : 32 ≤ n) (ordered : s ≤ t)
    (small : t < 2^28) :
    (earlyWord n s).toNat = early s ∧
    (weightWord n s t).toNat = weight s t ∧
    signedWeight n s t = (weight s t : Int) := by
  have room : 2^32 ≤ 2^n := Nat.pow_le_pow_right (by decide) width
  have he : (earlyWord n s).toNat = early s := by
    unfold earlyWord early scale
    rw [BitVec.toNat_mul, BitVec.toNat_ofNat, BitVec.toNat_ofNat,
      Nat.mod_eq_of_lt (show s < 2^n by omega),
      Nat.mod_eq_of_lt (show 16 < 2^n by omega), Nat.mod_eq_of_lt (by omega)]
  have hw : (weightWord n s t).toNat = weight s t := by
    unfold weightWord weight scale
    rw [BitVec.toNat_add, BitVec.toNat_mul, BitVec.toNat_ofNat, BitVec.toNat_ofNat,
      BitVec.toNat_ofNat, Nat.mod_eq_of_lt (show s < 2^n by omega),
      Nat.mod_eq_of_lt (show 16 - 1 < 2^n by omega),
      Nat.mod_eq_of_lt (show t < 2^n by omega),
      Nat.mod_eq_of_lt (show s * (16 - 1) < 2^n by omega), Nat.mod_eq_of_lt (by omega)]
  refine ⟨he, hw, ?_⟩
  have bound : weight s t < 2^32 := by unfold weight scale; omega
  unfold signedWeight
  rw [BitVec.toInt_eq_toNat_cond, BitVec.toNat_setWidth, hw,
    Nat.mod_eq_of_lt (show weight s t < 2^64 by omega), if_pos (by omega)]

theorem machine_iff {n s t : Nat} (width : 32 ≤ n) (ordered : s ≤ t)
    (small : t < 2^28) :
    ((earlyWord n s).toNat ≤ limit ∧ signedWeight n s t ≤ (limit : Int)) ↔
      budget s (t - s) := by
  obtain ⟨he, _, hw⟩ := exact_words width ordered small
  rw [he, hw, Int.ofNat_le, both_iff ordered]

/-- No size hypothesis is needed in this direction. The budget itself
    implies that the full encoding lies inside the exact arithmetic range. -/
theorem no_false_rejection {n s t : Nat} (width : 32 ≤ n) (ordered : s ≤ t)
    (hb : budget s (t - s)) :
    (earlyWord n s).toNat ≤ limit ∧ signedWeight n s t ≤ (limit : Int) := by
  have ht := (bounds ordered ((final_iff ordered).2 hb)).2.2
  exact (machine_iff width ordered (by omega)).2 hb

/-- Combine the block layout, finite-width operations and independent budget. -/
theorem block_iff (common : Nat) (txs : List TxSize) {n : Nat} (width : 32 ≤ n)
    (small : common + (txs.map TxSize.full).sum < 2^28) :
    let s := common + (txs.map TxSize.base).sum
    let t := common + (txs.map TxSize.full).sum
    ((earlyWord n s).toNat ≤ limit ∧ signedWeight n s t ≤ (limit : Int)) ↔
      budget s (txs.map TxSize.extra).sum := by
  dsimp only
  have layout := serialization common txs
  rw [machine_iff width (by omega) small, layout, Nat.add_sub_cancel_left]

/-- Same size pairs as validation_block_tests/block_weight_boundaries. -/
theorem fixtures :
    weight 500_000 500_000 = limit ∧
    weight 500_001 500_001 = limit + 16 ∧
    weight 499_999 500_015 = limit ∧
    weight 499_999 500_016 = limit + 1 ∧
    early 499_999 ≤ limit ∧ ¬ weight 499_999 500_016 ≤ limit := by
  decide

end BTQ.BlockWeight
