/-
Distributed under the MIT software license, see the accompanying file COPYING.
-/
import Std

/-!
# BTQ-302 · Signature operation cost

The script counters supply unsigned counts. A witness entry is already a cost.
The flag used by the scaling lambda and the height of the block limit are
independent inputs. A per-transaction witness bound suffices for the signed running sums.
-/
namespace BTQ.SigOps

structure Counts where
  legacy : BitVec 32
  p2sh : BitVec 32
  witness : List Nat
  coinbase : Bool

/-- In C++ the cast to uint32_t is after multiplication, before addition. -/
def scale (wide : Bool) (n : BitVec 32) : Nat :=
  let product := n.toNat * 16
  if wide then product else (BitVec.ofNat 32 product).toNat

theorem product_fits (n : BitVec 32) : n.toNat * 16 < 2^63 := by
  have h := n.isLt
  omega

theorem scale_eq (wide : Bool) (n : BitVec 32) :
    scale wide n = if wide then n.toNat * 16 else (n.toNat * 16) % 4294967296 := by
  cases wide <;> simp [scale, BitVec.toNat_ofNat]

def cost (wide p2sh : Bool) (tx : Counts) : Nat :=
  let initial := scale wide tx.legacy
  if tx.coinbase then initial else
    let afterP2SH := if p2sh then initial + scale wide tx.p2sh else initial
    tx.witness.foldl (· + ·) afterP2SH

private theorem add_each (ws : List Nat) (start : Nat) :
    ws.foldl (· + ·) start = start + ws.sum := by
  induction ws generalizing start with
  | nil => simp
  | cons _ _ ih => simp [ih, Nat.add_assoc]

/-- An independent expression, including the two distinct narrowing conversions. -/
theorem cost_eq (wide p2sh : Bool) (tx : Counts) :
    cost wide p2sh tx =
      (if wide then tx.legacy.toNat * 16 else tx.legacy.toNat * 16 % 2^32) +
      (if tx.coinbase then 0 else
        (if p2sh then
          (if wide then tx.p2sh.toNat * 16 else tx.p2sh.toNat * 16 % 2^32)
        else 0) + tx.witness.sum) := by
  cases hc : tx.coinbase <;> cases p2sh <;>
    simp [cost, hc, scale_eq, add_each, Nat.add_assoc]

def cap (activation height : Nat) : Nat :=
  if height ≥ activation then 160_000 else 80_000

/-- Check after each addition. The incoming total is known to fit. -/
def check (limit acc : Nat) : List Nat → Bool
  | [] => true
  | c :: cs => if acc + c > limit then false else check limit (acc + c) cs

theorem prefixes_iff (cs : List Nat) {limit acc : Nat} (h : acc ≤ limit) :
    check limit acc cs = true ↔ acc + cs.sum ≤ limit := by
  induction cs generalizing acc with
  | nil => simpa [check] using h
  | cons c cs ih =>
    by_cases hc : acc + c > limit
    · have hh : ¬ acc + (c + cs.sum) ≤ limit := by omega
      simp [check, hc, hh]
    · rw [check, if_neg hc, ih (by omega), List.sum_cons, Nat.add_assoc]

def accepts (activation height : Nat) (wide p2sh : Bool) (block : List Counts) : Bool :=
  check (cap activation height) 0 (block.map (cost wide p2sh))

theorem block_iff (activation height : Nat) (wide p2sh : Bool) (block : List Counts) :
    accepts activation height wide p2sh block = true ↔
      (block.map (cost wide p2sh)).sum ≤
        (if height < activation then 80_000 else 160_000) := by
  rw [accepts, prefixes_iff _ (Nat.zero_le _), Nat.zero_add]
  unfold cap
  split <;> split <;> first | rfl | omega

private def tx (n : Nat) : Counts := ⟨0, 0, [n], false⟩

theorem fixtures :
    accepts 10 9 true true [tx 79_999, tx 1] = true ∧
    accepts 10 9 true true [tx 79_999, tx 2] = false ∧
    accepts 10 10 false true [tx 80_000, tx 80_000] = true ∧
    accepts 10 10 false true [tx 80_000, tx 80_001] = false ∧
    cost false true ⟨268436000, 3, [9], true⟩ = 8704 ∧
    cost true true ⟨268436000, 3, [9], true⟩ = 4294976000 ∧
    cost false true ⟨268436000, 268436000, [1, 2], false⟩ = 17411 ∧
    cost false true ⟨268435455, 1, [4], false⟩ = 4294967300 ∧
    cost true false ⟨1, 5, [3, 4], false⟩ = 23 ∧
    cost false true ⟨0, 0, [1], true⟩ = 0 := by decide

/-- C++ first forms the signed 64-bit product, then optionally narrows
    to an unsigned 32-bit result. Both conversions are explicit here. -/
def scaleWord (wide : Bool) (n : BitVec 32) : BitVec 64 :=
  let p := n.setWidth 64 * 16
  if wide then p else (p.setWidth 32).setWidth 64

theorem scale_word_exact (wide : Bool) (n : BitVec 32) :
    (scaleWord wide n).toInt = (scale wide n : Int) := by
  have h := n.isLt
  have hp := product_fits n
  have h64 : n.toNat < 2^64 := by omega
  cases wide <;>
    simp only [scaleWord, scale_eq, Bool.false_eq_true, if_false, if_true,
      BitVec.toInt_eq_toNat_cond, BitVec.toNat_setWidth, BitVec.toNat_mul,
      show (16 : BitVec 64).toNat = 16 by decide, Nat.mod_eq_of_lt h64,
      Nat.mod_eq_of_lt (show n.toNat * 16 < 2^64 by omega)] <;> omega

def legacySum (xs : List Counts) := (xs.map (fun x => x.legacy.toNat)).sum

/-- A widened block cap bounds the legacy count *before* conversion. -/
theorem lower_bound (p : Bool) (xs : List Counts) :
    legacySum xs * 16 ≤ (xs.map (cost true p)).sum := by
  induction xs with
  | nil => simp [legacySum]
  | cons x xs ih =>
    simp only [legacySum, List.map_cons, List.sum_cons] at *
    rw [cost_eq]
    simp only [if_true]
    omega

def legacyWord (xs : List Counts) : BitVec 32 :=
  xs.foldl (fun acc x => acc + x.legacy) 0

private theorem accumulate (xs : List Counts) (n : BitVec 32)
    (small : n.toNat + legacySum xs < 2^32) :
    (xs.foldl (fun acc x => acc + x.legacy) n).toNat = n.toNat + legacySum xs := by
  induction xs generalizing n with
  | nil => simp [legacySum]
  | cons x xs ih =>
    simp only [legacySum, List.map_cons, List.sum_cons] at *
    have h : (n + x.legacy).toNat = n.toNat + x.legacy.toNat := by
      rw [BitVec.toNat_add, Nat.mod_eq_of_lt (by omega)]
    rw [List.foldl_cons, ih _ (by rw [h]; omega), h, Nat.add_assoc]

/-- The final widened budget implies the preliminary legacy-only check
    even when the latter is evaluated at the C++ unsigned width. -/
theorem preliminary {a h : Nat} {p : Bool} {xs : List Counts}
    (ok : accepts a h true p xs = true) :
    legacySum xs ≤ 10000 ∧ (legacyWord xs * 16).toNat = legacySum xs * 16 ∧
    (legacyWord xs * 16).toNat ≤ 160000 := by
  have total := (block_iff _ _ _ _ _).mp ok
  have hl := lower_bound p xs
  have small : legacySum xs ≤ 10000 := by split at total <;> omega
  have eq : (legacyWord xs).toNat = legacySum xs := by
    simpa [legacyWord] using accumulate xs 0 (by simp; omega)
  rw [BitVec.toNat_mul, eq, show (16 : BitVec 32).toNat = 16 by decide]
  omega

/-- If an addition starts below either cap, any cost below the stated
    64-bit headroom produces the exact signed comparison, even on rejection. -/
theorem checked_add (acc c : Nat) (prior : acc ≤ 160000) (room : c < 2^63 - 160000) :
    (BitVec.ofNat 64 acc + BitVec.ofNat 64 c).toInt = ((acc + c : Nat) : Int) := by
  rw [BitVec.toInt_eq_toNat_cond, BitVec.toNat_add, BitVec.toNat_ofNat, BitVec.toNat_ofNat]
  omega

def costWord (wide p : Bool) (x : Counts) : BitVec 64 :=
  let a := scaleWord wide x.legacy
  if x.coinbase then a else
    let b := if p then a + scaleWord wide x.p2sh else a
    x.witness.foldl (fun r n => r + BitVec.ofNat 64 n) b

private theorem scale_encoded (wide : Bool) (n : BitVec 32) :
    scaleWord wide n = BitVec.ofNat 64 (scale wide n) := by
  have hp := product_fits n
  have h : scale wide n < 2^63 := by rw [scale_eq]; split <;> omega
  rw [← BitVec.toInt_inj, scale_word_exact, BitVec.toInt_ofNat,
    Int.bmod_eq_self_of_le (by omega) (by omega)]

private theorem add_encoded (ns : List Nat) (a : Nat) :
    ns.foldl (fun (r : BitVec 64) n => r + BitVec.ofNat 64 n) (BitVec.ofNat 64 a) =
    BitVec.ofNat 64 (ns.foldl (· + ·) a) := by
  induction ns generalizing a with
  | nil => rfl
  | cons n ns ih => rw [List.foldl_cons, ← BitVec.ofNat_add, List.foldl_cons, ih]

theorem cost_encoded (wide p : Bool) (x : Counts) :
    costWord wide p x = BitVec.ofNat 64 (cost wide p x) := by
  cases hb : x.coinbase <;> cases p <;>
    simp only [costWord, cost, hb, scale_encoded, if_true, Bool.false_eq_true, if_false,
      ← BitVec.ofNat_add, add_encoded]

/-- Two 32-bit counts leave more than 2^62 units for a witness and the
    previous block accumulator. The same bound holds on witness prefixes. -/
theorem headroom (wide p : Bool) (x : Counts) (h : x.witness.sum < 2^62) :
    cost wide p x < 2^63 - 160000 := by
  have hl := x.legacy.isLt
  have hp := x.p2sh.isLt
  rw [cost_eq]
  repeat' first | omega | split

def wordCheck (limit : Nat) (wide p : Bool) (a : BitVec 64) : List Counts → Bool
  | [] => true
  | x :: xs =>
    let b := a + costWord wide p x
    if b.toInt > (limit : Int) then false else wordCheck limit wide p b xs

theorem word_check_eq (bound : Nat) (wide p : Bool) (xs : List Counts)
    (small : bound ≤ 160000) (valid : ∀ x ∈ xs, x.witness.sum < 2^62)
    (a : Nat) (prior : a ≤ bound) :
    wordCheck bound wide p (BitVec.ofNat 64 a) xs = check bound a (xs.map (cost wide p)) := by
  induction xs generalizing a with
  | nil => rfl
  | cons x xs ih =>
    have eq := checked_add a _ (by omega) (headroom wide p x (valid x (by simp)))
    simp only [wordCheck, cost_encoded, eq, List.map_cons, check, Int.ofNat_lt]
    by_cases h : a + cost wide p x > bound
    · simp [h]
    · simp only [if_neg h, ← BitVec.ofNat_add]
      exact ih (fun y hy => valid y (by simp [hy])) _ (by omega)

theorem machine_iff (a h : Nat) (wide p : Bool) (xs : List Counts)
    (valid : ∀ x ∈ xs, x.witness.sum < 2^62) :
    wordCheck (cap a h) wide p 0 xs = true ↔
      (xs.map (cost wide p)).sum ≤ (if h < a then 80000 else 160000) := by
  have bound : cap a h ≤ 160000 := by unfold cap; split <;> decide
  rw [← block_iff]
  unfold accepts
  exact iff_of_eq (congrArg (· = true) (word_check_eq _ wide p xs bound valid 0 (by omega)))

end BTQ.SigOps

-- Independently state the public contract with literal parameters.
example (a h : Nat) (wide p2sh : Bool) (xs : List BTQ.SigOps.Counts) :
    BTQ.SigOps.accepts a h wide p2sh xs = true ↔
      (xs.map (BTQ.SigOps.cost wide p2sh)).sum ≤ (if h < a then 80000 else 160000) :=
  BTQ.SigOps.block_iff a h wide p2sh xs

open BTQ.SigOps in
example (a h : Nat) (w p : Bool) (xs : List Counts)
    (valid : ∀ x ∈ xs, x.witness.sum < 2^62) :
    wordCheck (cap a h) w p 0 xs = true ↔
      (xs.map (cost w p)).sum ≤ (if h < a then 80000 else 160000) :=
  machine_iff a h w p xs valid
