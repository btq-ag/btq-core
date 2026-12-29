/-
Distributed under the MIT software license, see the accompanying file COPYING.
-/
import Std

/-!
# BTQ-302 · Signature operation cost

The script counters supply unsigned counts. A witness entry is already a cost.
The flag used by the scaling lambda and the height of the block limit are
independent inputs. All transaction and block additions are assumed to fit int64_t.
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

end BTQ.SigOps

-- Pin the advertised conclusion separately from the model definitions.
example (a h : Nat) (wide p2sh : Bool) (xs : List BTQ.SigOps.Counts) :
    BTQ.SigOps.accepts a h wide p2sh xs = true ↔
      (xs.map (BTQ.SigOps.cost wide p2sh)).sum ≤ (if h < a then 80000 else 160000) :=
  BTQ.SigOps.block_iff a h wide p2sh xs
