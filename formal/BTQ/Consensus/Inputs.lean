/-
Distributed under the MIT software license, see the accompanying file COPYING.
-/
import Std

/-!
# BTQ-303 · Non-coinbase inputs

A fixed lookup abstracts the UTXO view. Transaction identifiers are opaque
256-bit values. The list of seen keys represents a set by membership.
-/
namespace BTQ.Inputs

structure Outpoint where
  txid : BitVec 256
  index : BitVec 32
  deriving DecidableEq

theorem same_key (a b : Outpoint) :
    a = b ↔ a.txid = b.txid ∧ a.index = b.index := by
  cases a
  cases b
  simp

def insertAll (seen : List Outpoint) : List Outpoint → Bool
  | [] => true
  | x :: xs => if x ∈ seen then false else insertAll (x :: seen) xs

theorem insert_iff (xs seen : List Outpoint) :
    insertAll seen xs = true ↔ xs.Nodup ∧ ∀ x ∈ xs, x ∉ seen := by
  induction xs generalizing seen with
  | nil => simp [insertAll]
  | cons x xs ih =>
    by_cases hx : x ∈ seen
    · simp [insertAll, hx]
    · rw [insertAll, if_neg hx, ih, List.nodup_cons]
      simp only [List.mem_cons]
      constructor
      · rintro ⟨nd, h⟩
        exact ⟨⟨fun h' => h x h' (.inl rfl), nd⟩, by
          intro y hy
          rcases hy with rfl | hy
          · exact hx
          · exact fun h' => h y hy (.inr h')⟩
      · rintro ⟨⟨h, nd⟩, f⟩
        refine ⟨nd, ?_⟩
        intro y hy bad
        rcases bad with rfl | bad
        · exact h hy
        · exact f y (.inr hy) bad

theorem distinct_iff (xs : List Outpoint) :
    insertAll [] xs = true ↔ xs.Pairwise (· ≠ ·) := by
  rw [insert_iff]
  simp [List.Nodup]

structure Coin where
  height : Nat
  coinbase : Bool
  spent : Bool

abbrev View := Outpoint → Option Coin

def available (view : View) (x : Outpoint) : Bool :=
  match view x with
  | none => false
  | some c => !c.spent

def mature (view : View) (spend : Nat) (x : Outpoint) : Bool :=
  match view x with
  | none => false
  | some c => !(c.coinbase && decide (spend - c.height < 100))

def accepts (view : View) (spend : Nat) (xs : List Outpoint) : Bool :=
  insertAll [] xs && xs.all (available view) && xs.all (mature view spend)

theorem coin_iff (view : View) (spend : Nat) (x : Outpoint) :
    (available view x = true ∧ mature view spend x = true) ↔
      ∃ c, view x = some c ∧ c.spent = false ∧
        (c.coinbase = true → 100 ≤ spend - c.height) := by
  cases hv : view x with
  | none => simp [available, hv]
  | some c => cases hb : c.coinbase <;> simp [available, mature, hv, hb]

theorem inputs_iff (view : View) (spend : Nat) (xs : List Outpoint) :
    accepts view spend xs = true ↔ xs.Pairwise (· ≠ ·) ∧
      ∀ x ∈ xs, ∃ c, view x = some c ∧ c.spent = false ∧
        (c.coinbase = true → 100 ≤ spend - c.height) := by
  simp only [accepts, Bool.and_eq_true, distinct_iff, List.all_eq_true, ← coin_iff]
  exact ⟨fun ⟨⟨d, a⟩, m⟩ => ⟨d, fun x h => ⟨a x h, m x h⟩⟩,
    fun ⟨d, f⟩ => ⟨⟨d, fun x h => (f x h).1⟩, fun x h => (f x h).2⟩⟩

private def view (x : Outpoint) : Option Coin :=
  if x.txid = 1 then some ⟨10, false, false⟩
  else if x.txid = 2 then some ⟨10, true, false⟩
  else if x.txid = 3 then some ⟨10, false, true⟩
  else none

theorem fixtures :
    accepts view 10 [⟨1, 0⟩, ⟨1, 1⟩] = true ∧
    accepts view 110 [⟨1, 0⟩, ⟨1, 1⟩, ⟨1, 0⟩] = false ∧
    accepts view 110 [⟨4, 0⟩] = false ∧ accepts view 110 [⟨3, 0⟩] = false ∧
    accepts view 109 [⟨1, 0⟩, ⟨2, 0⟩] = false ∧
    accepts view 110 [⟨1, 0⟩, ⟨2, 0⟩] = true ∧
    accepts view 111 [⟨1, 0⟩, ⟨2, 0⟩] = true := by decide

end BTQ.Inputs
