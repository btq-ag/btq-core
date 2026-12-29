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

/-- A sequential spend consumes an outpoint. No key can be spent twice. -/
def erase (v : View) (x : Outpoint) : View := fun k => if k = x then none else v k

def consume (spend : Nat) (v : View) : List Outpoint → Option View
  | [] => some v
  | x :: xs =>
    if available v x && mature v spend x then consume spend (erase v x) xs
    else none

def removeAll (v : View) (xs : List Outpoint) : View :=
  fun k => if k ∈ xs then none else v k

private theorem erase_ok (v : View) (s : Nat) (k x : Outpoint) :
    (available (erase v x) k = true ∧ mature (erase v x) s k = true) ↔
    (k ≠ x ∧ available v k = true ∧ mature v s k = true) := by
  by_cases h : k = x <;> simp [available, mature, erase, h]

private theorem accepted_cons (v : View) (s : Nat) (x : Outpoint) (xs : List Outpoint) :
    accepts v s (x :: xs) = true ↔
      (available v x = true ∧ mature v s x = true) ∧ accepts (erase v x) s xs = true := by
  simp only [inputs_iff, List.pairwise_cons, List.forall_mem_cons, ← coin_iff, erase_ok]
  constructor
  · rintro ⟨⟨fresh, nd⟩, ok, others⟩
    exact ⟨ok, nd, fun k hk => ⟨Ne.symm (fresh k hk), others k hk⟩⟩
  · rintro ⟨ok, nd, others⟩
    exact ⟨⟨fun k hk => Ne.symm (others k hk).1, nd⟩, ok, fun k hk => (others k hk).2⟩

/-- Refinement from pure validation against one snapshot to an executable
    state transition, including failure and a pointwise final view. -/
theorem consume_eq (s : Nat) (v : View) (xs : List Outpoint) :
    consume s v xs = if accepts v s xs then some (removeAll v xs) else none := by
  induction xs generalizing v with
  | nil =>
    have h : removeAll v [] = v := by funext k; simp [removeAll]
    simp [consume, h, accepts, insertAll]
  | cons x xs ih =>
    have h : removeAll (erase v x) xs = removeAll v (x :: xs) := by
      funext k
      by_cases eq : k = x <;> by_cases mem : k ∈ xs <;>
        simp [removeAll, erase, eq, mem]
    rw [consume, ih, h]
    simp only [Bool.and_eq_true, accepted_cons]
    by_cases ok : available v x = true ∧ mature v s x = true <;> simp only [ok, true_and,
      false_and, if_true, if_false]

theorem effect {s : Nat} {v w : View} {xs : List Outpoint} (ok : consume s v xs = some w)
    (k : Outpoint) :
    accepts v s xs = true ∧ w k = (if k ∈ xs then none else v k) := by
  rw [consume_eq] at ok
  split at ok
  · cases ok
    exact ⟨by assumption, rfl⟩
  · contradiction

theorem no_second_spend {s t : Nat} {v w : View} {xs ys : List Outpoint}
    (first : consume s v xs = some w) (second : accepts w t ys = true) :
    ∀ k ∈ xs, k ∉ ys := by
  intro k hk hy
  obtain ⟨c, lookup, _⟩ := (inputs_iff w t ys).mp second |>.2 k hy
  rw [(effect first k).2, if_pos hk] at lookup
  contradiction

/-- A batch with no new outputs can be flattened. The state equations
    describe both successful commits and the first rejected input. -/
theorem append_spends (s : Nat) (v : View) (xs ys : List Outpoint) :
    consume s v (xs ++ ys) = (consume s v xs).bind (fun w => consume s w ys) := by
  induction xs generalizing v with
  | nil => rfl
  | cons x xs ih =>
    rw [List.cons_append, consume, consume]
    split
    · exact ih _
    · rfl

def batch (s : Nat) (v : View) : List (List Outpoint) → Option View
  | [] => some v
  | xs :: rest => (consume s v xs).bind (fun w => batch s w rest)

theorem batch_eq (s : Nat) (v : View) (txs : List (List Outpoint)) :
    batch s v txs = consume s v txs.flatten := by
  induction txs generalizing v with
  | nil => rfl
  | cons xs rest ih =>
    rw [batch, List.flatten_cons, append_spends]
    cases consume s v xs with
    | none => rfl
    | some w => exact ih w

theorem batch_iff (s : Nat) (v : View) (txs : List (List Outpoint)) :
    (batch s v txs).isSome = true ↔ txs.flatten.Nodup ∧
      ∀ x ∈ txs.flatten, ∃ c, v x = some c ∧ c.spent = false ∧
        (c.coinbase = true → c.height + 100 ≤ s) := by
  rw [batch_eq, consume_eq]
  have eq (n : Nat) : 100 ≤ s - n ↔ n + 100 ≤ s := by omega
  simp only [inputs_iff, eq, List.Nodup]
  split
  · rename_i h; exact iff_of_true rfl h
  · rename_i h; exact iff_of_false (by decide) h

end BTQ.Inputs

-- Independently state the public contract with literal parameters.
open BTQ.Inputs in
example (v : View) (s : Nat) (ts : List (List Outpoint)) :
    (batch s v ts).isSome = true ↔ ts.flatten.Nodup ∧
      ∀ k ∈ ts.flatten, ∃ c, v k = some c ∧ c.spent = false ∧
        (c.coinbase = true → c.height + 100 ≤ s) :=
  batch_iff s v ts
