/-
Distributed under the MIT software license, see the accompanying file COPYING.
-/
import BTQ.Consensus.BlockWeight

/-!
# BTQ-301 · Size accounting from fields to machine comparisons

A script or witness element is supplied by its byte length. We count the
CompactSize prefixes, all fixed-width fields, the conditional marker and
flag, and one stack (possibly empty) per input in the witness encoding.
-/
namespace BTQ.BlockLayout

open BTQ.BlockWeight

def compact (n : Nat) : Nat :=
  if n < 253 then 1 else if n ≤ 65535 then 3 else if n ≤ 4294967295 then 5 else 9

def blob (n : Nat) : Nat := compact n + n
def stack (items : List Nat) := compact items.length + (items.map blob).sum

structure Input where
  script : Nat
  witness : List Nat

structure Tx where
  inputs : List Input
  outputs : List Nat

def fixed (x : Tx) : Nat :=
  4 + compact x.inputs.length +
    (x.inputs.map (fun i => 32 + 4 + blob i.script + 4)).sum +
    compact x.outputs.length + (x.outputs.map (fun n => 8 + blob n)).sum + 4

def hasWitness (x : Tx) : Bool := x.inputs.any (fun i => !i.witness.isEmpty)

def stream (full : Bool) (x : Tx) : Nat :=
  let extended := full && hasWitness x
  4 + (if extended then compact 0 + 1 else 0) +
    compact x.inputs.length +
    (x.inputs.map (fun i => 32 + 4 + blob i.script + 4)).sum +
    compact x.outputs.length + (x.outputs.map (fun n => 8 + blob n)).sum +
    (if extended then (x.inputs.map (fun i => stack i.witness)).sum else 0) + 4

def encode (x : Tx) : TxSize :=
  ⟨fixed x, if hasWitness x then some (x.inputs.map (fun i => stack i.witness)) else none⟩

theorem enabled_iff (x : Tx) :
    hasWitness x = true ↔ ∃ i ∈ x.inputs, i.witness ≠ [] := by
  simp [hasWitness, List.any_eq_true]

theorem field_sizes (x : Tx) :
    stream false x = (encode x).base ∧ stream true x = (encode x).full := by
  have hz : compact 0 = 1 := by decide
  cases h : hasWitness x <;>
    simp [stream, encode, fixed, TxSize.full, TxSize.extra, hz, h] <;> omega

def bytes (full : Bool) (xs : List Tx) :=
  80 + compact xs.length + (xs.map (stream full)).sum

theorem stream_eq (xs : List Tx) :
    bytes true xs = bytes false xs + ((xs.map encode).map TxSize.extra).sum := by
  have b : stream false = TxSize.base ∘ encode := funext (fun x => (field_sizes x).1)
  have f : stream true = TxSize.full ∘ encode := funext (fun x => (field_sizes x).2)
  simpa only [bytes, b, f, List.map_map] using
    serialization (80 + compact xs.length) (xs.map encode)

theorem count_bound (xs : List Tx) : 10 * xs.length + 81 ≤ bytes false xs := by
  have hc (n : Nat) : 1 ≤ compact n := by unfold compact; repeat' first | split | decide
  have h : 10 * xs.length ≤ (xs.map (stream false)).sum := by
    induction xs with
    | nil => simp
    | cons x xs ih =>
      rw [List.length_cons, List.map_cons, List.sum_cons, (field_sizes x).1]
      change 10 * (xs.length + 1) ≤ fixed x + _
      have := hc x.inputs.length
      have := hc x.outputs.length
      unfold fixed
      omega
  unfold bytes
  have := hc xs.length
  omega

def preliminary (n : Nat) (xs : List Tx) : Prop :=
  xs ≠ [] ∧ (earlyWord n xs.length).toNat ≤ limit ∧
    (earlyWord n (bytes false xs)).toNat ≤ limit

theorem all_checks {n : Nat} (width : 32 ≤ n) (xs : List Tx) (small : bytes true xs < 2^28) :
    (preliminary n xs ∧ signedWeight n (bytes false xs) (bytes true xs) ≤ (limit : Int)) ↔
    xs ≠ [] ∧ budget (bytes false xs) (((xs.map encode).map TxSize.extra).sum) := by
  have layout := stream_eq xs
  have ordered : bytes false xs ≤ bytes true xs := by omega
  have count := count_bound xs
  have ec := (exact_words width (show xs.length ≤ bytes true xs by omega) small).1
  have iff := machine_iff width ordered small
  rw [show bytes true xs - bytes false xs = ((xs.map encode).map TxSize.extra).sum by omega] at iff
  constructor
  · exact fun ⟨⟨nonempty, _, early⟩, final⟩ => ⟨nonempty, iff.mp ⟨early, final⟩⟩
  · rintro ⟨nonempty, valid⟩
    obtain ⟨earlyOk, final⟩ := iff.mpr valid
    refine ⟨⟨nonempty, ?_, earlyOk⟩, final⟩
    rw [ec]
    unfold early scale limit
    unfold budget at valid
    omega

theorem fixtures :
    compact 252 = 1 ∧ compact 253 = 3 ∧ compact 65535 = 3 ∧ compact 65536 = 5 ∧
    compact 4294967295 = 5 ∧ compact 4294967296 = 9 ∧
    stack [4628, 2596, 1] = 7233 ∧
    bytes false [⟨[⟨0, [12]⟩], [499854]⟩] = 499999 ∧
    bytes true [⟨[⟨0, [12]⟩], [499854]⟩] = 500015 ∧
    bytes true [⟨[⟨0, [13]⟩], [499854]⟩] = 500016 ∧
    bytes true [⟨[⟨0, []⟩, ⟨0, [0]⟩], []⟩] = 178 := by decide

/-- When a complete block comes in a single protocol message of at most
    nine million bytes, its full size meets the independent machine bound. -/
theorem wire_checks {n : Nat} (width : 32 ≤ n) (xs : List Tx)
    (received : bytes true xs ≤ 9000000) :
    (preliminary n xs ∧ signedWeight n (bytes false xs) (bytes true xs) ≤ 8000000) ↔
      xs ≠ [] ∧ 15 * bytes false xs + bytes true xs ≤ 8000000 := by
  have h := all_checks width xs (by omega)
  have layout := stream_eq xs
  unfold limit budget at h
  refine h.trans (and_congr_right fun _ => ?_)
  omega

/-- In the other direction, a valid budget alone implies both checks, a
    complete transport bound, and a bound on the transaction vector. -/
theorem valid_size {n : Nat} (width : 32 ≤ n) {xs : List Tx} (someTx : xs ≠ [])
    (admit : 15 * bytes false xs + bytes true xs ≤ 8000000) :
    preliminary n xs ∧ signedWeight n (bytes false xs) (bytes true xs) ≤ 8000000 ∧
    bytes true xs ≤ 8000000 ∧ xs.length ≤ 49991 := by
  obtain ⟨early,final⟩ := (wire_checks width xs (by omega)).mpr ⟨someTx, admit⟩
  have layout := stream_eq xs
  have count := count_bound xs
  exact ⟨early, final, by omega, by omega⟩

theorem field_frontier :
    let exactTx : Tx := ⟨[⟨0, [12]⟩], [499854]⟩
    let overTx : Tx := ⟨[⟨0, [13]⟩], [499854]⟩
    bytes false [exactTx] = bytes false [overTx] ∧
    15 * bytes false [exactTx] + bytes true [exactTx] = 8000000 ∧
    15 * bytes false [overTx] + bytes true [overTx] = 8000001 := by decide

end BTQ.BlockLayout

-- Independently state the public contract with literal parameters.
open BTQ.BlockLayout BTQ.BlockWeight in
example {n : Nat} (hn : 32 ≤ n) (xs : List Tx) (wire : bytes true xs ≤ 9000000) :
    (preliminary n xs ∧ signedWeight n (bytes false xs) (bytes true xs) ≤ 8000000) ↔
      xs ≠ [] ∧ 15 * bytes false xs + bytes true xs ≤ 8000000 :=
  wire_checks hn xs wire
