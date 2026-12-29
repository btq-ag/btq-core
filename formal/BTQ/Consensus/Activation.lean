/-
Distributed under the MIT software license, see the accompanying file COPYING.
-/
import Std

/-!
# BTQ-307 · P2MR-only activation

Only bits 21, 22 and 23 are observed. A missing exception supplies zero on
these three bits. All other deployment flags are independent. The result
describes reaching the stack checks, without asserting opcode success.
-/
namespace BTQ.Activation

abbrev Flags := BitVec 32
def base (exc : Option Flags) : Flags := exc.getD 0

def flags (h enableAt onlyAt : Nat) (exc : Option Flags) : Flags :=
  let f := base exc
  let f := if h ≥ enableAt then f ||| (1 <<< 21) else f
  let f := if h ≥ onlyAt then f ||| (1 <<< 23) else f
  f ||| (1 <<< 22)

theorem projection (h e p : Nat) (exc : Option Flags) :
    (flags h e p exc)[22] = true ∧
    ((flags h e p exc)[21] = true ↔ (base exc)[21] = true ∨ e ≤ h) ∧
    ((flags h e p exc)[23] = true ↔ (base exc)[23] = true ∨ p ≤ h) := by
  by_cases he : h ≥ e <;> by_cases hp : h ≥ p <;>
    simp [flags, he, hp, BitVec.getElem_or, BitVec.getElem_shiftLeft,
      show (1 : Flags)[0] = true by decide, show (1 : Flags)[1] = false by decide,
      show (1 : Flags)[2] = false by decide, ge_iff_le] <;> omega

theorem forced {h e p : Nat} (active : p ≤ h) (exc : Option Flags) :
    (flags h e p exc)[22] = true ∧ (flags h e p exc)[23] = true :=
  ⟨(projection h e p exc).1, (projection h e p exc).2.2.mpr (.inr active)⟩

inductive Context where
  | legacy | witnessV0 | taprootKey | tapscript | p2mr
  deriving DecidableEq

inductive Opcode where
  | checkSig | checkSigVerify | checkMultiSig | checkMultiSigVerify

inductive Result where
  | badContext | disabled | stack
  deriving DecidableEq

/-- Both opcode pairs perform the same ordered checks. -/
def gate (f : Flags) (c : Context) : Result :=
  let contextError := if f[23] then decide (c ≠ .p2mr) else decide (c = .tapscript)
  if contextError then .badContext
  else if !f[21] then .disabled
  else .stack

def enter (op : Opcode) (f : Flags) (c : Context) : Result :=
  match op with
  | .checkSig | .checkSigVerify => gate f c
  | .checkMultiSig | .checkMultiSigVerify => gate f c

theorem context_iff (op : Opcode) (f : Flags) (c : Context) :
    enter op f c = .stack ↔
      f[21] = true ∧ (if f[23] then c = .p2mr else c ≠ .tapscript) := by
  have e : enter op f c = gate f c := by cases op <;> rfl
  rw [e]
  cases hon : f[21] <;> cases ho : f[23] <;> cases c <;> simp [gate, hon, ho]

theorem activation_iff (op : Opcode) (c : Context) (h e p : Nat) (exc : Option Flags) :
    enter op (flags h e p exc) c = .stack ↔
      ((base exc)[21] = true ∨ e ≤ h) ∧
      (if (base exc)[23] = true ∨ p ≤ h then c = .p2mr else c ≠ .tapscript) := by
  rw [context_iff]
  simp only [(projection h e p exc).2.1, (projection h e p exc).2.2]

theorem after_activation (op : Opcode) (c : Context) {h e p : Nat}
    (he : e ≤ h) (hp : p ≤ h) (exc : Option Flags) :
    enter op (flags h e p exc) c = .stack ↔ c = .p2mr := by
  simp [activation_iff, he, hp]

private def contexts (op : Opcode) (f : Flags) : List Result :=
  [Context.legacy, .witnessV0, .taprootKey, .tapscript, .p2mr].map (enter op f)

open Result in
theorem fixtures :
    flags 0 1 1 (some 1) = 0x00400001 ∧
    flags 1 1 1 (some 1) = 0x00e00001 ∧
    contexts .checkSig (flags 9 5 10 none) = [stack, stack, stack, badContext, stack] ∧
    contexts .checkSigVerify (flags 10 5 10 (some 0)) =
      [badContext, badContext, badContext, badContext, stack] ∧
    contexts .checkMultiSig (flags 11 5 10 none) =
      [badContext, badContext, badContext, badContext, stack] ∧
    contexts .checkMultiSigVerify (flags 9 10 10 (some 0x00a00000)) =
      [badContext, badContext, badContext, badContext, stack] ∧
    contexts .checkSig (flags 10 11 10 (some 0)) =
      [badContext, badContext, badContext, badContext, disabled] ∧
    enter .checkSig (flags 9 10 10 none) .legacy = disabled ∧
    enter .checkSig (flags 9 10 10 (some 0x00200000)) .legacy = stack := by decide

end BTQ.Activation

-- Pin the advertised conclusion separately from the model definitions.
example (op : BTQ.Activation.Opcode) (c : BTQ.Activation.Context) (h e p : Nat)
    (he : e ≤ h) (hp : p ≤ h) (exc : Option (BitVec 32)) :
    BTQ.Activation.enter op (BTQ.Activation.flags h e p exc) c = .stack ↔ c = .p2mr :=
  BTQ.Activation.after_activation op c he hp exc
