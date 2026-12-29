/-
Distributed under the MIT software license, see the accompanying file COPYING.
-/
import Std

/-!
# BTQ-307 · P2MR-only activation

The opcode context gate observes bits 21 and 23. The model also tracks bits 22 and 24. A missing exception supplies zero on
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

/-- EvalScript asserts that the key-spend path never enters its opcode switch. -/
def executable (c : Context) : Bool := decide (c ≠ .taprootKey)

def reachesStack (op : Opcode) (f : Flags) (c : Context) : Bool :=
  executable c && decide (enter op f c = .stack)

/-- Model unrelated flag bits before and after the exception override.
    Initial and later deployment masks are disjoint from the three bits at issue. -/
def unrelated (w : Flags) : Prop := w[21] = false ∧ w[22] = false ∧ w[23] = false

def word (h e p : Nat) (initial later : Flags) (exc : Option Flags) : Flags :=
  let after := exc.getD initial ||| later
  let f := if h ≥ e then after ||| (1 <<< 21) else after
  let f := if h ≥ p then f ||| (1 <<< 23) else f
  f ||| (1 <<< 22)

theorem word_projection (h e p : Nat) (i j : Flags) (exc : Option Flags)
    (hi : unrelated i) (hj : unrelated j) :
    (word h e p i j exc)[22] = true ∧
    ((word h e p i j exc)[21] = true ↔ (base exc)[21] = true ∨ e ≤ h) ∧
    ((word h e p i j exc)[23] = true ↔ (base exc)[23] = true ∨ p ≤ h) := by
  have eq : word h e p i j exc = flags h e p (some (exc.getD i ||| j)) := rfl
  rw [eq]
  have result := projection h e p (some (exc.getD i ||| j))
  cases exc <;> simpa [base, BitVec.getElem_or, hi.1, hi.2.2, hj.1, hj.2.2] using result

theorem dispatch_iff (op : Opcode) (c : Context) (h e p : Nat) (i j : Flags)
    (exc : Option Flags) (hi : unrelated i) (hj : unrelated j) :
    reachesStack op (word h e p i j exc) c = true ↔
      c ≠ .taprootKey ∧ ((base exc)[21] = true ∨ e ≤ h) ∧
      (if (base exc)[23] = true ∨ p ≤ h then c = .p2mr else c ≠ .tapscript) := by
  obtain ⟨_, enable, restrict⟩ := word_projection h e p i j exc hi hj
  simp only [reachesStack, executable, Bool.and_eq_true, decide_eq_true_eq,
    context_iff, enable, restrict]

theorem mainnet (op : Opcode) (c : Context) {h : Nat} (positive : 1 ≤ h)
    (exc : Option Flags) :
    reachesStack op (flags h 1 1 exc) c = true ↔ c = .p2mr := by
  simp only [reachesStack, executable, Bool.and_eq_true, decide_eq_true_eq,
    after_activation op c positive positive exc]
  cases c <;> decide

theorem default_testnet (op : Opcode) (c : Context) {h : Nat}
    (positive : 1 ≤ h) (below : h < 2147483647) :
    reachesStack op (flags h 1 2147483647 none) c = true ↔
      c ≠ .taprootKey ∧ c ≠ .tapscript := by
  have off : ¬2147483647 ≤ h := by omega
  simp [reachesStack, executable, activation_iff, base, positive, off]

/-- Two strict separations. The local opcode gate alone cannot establish
    dispatch. A pre-set exception bit can enable the gate ahead of schedule. -/
theorem distinctions :
    enter .checkSig (flags 9 5 10 none) .taprootKey = .stack ∧
    reachesStack .checkSig (flags 9 5 10 none) .taprootKey = false ∧
    reachesStack .checkSig (flags 9 10 10 none) .legacy = false ∧
    reachesStack .checkSig (flags 9 10 10 (some 0x00200000)) .legacy = true := by decide

/-- Include the separate arithmetic deployment. Setting this bit commutes
    with the unconditional P2MR bit. -/
def withLimits (h e p l : Nat) (exc : Option Flags) : Flags :=
  let f := flags h e p exc
  if l ≤ h then f ||| (1 <<< 24) else f

theorem limits_iff (h e p l : Nat) (exc : Option Flags) :
    (withLimits h e p l exc)[24] = true ↔ (base exc)[24] = true ∨ l ≤ h := by
  by_cases he : h ≥ e <;> by_cases hp : h ≥ p <;> by_cases hl : l ≤ h <;>
    simp [withLimits, flags, he, hp, hl, BitVec.getElem_or,
      show ((1 : Flags) <<< 21)[24] = false by decide,
      show ((1 : Flags) <<< 22)[24] = false by decide,
      show ((1 : Flags) <<< 23)[24] = false by decide,
      show ((1 : Flags) <<< 24)[24] = true by decide]

theorem independent_gate (h e p l : Nat) (exc : Option Flags) (op : Opcode) (c : Context) :
    enter op (withLimits h e p l exc) c = enter op (flags h e p exc) c := by
  cases op <;> by_cases hl : l ≤ h <;>
    simp [withLimits, hl, enter, gate, BitVec.getElem_or,
      show ((1 : Flags) <<< 24)[21] = false by decide,
      show ((1 : Flags) <<< 24)[23] = false by decide]

theorem mainnet_limits {h : Nat} (pos : 1 ≤ h) (exc : Option Flags) :
    (withLimits h 1 1 1 exc)[24] = true := (limits_iff _ _ _ _ _).mpr (.inr pos)

theorem testnet_limits {h : Nat} (below : h < 2147483647) :
    (withLimits h 1 2147483647 2147483647 none)[24] = false := by
  have off : ¬2147483647 ≤ h := by omega
  simp [← Bool.not_eq_true, limits_iff, base, off]

end BTQ.Activation

-- Independently state the public contract with literal parameters.
example (op : BTQ.Activation.Opcode) (c : BTQ.Activation.Context) (h e p : Nat)
    (he : e ≤ h) (hp : p ≤ h) (exc : Option (BitVec 32)) :
    BTQ.Activation.enter op (BTQ.Activation.flags h e p exc) c = .stack ↔ c = .p2mr :=
  BTQ.Activation.after_activation op c he hp exc

open BTQ.Activation in
example (op : Opcode) (c : Context) (h : Nat) (positive : 1 ≤ h) (exc : Option Flags) :
    reachesStack op (flags h 1 1 exc) c = true ↔ c = .p2mr :=
  mainnet op c positive exc
